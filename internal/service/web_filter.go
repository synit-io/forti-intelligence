package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

// ratingAttemptTimeout bounds one rating attempt (one FortiGate), slightly
// above the FortiManager proxy timeout, so a silent FortiGate cannot hold the
// whole lookup.
var ratingAttemptTimeout = time.Duration(fortinet.RatingProxyTimeoutSeconds+5) * time.Second

const (
	webFilterConfigTTL    = 5 * time.Minute
	fortiGateCategoryTTL  = time.Hour
	maxPackageStatusReads = 48
)

// RateURLInput asks for the live FortiGuard category of one URL.
type RateURLInput struct {
	URL     string `json:"url" jsonschema:"Web address to rate, for example https://www.example.com/path or example.com. Host and path are rated; the site is never fetched."`
	Profile string `json:"profile,omitempty" jsonschema:"FortiManager profile name. The default FortiManager profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"ADOM of the device; resolved from inventory when omitted."`
	Device  string `json:"device,omitempty" jsonschema:"FortiGate that filters the user's web traffic (trace the client with resolve_ip_ownership and resolve_route). Used when the server has no dedicated rating FortiGate configured, or as fallback. Without device and without a configured rating FortiGate no rating is made."`
	VDOM    string `json:"vdom,omitempty" jsonschema:"VDOM for the rating lookup; root when omitted."`
}

// RateURLOutput is the FortiGuard category of a URL and how it was obtained.
type RateURLOutput struct {
	Query    RateURLInput   `json:"query"`
	Host     string         `json:"host"`
	Path     string         `json:"path,omitempty"`
	Rating   RatingEvidence `json:"rating"`
	NextStep string         `json:"next_step,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
}

// CheckWebFilterInput asks which web filter profiles block or allow a
// FortiGuard category, optionally for a concrete URL.
type CheckWebFilterInput struct {
	Category string `json:"category,omitempty" jsonschema:"Verified FortiGuard category ID or recognized name, for example 52 or Information Technology. Separate multiple values with commas. Omit unresolved categories and supply the original URL."`
	URL      string `json:"url,omitempty" jsonschema:"The URL itself. Enables static URL filter entries and FortiGuard local rating overrides, which match the URL rather than its category. Pass it whenever the question is about a concrete site."`
	Profile  string `json:"profile,omitempty" jsonschema:"FortiManager profile name. The default FortiManager profile is used when omitted."`
	ADOM     string `json:"adom,omitempty" jsonschema:"Limit evaluation to one ADOM. All inventoried ADOMs of the profile are evaluated when omitted and no device is given."`
	Device   string `json:"device,omitempty" jsonschema:"One inventoried FortiGate. Specify profile and adom for duplicate names. Only assigned packages are read."`
	VDOM     string `json:"vdom,omitempty" jsonschema:"Limit results to this VDOM of the device."`
	PolicyID int    `json:"policy_id,omitempty" jsonschema:"Policy number on device. Supply package and table from lookup_firewall_policy to disambiguate repeated IDs."`
	Package  string `json:"package,omitempty" jsonschema:"Exact assigned package path, including any folders. Requires policy_id and device."`
	Table    string `json:"table,omitempty" jsonschema:"Policy table from the carrying rule. Requires policy_id and device."`
}

// ratingScope names the device a rating is requested for.
type ratingScope struct {
	Device, ADOM, VDOM string
}

type CategoryRef struct {
	ID         int    `json:"id"`
	Name       string `json:"name,omitempty"`
	Group      string `json:"group,omitempty"`
	NameSource string `json:"name_source,omitempty"`
}

type RatingEvidence struct {
	Source       string              `json:"source"`
	Profile      string              `json:"profile,omitempty"`
	ADOM         string              `json:"adom,omitempty"`
	Device       string              `json:"device,omitempty"`
	VDOM         string              `json:"vdom,omitempty"`
	Resource     string              `json:"resource,omitempty"`
	Categories   []CategoryRef       `json:"categories,omitempty"`
	Error        string              `json:"error,omitempty"`
	ErrorDetails *fortinet.ErrorInfo `json:"error_details,omitempty"`
	Attempts     []string            `json:"attempted_devices,omitempty"`
	// AttemptErrors holds one short line per failed or skipped source.
	AttemptErrors []string `json:"attempt_errors,omitempty"`
	// Selection says why the rating FortiGate was used (configured rating
	// device or requested device); Account names the FortiManager account.
	Selection string `json:"selection,omitempty"`
	Account   string `json:"account,omitempty"`
	// RatedAt is when the FortiGate rated the URL; Cached marks a rating
	// reused from an earlier call within ratingCacheTTL.
	RatedAt time.Time `json:"rated_at"`
	Cached  bool      `json:"cached,omitempty"`
}

// ratingCacheTTL bounds how long a live FortiGuard rating is reused.
// Categories change rarely; a recategorisation request shows up after
// this time or after refresh_inventory.
const ratingCacheTTL = 15 * time.Minute

type ratingCacheEntry struct {
	created  time.Time
	evidence RatingEvidence
}

type CategoryFilterEvidence struct {
	EntryID  int    `json:"entry_id,omitempty"`
	Category string `json:"category"`
	Action   string `json:"action"`
	ViaGroup string `json:"via_group,omitempty"`
	Implicit bool   `json:"implicit,omitempty"`
}

type URLFilterEvidence struct {
	Table   string   `json:"table"`
	EntryID int      `json:"entry_id"`
	Pattern string   `json:"pattern"`
	Type    string   `json:"type"`
	Action  string   `json:"action"`
	Exempt  []string `json:"exempt,omitempty"`
}

type LocalRatingEvidence struct {
	URL        string        `json:"url"`
	Categories []CategoryRef `json:"categories"`
}

type WebFilterPolicyUsage struct {
	WebFilterProfile string `json:"webfilter_profile,omitempty"`
	groupMissing     bool
	Package          string                   `json:"package"`
	Table            string                   `json:"table"`
	PolicyID         int                      `json:"policy_id"`
	Name             string                   `json:"name,omitempty"`
	Action           string                   `json:"action,omitempty"`
	Via              string                   `json:"via"`
	SSLSSHProfile    string                   `json:"ssl_ssh_profile,omitempty"`
	InstallOn        []fortinet.PackageMember `json:"install_on,omitempty"`
	Devices          []string                 `json:"devices,omitempty"`
	devices          []WebFilterDevice
}

// WebFilterDevice is one device VDOM that receives a profile through a
// policy package, with FortiManager's stored synchronization state.
type WebFilterDevice struct {
	Device           string `json:"device"`
	VDOM             string `json:"vdom,omitempty"`
	Package          string `json:"package"`
	PackageStatus    string `json:"package_status,omitempty"`
	ConfigStatus     string `json:"config_status,omitempty"`
	ConnectionStatus string `json:"connection_status,omitempty"`
}

type WebFilterProfileResult struct {
	urlUnknown, categoryUnknown bool
	Profile                     string                   `json:"profile"`
	ADOM                        string                   `json:"adom"`
	Source                      string                   `json:"source"`
	Manager                     string                   `json:"fortimanager_profile"`
	Decision                    string                   `json:"decision"`
	Reason                      string                   `json:"reason"`
	CategorySource              string                   `json:"category_source,omitempty"`
	EffectiveCategories         []CategoryRef            `json:"effective_categories,omitempty"`
	FortiGuardFiltering         string                   `json:"fortiguard_filtering"`
	CategoryFilters             []CategoryFilterEvidence `json:"category_filters,omitempty"`
	URLFilter                   *URLFilterEvidence       `json:"url_filter,omitempty"`
	URLFilterTable              string                   `json:"url_filter_table,omitempty"`
	LocalRating                 *LocalRatingEvidence     `json:"local_rating,omitempty"`
	InspectionMode              string                   `json:"inspection_mode,omitempty"`
	Policies                    []WebFilterPolicyUsage   `json:"policies,omitempty"`
	Devices                     []WebFilterDevice        `json:"devices,omitempty"`
	Warnings                    []string                 `json:"warnings,omitempty"`
}

type WebFilterSummary struct {
	Blocked           []string `json:"blocked"`
	Allowed           []string `json:"allowed"`
	Conditional       []string `json:"conditional"`
	Unknown           []string `json:"unknown"`
	UnusedProfiles    []string `json:"unused_profiles,omitempty"`
	NotOnDevice       []string `json:"not_on_device,omitempty"`
	ProfilesEvaluated int      `json:"profiles_evaluated"`
	PackagesEvaluated int      `json:"packages_evaluated"`
	PoliciesEvaluated int      `json:"policies_evaluated"`
}

// Coverage separates the dependencies of a profile decision from evidence
// that the profile is actually referenced by a policy in scope.
type WebFilterCoverage struct {
	Profiles        string `json:"profiles"`
	URLRules        string `json:"url_rules"`
	CategoryActions string `json:"category_actions"`
	PolicyUsage     string `json:"policy_usage"`
}

type WebFilterCheckOutput struct {
	Coverage    WebFilterCoverage        `json:"coverage"`
	Candidates  []WebFilterPolicyUsage   `json:"policy_candidates,omitempty"`
	Query       CheckWebFilterInput      `json:"query"`
	Host        string                   `json:"host,omitempty"`
	Path        string                   `json:"path,omitempty"`
	Categories  []CategoryRef            `json:"categories,omitempty"`
	SnapshotAt  time.Time                `json:"inventory_snapshot_at"`
	Profiles    []WebFilterProfileResult `json:"profiles"`
	Summary     WebFilterSummary         `json:"summary"`
	Errors      []inventory.RefreshError `json:"errors,omitempty"`
	Warnings    []string                 `json:"warnings,omitempty"`
	Limitations []string                 `json:"limitations"`
	// Complete also requires a resolved rule identity when one was requested.
	Complete bool `json:"complete"`
}

// webFilterConfig is one ADOM's (or the global ADOM's) stored web filter
// configuration. Global entries carry no packages or policies.
type webFilterConfig struct {
	created       time.Time
	profiles      []fortinet.WebFilterProfile
	tables        []fortinet.URLFilterTable
	localRatings  []fortinet.LocalRating
	localCategory []fortinet.LocalCategory
	groups        []fortinet.ProfileGroup
	packages      []fortinet.PolicyPackage
	// policies maps policy table (policy, policy6, security-policy,
	// proxy-policy) to package name to policies.
	policies       map[string]map[string][]fortinet.FirewallPolicy
	fmgCategories  map[int]string
	errors         []inventory.RefreshError
	warnings       []string
	packagesFailed bool
	// usagePending marks a per-call view whose policy reads are still
	// running; profile decisions are valid but usage is not known yet.
	usagePending bool
}

// webFilterLoad is one background read of an ADOM's configuration and the
// policies of the packages in scope. Concurrent lookups share it, and its
// results land in the caches even when the caller stopped waiting.
type webFilterLoad struct {
	epoch       uint64
	configReady chan struct{}
	done        chan struct{}
	config      *webFilterConfig
	policies    policySet
}

// policySet holds the policies of the packages in scope, per policy table.
type policySet struct {
	tables   map[string]map[string][]fortinet.FirewallPolicy
	packages []fortinet.PolicyPackage
	failed   bool
	errors   []inventory.RefreshError
	warnings []string
}

// policyTables lists the tables that can apply a web filter profile, in
// reporting order.
var policyTableNames = []string{"policy", "policy6", "security-policy", "proxy-policy"}

func (c *webFilterConfig) policyCount() int {
	count := 0
	for _, packages := range c.policies {
		for _, policies := range packages {
			count += len(policies)
		}
	}
	return count
}

type fortiGateCategoryEntry struct {
	created time.Time
	names   map[int]string
}

type packageStatusEntry struct {
	created time.Time
	status  fortinet.PackageStatus
	found   bool
}

type webFilterCaches struct {
	mu         sync.Mutex
	loads      map[string]*webFilterLoad
	config     map[string]*webFilterConfig
	categories map[string]fortiGateCategoryEntry
	status     map[string]packageStatusEntry
	ratings    map[string]ratingCacheEntry
}

func newWebFilterCaches() *webFilterCaches {
	return &webFilterCaches{loads: make(map[string]*webFilterLoad), config: make(map[string]*webFilterConfig), categories: make(map[string]fortiGateCategoryEntry), status: make(map[string]packageStatusEntry), ratings: make(map[string]ratingCacheEntry)}
}

func (c *webFilterCaches) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config = make(map[string]*webFilterConfig)
	c.categories = make(map[string]fortiGateCategoryEntry)
	c.status = make(map[string]packageStatusEntry)
	c.ratings = make(map[string]ratingCacheEntry)
}

// RateURL returns the live FortiGuard category of a URL through the
// FortiManager proxy (see liveRating for the device order).
func (s *Service) RateURL(ctx context.Context, input RateURLInput) (RateURLOutput, error) {
	input.URL = strings.TrimSpace(input.URL)
	input.Profile = strings.TrimSpace(input.Profile)
	input.ADOM = strings.TrimSpace(input.ADOM)
	input.Device = strings.TrimSpace(input.Device)
	input.VDOM = strings.TrimSpace(input.VDOM)
	target, err := parseWebTarget(input.URL)
	if err != nil {
		return RateURLOutput{}, err
	}
	if s.store == nil {
		return RateURLOutput{}, fmt.Errorf("inventory store is not configured")
	}
	manager, err := s.managerForScope(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return RateURLOutput{}, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	snapshot := s.store.Snapshot()
	choices, err := s.ratingDeviceChoices(manager.Name(), snapshot, ratingScope{Device: input.Device, ADOM: input.ADOM, VDOM: input.VDOM})
	if err != nil {
		return RateURLOutput{}, err
	}
	// Local URL rules use the original query. The proxy and rating cache
	// receive only the escaped path, never a query, fragment or user info.
	path, _, _ := strings.Cut(target.Path, "?")
	if path == "/" {
		path = ""
	}
	input.URL = target.Host + path
	output := RateURLOutput{Query: input, Host: target.Host, Path: path}
	if snapshot.GeneratedAt.IsZero() {
		output.Warnings = append(output.Warnings, inventory.NotReadyMessage(snapshot)+" The device ADOM is resolved from inventory; pass adom meanwhile.")
	}
	output.Rating = s.liveRating(ctx, manager.Name(), choices, input.URL, staticCategoryNames())
	category, unresolved := categoryIDs(output.Rating.Categories)
	if len(unresolved) > 0 {
		output.Warnings = append(output.Warnings, fmt.Sprintf("No verified ID for %q. Category actions for these ratings remain unknown.", strings.Join(unresolved, ", ")))
	}
	if category != "" {
		output.NextStep = fmt.Sprintf("Call check_web_filter with category %q and the original URL for each FortiGate that filters the user's traffic.", category)
	} else if len(unresolved) > 0 {
		output.NextStep = "Call check_web_filter with only the original URL for each FortiGate that filters the user's traffic. Omit category."
	}
	return output, nil
}

func staticCategoryNames() map[int]CategoryRef {
	names := make(map[int]CategoryRef)
	for id, category := range fortinet.StaticCategories() {
		names[id] = CategoryRef{ID: id, Name: category.Name, Group: category.Group, NameSource: "static_table"}
	}
	return names
}

func resolveRequestedCategories(value string, names map[int]CategoryRef) ([]int, error) {
	known := make(map[string]int)
	for id, category := range names {
		if category.NameSource == "fortigate" {
			known[strings.ToLower(strings.TrimSpace(category.Name))] = id
		}
	}
	var ids []int
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if id, err := strconv.Atoi(part); err == nil {
			if id < 0 || id > 255 {
				return nil, fmt.Errorf("category %d is outside the FortiGuard id range 0-255", id)
			}
			ids = append(ids, id)
			continue
		}
		if category, ok := fortinet.StaticCategoryByName(part); ok {
			ids = append(ids, category.ID)
			continue
		}
		if id, ok := known[strings.ToLower(part)]; ok {
			ids = append(ids, id)
			continue
		}
		return nil, fmt.Errorf("unknown FortiGuard category %q; pass a verified numeric ID or omit category and supply the original URL", part)
	}
	return uniqueInts(ids), nil
}

func uniqueInts(values []int) []int {
	seen := make(map[int]bool, len(values))
	result := make([]int, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

// CheckWebFilter explains how every web filter profile in scope treats a
// FortiGuard category and, when url is given, the URL's static URL filter
// entries and local rating overrides, and where each profile is applied.
// It reads only FortiManager configuration; get the category with RateURL.
func (s *Service) CheckWebFilter(ctx context.Context, input CheckWebFilterInput) (WebFilterCheckOutput, error) {
	input.Category = strings.TrimSpace(input.Category)
	input.URL = strings.TrimSpace(input.URL)
	input.Profile = strings.TrimSpace(input.Profile)
	input.ADOM = strings.TrimSpace(input.ADOM)
	input.Device = strings.TrimSpace(input.Device)
	input.VDOM = strings.TrimSpace(input.VDOM)
	input.Package = strings.TrimSpace(input.Package)
	input.Table = strings.TrimSpace(input.Table)
	if input.Table != "" && !slices.Contains(policyTableNames, input.Table) {
		return WebFilterCheckOutput{}, fmt.Errorf("table must be one of %s", strings.Join(policyTableNames, ", "))
	}
	if input.PolicyID == 0 && (input.Package != "" || input.Table != "") {
		return WebFilterCheckOutput{}, fmt.Errorf("package and table require policy_id and device")
	}
	if input.Category == "" && input.URL == "" {
		return WebFilterCheckOutput{}, fmt.Errorf("category or url is required: get the category with rate_url and pass it, together with the url for URL-specific rules")
	}
	if input.PolicyID < 0 || input.PolicyID > 0 && input.Device == "" {
		return WebFilterCheckOutput{}, fmt.Errorf("a positive policy_id needs device, and may need package and table")
	}
	var target webTarget
	if input.URL != "" {
		parsed, err := parseWebTarget(input.URL)
		if err != nil {
			return WebFilterCheckOutput{}, err
		}
		target = parsed
	}
	if s.store == nil {
		return WebFilterCheckOutput{}, fmt.Errorf("inventory store is not configured")
	}
	manager, err := s.managerForScope(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return WebFilterCheckOutput{}, err
	}
	reader, ok := manager.(fortinet.WebFilterReader)
	if !ok {
		return WebFilterCheckOutput{}, fmt.Errorf("FortiManager profile %q does not support web filter reads", manager.Name())
	}
	// Answer within the request timeout. Reads that take longer continue in
	// background load jobs and fill the caches for the next check.
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	snapshot := s.store.Snapshot()
	output := WebFilterCheckOutput{
		Query:      input,
		Host:       target.Host,
		Path:       target.Path,
		SnapshotAt: snapshot.GeneratedAt,
		Profiles:   []WebFilterProfileResult{},
		Limitations: []string{
			"Decisions come from configuration stored in FortiManager; package_status and config_status show FortiManager's stored synchronization state, not a live test on each FortiGate.",
			"For HTTPS, category and URL matching apply to the server name unless the policy's SSL/SSH inspection profile performs deep inspection; path-based rules need deep inspection.",
			"Quotas, override permissions, authentication, schedules, DNS filter, and application control are not evaluated.",
		},
	}
	if snapshot.GeneratedAt.IsZero() {
		output.Warnings = append(output.Warnings, inventory.NotReadyMessage(snapshot)+" Profile decisions are still evaluated; device assignment needs inventory.")
	}
	if input.URL == "" {
		output.Warnings = append(output.Warnings, "No url given: static URL filter entries and FortiGuard local rating overrides, which match the URL itself, were not evaluated. Pass url for the complete decision on a concrete site.")
	}
	adoms, err := s.webFilterADOMs(manager, snapshot, input.ADOM)
	if err != nil {
		return output, err
	}
	if input.ADOM != "" && !snapshotHasADOM(snapshot, manager.Name(), input.ADOM) {
		output.Warnings = append(output.Warnings, fmt.Sprintf("ADOM %q is not in the current inventory of profile %q (known: %s); reads may fail if the name is wrong.", input.ADOM, manager.Name(), strings.Join(snapshotADOMs(snapshot, manager.Name()), ", ")))
	}
	var packageScope []string
	if input.Device != "" {
		selected, err := scopedWebDevice(snapshot, manager.Name(), input.ADOM, input.Device)
		if err != nil {
			return output, err
		}
		if selected == nil {
			if snapshot.GeneratedAt.IsZero() {
				return output, errors.New(inventory.NotReadyMessage(snapshot))
			}
			return output, fmt.Errorf("device %q is not inventoried in the selected profile and ADOM; verify profile, adom and device", input.Device)
		}
		if input.VDOM != "" && len(selected.VDOMs) > 0 && !slices.Contains(selected.VDOMs, input.VDOM) {
			return output, fmt.Errorf("vdom %q is not inventoried on device %q", input.VDOM, input.Device)
		}
		adoms = []string{selected.ADOM}
		packageScope = append([]string{}, packageNamesForCandidate(*selected, input.VDOM)...)
		if input.Package != "" {
			if !slices.Contains(packageScope, input.Package) {
				return output, fmt.Errorf("package is not assigned in the selected device and VDOM scope")
			}
			packageScope = []string{input.Package}
		}
		sort.Strings(packageScope)
	}

	names := staticCategoryNames()
	if input.Device != "" {
		key := s.deviceCachePrefix() + ratingChoice{profile: manager.Name(), adom: adoms[0], device: input.Device, vdom: routeVDOM(input.VDOM)}.key()
		s.webFilter.mu.Lock()
		entry, ok := s.webFilter.categories[key]
		s.webFilter.mu.Unlock()
		if ok && time.Since(entry.created) < fortiGateCategoryTTL {
			for id, name := range entry.names {
				names[id] = CategoryRef{ID: id, Name: name, Group: names[id].Group, NameSource: "fortigate"}
			}
		}
	}
	requestedIDs, err := resolveRequestedCategories(input.Category, names)
	if err != nil {
		return output, err
	}
	if len(requestedIDs) == 0 {
		output.Warnings = append(output.Warnings, "No category given: category actions are reported as unknown unless a URL filter entry or local rating override decides. Get the category with rate_url.")
	}
	ratingIDs := requestedIDs
	ratingSource := "none"
	if len(requestedIDs) > 0 {
		ratingSource = "requested_category"
	}
	for _, id := range requestedIDs {
		output.Categories = append(output.Categories, resolveCategory(id, names))
	}

	loads := make([]*webFilterLoad, len(adoms))
	for index, adom := range adoms {
		loads[index] = s.webFilterLoadFor(reader, manager, adom, packageScope, input.Table, snapshot.GeneratedAt)
	}
	for _, load := range loads {
		select {
		case <-load.done:
		case <-ctx.Done():
		}
	}
	coverage := &output.Coverage
	*coverage = WebFilterCoverage{Profiles: "complete", URLRules: "complete", CategoryActions: "complete", PolicyUsage: "complete"}
	if input.URL == "" {
		coverage.URLRules = "not_requested"
	}
	if snapshot.GeneratedAt.IsZero() {
		coverage.PolicyUsage = "unknown"
	}
	output.Summary.Unknown = []string{}
	var global *webFilterConfig
	loadGlobal := func() *webFilterConfig {
		if global == nil {
			global = s.globalWebFilterConfig(ctx, reader, manager.Name())
			appendUniqueStrings(&output.Warnings, global.warnings...)
			output.Errors = append(output.Errors, global.errors...)
		}
		return global
	}

	for index, adom := range adoms {
		config, ready := loads[index].view()
		if !ready {
			coverage.Profiles, coverage.PolicyUsage, coverage.CategoryActions = "unknown", "unknown", "unknown"
			if input.URL != "" {
				coverage.URLRules = "unknown"
			}
			output.Warnings = append(output.Warnings, fmt.Sprintf("Web filter configuration of ADOM %s is still being read from FortiManager; repeat the lookup shortly, the reads continue in the background.", adom))
			continue
		}
		output.Errors = append(output.Errors, config.errors...)
		appendUniqueStrings(&output.Warnings, config.warnings...)
		if packageScopeUnavailable(snapshot, manager.Name(), adom) || packageScope != nil && !config.usagePending && len(config.packages) < len(packageScope) {
			config.packagesFailed = true
			output.Warnings = append(output.Warnings, "Device package assignments could not be verified against the current ADOM inventory. Refresh inventory before drawing conclusions.")
		}
		output.Summary.PackagesEvaluated += len(config.packages)
		switch {
		case config.usagePending:
			coverage.PolicyUsage = "unknown"
			output.Warnings = append(output.Warnings, fmt.Sprintf("Policy usage in ADOM %s is still being read; profile evidence may be available, but policies and devices are missing. Repeat the lookup shortly for them.", adom))
		case config.packagesFailed:
			coverage.PolicyUsage = "unknown"
			output.Warnings = append(output.Warnings, fmt.Sprintf("Policy usage in ADOM %s could not be verified completely because package or policy reads failed; see errors.", adom))
		}
		output.Summary.PoliciesEvaluated += config.policyCount()
		adomNames := cloneCategoryNames(names)
		for id, name := range config.fmgCategories {
			adomNames[id] = CategoryRef{ID: id, Name: name, Group: adomNames[id].Group, NameSource: "fortimanager"}
		}
		for _, local := range config.localCategory {
			if local.ID != 0 {
				adomNames[local.ID] = CategoryRef{ID: local.ID, Name: local.Description, Group: "Local Categories", NameSource: "local_category"}
			}
		}

		// Profiles referenced by policies or tables referenced by profiles
		// that the ADOM does not hold come from the global ADOM.
		groups := config.groups
		profiles := make([]fortinet.WebFilterProfile, 0, len(config.profiles))
		sources := make(map[string]string, len(config.profiles))
		for _, profile := range config.profiles {
			profiles = append(profiles, profile)
			sources[profile.Name] = "adom"
		}
		usage := webFilterPolicyUsage(config, groups, snapshot, manager.Name(), adom, input)
		if missingProfileGroup(usage) && !config.failedStage("list_profile_groups") {
			groups = append(slices.Clone(groups), loadGlobal().groups...)
			usage = webFilterPolicyUsage(config, groups, snapshot, manager.Name(), adom, input)
		}
		if config.failedStage("list_webfilter_profiles") {
			coverage.Profiles = "unknown"
		}
		if missingProfileGroup(usage) {
			coverage.Profiles, coverage.PolicyUsage = "unknown", "unknown"
			output.Warnings = append(output.Warnings, fmt.Sprintf("A referenced profile group in %s could not be resolved. Its web filtering is unknown.", adom))
		}
		var missingProfiles []string
		for name, refs := range usage {
			if name != "" && sources[name] == "" {
				missingProfiles = append(missingProfiles, name)
			}
			for _, ref := range refs {
				if input.PolicyID != 0 {
					output.Candidates = append(output.Candidates, ref)
				}
				if len(ref.devices) == 0 && input.Device != "" {
					coverage.PolicyUsage = "unknown"
				}
			}
		}
		sort.Strings(missingProfiles)
		var globalProfiles []fortinet.WebFilterProfile
		if len(missingProfiles) > 0 && !config.failedStage("list_webfilter_profiles") {
			globalProfiles = loadGlobal().profiles
		}
		for _, name := range missingProfiles {
			for _, profile := range globalProfiles {
				if profile.Name == name {
					profiles = append(profiles, profile)
					sources[name] = "global"
					break
				}
			}
			if sources[name] == "" {
				coverage.Profiles = "unknown"
				output.Summary.Unknown = append(output.Summary.Unknown, name+" ("+adom+")")
				output.Warnings = append(output.Warnings, fmt.Sprintf("Web filter profile %q referenced in ADOM %s could not be resolved. Filtering is unknown.", name, adom))
			}
		}

		tables := config.tables
		canReadGlobalTables := input.URL != "" && !config.failedStage("list_urlfilter_tables")
		for _, profile := range profiles {
			label := profile.Name + " (" + adom + ")"
			policies := usage[profile.Name]
			if input.Device != "" && !config.usagePending && len(policies) == 0 {
				if input.PolicyID == 0 && !config.packagesFailed {
					output.Summary.NotOnDevice = append(output.Summary.NotOnDevice, label)
				}
				continue
			}
			if input.PolicyID > 0 && config.usagePending {
				continue
			}
			if canReadGlobalTables && profile.URLFilterTable != "" && findURLFilterTable(tables, profile.URLFilterTable) == nil {
				tables = append(slices.Clone(tables), loadGlobal().tables...)
				canReadGlobalTables = false
			}
			result := evaluateWebFilterProfile(profile, tables, config, target, ratingIDs, ratingSource, adomNames)
			result.ADOM = adom
			result.Manager = manager.Name()
			result.Source = sources[profile.Name]
			if result.urlUnknown {
				coverage.URLRules = "unknown"
			}
			if result.categoryUnknown {
				coverage.CategoryActions = "unknown"
			}
			result.Policies = policies
			result.Devices = usageDeviceUnion(policies)
			// Unused profiles are listed once in the summary rather than with a
			// warning on each profile.
			if len(policies) == 0 && !config.packagesFailed && !config.usagePending {
				output.Summary.UnusedProfiles = append(output.Summary.UnusedProfiles, label)
			}
			output.Profiles = append(output.Profiles, result)
		}
		if ctx.Err() == nil {
			s.attachPackageStatus(ctx, manager, adom, output.Profiles, &output.Warnings)
		}
	}

	output.Summary.ProfilesEvaluated = len(output.Profiles)
	if input.PolicyID > 0 && coverage.PolicyUsage == "complete" {
		switch len(output.Candidates) {
		case 0:
			coverage.PolicyUsage = "unknown"
			output.Warnings = append(output.Warnings, fmt.Sprintf("Policy %d was not found in the selected assignment. Verify package, table and installation.", input.PolicyID))
		case 1:
			output.Candidates = nil
		default:
			coverage.PolicyUsage = "unknown"
			sort.SliceStable(output.Candidates, func(i, j int) bool {
				a, b := output.Candidates[i], output.Candidates[j]
				if a.Package != b.Package {
					return a.Package < b.Package
				}
				return a.Table < b.Table
			})
			output.Warnings = append(output.Warnings, "The policy ID identifies several rules. Profiles are candidates. Specify the exact package and table before attributing filtering.")
		}
	}
	if coverage.Profiles == "unknown" || input.PolicyID > 0 && coverage.PolicyUsage == "unknown" && len(output.Profiles) == 0 {
		coverage.CategoryActions = "unknown"
		if input.URL != "" {
			coverage.URLRules = "unknown"
		}
	}
	if coverage.Profiles != "complete" || coverage.PolicyUsage != "complete" {
		output.Summary.UnusedProfiles, output.Summary.NotOnDevice = nil, nil
	}
	output.Complete = coverage.Profiles == "complete" && coverage.PolicyUsage == "complete" && coverage.URLRules != "unknown" && coverage.CategoryActions == "complete"
	output.Summary.Blocked, output.Summary.Allowed, output.Summary.Conditional = []string{}, []string{}, []string{}
	for _, result := range output.Profiles {
		label := result.Profile + " (" + result.ADOM + ")"
		switch result.Decision {
		case "blocked":
			output.Summary.Blocked = append(output.Summary.Blocked, label)
		case "allowed", "monitored", "exempt":
			output.Summary.Allowed = append(output.Summary.Allowed, label)
		case "warning", "authenticate":
			output.Summary.Conditional = append(output.Summary.Conditional, label)
		default:
			output.Summary.Unknown = append(output.Summary.Unknown, label)
		}
	}
	if len(output.Profiles) == 0 && input.PolicyID > 0 && output.Complete {
		output.Warnings = append(output.Warnings, fmt.Sprintf("Policy %d on %s has no enabled web filter profile in the selected configuration. Check installation and running state separately.", input.PolicyID, input.Device))
	} else if len(output.Profiles) == 0 {
		if !output.Complete {
			// Reads failed, so "no profile" is not a finding about the
			// configuration.
			output.Warnings = append(output.Warnings, "Filtering remains unknown. Review unresolved dependencies and scope before concluding that no profile applies.")
		} else if input.Device != "" {
			output.Warnings = append(output.Warnings, fmt.Sprintf("No enabled policy in the selected packages applies a web filter profile on %s. Verify running configuration separately.", input.Device))
		} else {
			output.Warnings = append(output.Warnings, "No web filter profiles were read in the selected scope; check errors and the ADOM selection.")
		}
	}
	return output, nil
}

func scopedWebDevice(snapshot inventory.Snapshot, profile, adom, name string) (*fortinet.Device, error) {
	var selected *fortinet.Device
	for i := range snapshot.Devices {
		device := &snapshot.Devices[i]
		if device.Profile != profile || device.Name != name || adom != "" && device.ADOM != adom {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("device %q is ambiguous in profile %q; specify adom", name, profile)
		}
		selected = device
	}
	return selected, nil
}

func (c *webFilterConfig) failedStage(stage string) bool {
	for _, err := range c.errors {
		if err.Stage == stage {
			return true
		}
	}
	return false
}

func missingProfileGroup(usage map[string][]WebFilterPolicyUsage) bool {
	for _, p := range usage[""] {
		if p.groupMissing {
			return true
		}
	}
	return false
}

func usageDeviceUnion(policies []WebFilterPolicyUsage) []WebFilterDevice {
	seen := make(map[string]bool)
	var result []WebFilterDevice
	for _, policy := range policies {
		for _, target := range policy.devices {
			key := target.Device + "/" + target.VDOM + "/" + target.Package
			if seen[key] {
				continue
			}
			seen[key] = true
			result = append(result, target)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Device != result[j].Device {
			return result[i].Device < result[j].Device
		}
		return result[i].VDOM < result[j].VDOM
	})
	return result
}

// attachPackageStatus fills FortiManager's stored package installation state
// for the reported devices of one ADOM, reading at most
// maxPackageStatusReads device VDOMs and caching results.
func (s *Service) attachPackageStatus(ctx context.Context, manager fortinet.Manager, adom string, results []WebFilterProfileResult, warnings *[]string) {
	reader, ok := manager.(fortinet.PackageStatusReader)
	if !ok {
		return
	}
	wanted := make(map[string]fortinet.PackageMember)
	for _, result := range results {
		if result.ADOM != adom {
			continue
		}
		for _, device := range result.Devices {
			vdom := routeVDOM(device.VDOM)
			wanted[device.Device+"/"+vdom] = fortinet.PackageMember{Device: device.Device, VDOM: vdom}
		}
	}
	if len(wanted) == 0 {
		return
	}
	epoch := s.cacheEpoch.Load()
	prefix := s.deviceCachePrefix() + manager.Name() + "\x00" + adom + "\x00"
	statuses := make(map[string]fortinet.PackageStatus, len(wanted))
	missing := make([]fortinet.PackageMember, 0, len(wanted))
	keys := make([]string, 0, len(wanted))
	for key := range wanted {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	s.webFilter.mu.Lock()
	for _, key := range keys {
		if entry, cached := s.webFilter.status[prefix+key]; cached && time.Since(entry.created) < webFilterConfigTTL {
			if entry.found {
				statuses[key] = entry.status
			}
			continue
		}
		missing = append(missing, wanted[key])
	}
	s.webFilter.mu.Unlock()
	if len(missing) > maxPackageStatusReads {
		*warnings = append(*warnings, fmt.Sprintf("Package status was read for %d of %d device VDOMs in ADOM %s; scope the lookup with device for complete status.", maxPackageStatusReads, len(missing), adom))
		missing = missing[:maxPackageStatusReads]
	}
	if len(missing) > 0 {
		memberKey := make([]string, len(missing))
		for i, member := range missing {
			memberKey[i] = member.Device + "/" + member.VDOM
		}
		shared, flightErr := s.sharedRead(ctx, "pkgstatus\x00"+prefix+strings.Join(memberKey, ","), func() (any, error) {
			return readPackageStatuses(ctx, reader, adom, missing)
		})
		var read packageStatusRead
		err := flightErr
		if flightErr == nil {
			read, _ = shared.(packageStatusRead)
		}
		if err != nil {
			*warnings = append(*warnings, fmt.Sprintf("Package installation status in ADOM %s unavailable: %v; config_status from inventory is shown instead.", adom, err))
		}
		now := time.Now()
		s.webFilter.mu.Lock()
		if s.cacheWriteAllowed(epoch) && err == nil {
			evictOlderThan(s.webFilter.status, webFilterConfigTTL, func(entry packageStatusEntry) time.Time { return entry.created })
		}
		for _, member := range missing {
			key := member.Device + "/" + member.VDOM
			if failure, failed := read.failures[key]; failed {
				// Never cache or display a failure as the installed state.
				*warnings = append(*warnings, fmt.Sprintf("Package installation status for %s in ADOM %s unavailable: %v.", key, adom, failure))
				continue
			}
			status, found := read.statuses[key]
			if found {
				statuses[key] = status
			}
			if err == nil && s.cacheWriteAllowed(epoch) {
				s.webFilter.status[prefix+key] = packageStatusEntry{created: now, status: status, found: found}
			}
		}
		s.webFilter.mu.Unlock()
	}
	for index := range results {
		if results[index].ADOM != adom {
			continue
		}
		for deviceIndex := range results[index].Devices {
			device := &results[index].Devices[deviceIndex]
			status, found := statuses[device.Device+"/"+routeVDOM(device.VDOM)]
			if !found {
				continue
			}
			if status.Package == "" || status.Package != device.Package || status.Device != device.Device || routeVDOM(status.VDOM) != routeVDOM(device.VDOM) {
				appendUniqueStrings(warnings, fmt.Sprintf("Stored status for %s/%s in ADOM %s names package %q. Installation of %q is unverified.", device.Device, device.VDOM, adom, status.Package, device.Package))
				continue
			}
			device.PackageStatus = status.Status
		}
	}
}

func snapshotHasADOM(snapshot inventory.Snapshot, profile, adom string) bool {
	for _, record := range snapshot.ADOMs {
		if record.Profile == profile && record.ADOM.Name == adom {
			return true
		}
	}
	return false
}

func snapshotADOMs(snapshot inventory.Snapshot, profile string) []string {
	names := make([]string, 0)
	for _, record := range snapshot.ADOMs {
		if record.Profile == profile {
			names = append(names, record.ADOM.Name)
		}
	}
	if len(names) == 0 {
		return []string{"none"}
	}
	return names
}

func (s *Service) webFilterADOMs(manager fortinet.Manager, snapshot inventory.Snapshot, requested string) ([]string, error) {
	if requested != "" {
		if err := s.validateManagerADOM(manager, requested); err != nil {
			return nil, err
		}
		return []string{requested}, nil
	}
	adoms := make([]string, 0)
	for _, record := range snapshot.ADOMs {
		if record.Profile == manager.Name() && s.profileAllowsADOM(manager.Name(), record.ADOM.Name) {
			adoms = append(adoms, record.ADOM.Name)
		}
	}
	if len(adoms) == 0 {
		for _, configured := range s.cfg.Profiles {
			if configured.Name == manager.Name() {
				adoms = append(adoms, configured.ADOMs...)
			}
		}
	}
	adoms = uniqueStrings(adoms)
	if len(adoms) == 0 {
		return nil, fmt.Errorf("no ADOM is known for FortiManager profile %q; specify adom or run refresh_inventory", manager.Name())
	}
	return adoms, nil
}

// liveRating obtains the FortiGuard category through the FortiManager
// proxy from the configured rating FortiGate (rating.device) or, when none
// is configured or it cannot answer, from the FortiGate given in the
// request. The agent chooses that device by tracing the user's traffic
// (SYSTEM.md); the tool never picks an arbitrary device.
func (s *Service) liveRating(ctx context.Context, profile string, choices []ratingChoice, rateTarget string, names map[int]CategoryRef) RatingEvidence {
	evidence := RatingEvidence{Source: "none", Profile: profile}
	epoch := s.cacheEpoch.Load()
	// Resolve scope before cache lookup, including the fallback path.
	generation := s.deviceCachePrefix()
	cacheKey := generation + profile + "\x00" + rateTarget
	for _, choice := range choices {
		cacheKey += "\x00" + choice.key()
	}
	s.webFilter.mu.Lock()
	cached, hit := s.webFilter.ratings[cacheKey]
	s.webFilter.mu.Unlock()
	if hit && time.Since(cached.created) < ratingCacheTTL {
		reused := cached.evidence
		reused.Cached = true
		return reused
	}
	if len(choices) == 0 {
		evidence.Error = "No FortiGate is selected for the FortiGuard rating: pass device (the FortiGate the user's traffic to this URL passes, found by tracing the source as described in the investigation instructions) or configure rating.device."
		return evidence
	}
	var lastErr error
	for _, choice := range choices {
		label := choice.profile + ":" + choice.adom + "/" + choice.device
		if choice.vdom != "root" {
			label += "/" + choice.vdom
		}
		evidence.Attempts = append(evidence.Attempts, label)
		if choice.skip != "" {
			evidence.AttemptErrors = append(evidence.AttemptErrors, label+": "+choice.skip)
			continue
		}
		proxy, account, err := s.ratingProxyFor(choice.profile)
		if err != nil {
			lastErr = err
			evidence.AttemptErrors = append(evidence.AttemptErrors, label+": "+err.Error())
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, ratingAttemptTimeout)
		rating, err := proxy.LookupURLRating(attemptCtx, choice.adom, choice.device, choice.vdom, rateTarget)
		timedOut := attemptCtx.Err() != nil && ctx.Err() == nil
		cancel()
		if err != nil {
			lastErr = err
			reason := shortRatingReason(err)
			if timedOut || fortinet.DescribeError(err).Kind == fortinet.ErrorKindTimeout {
				reason = fmt.Sprintf("no answer within %s: the FortiGate did not complete the FortiGuard lookup; check its FortiGuard connectivity and web filter license (proxy GET /api/v2/monitor/system/fortiguard/server-info and /api/v2/monitor/license/status)", ratingAttemptTimeout)
				lastErr = fmt.Errorf("FortiGuard rating via %s timed out: %s", label, reason)
			}
			evidence.AttemptErrors = append(evidence.AttemptErrors, label+" ("+account+"): "+reason)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		evidence.Source, evidence.Selection, evidence.Account = "live_fortigate", choice.selection, account
		evidence.Profile, evidence.ADOM, evidence.Device, evidence.VDOM, evidence.Resource = choice.profile, choice.adom, choice.device, choice.vdom, rating.Resource
		key := generation + choice.key()
		adom, device, vdom := choice.adom, choice.device, choice.vdom
		namesCtx, cancelNames := context.WithTimeout(ctx, ratingAttemptTimeout)
		s.applyRating(&evidence, rating, s.cachedCategoryNames(namesCtx, key, func(ctx context.Context) (map[int]string, error) {
			return proxy.ListFortiGateCategories(ctx, adom, device, vdom)
		}), names)
		cancelNames()
		evidence.RatedAt = time.Now()
		if len(evidence.Categories) > 0 {
			s.webFilter.mu.Lock()
			if s.cacheWriteAllowed(epoch) {
				evictOlderThan(s.webFilter.ratings, ratingCacheTTL, func(entry ratingCacheEntry) time.Time { return entry.created })
				s.webFilter.ratings[cacheKey] = ratingCacheEntry{created: evidence.RatedAt, evidence: evidence}
			}
			s.webFilter.mu.Unlock()
		}
		return evidence
	}
	if lastErr != nil {
		info := fortinet.DescribeError(lastErr)
		evidence.Error = info.Message
		if info.Hint != "" {
			evidence.Error += " Hint: " + info.Hint
		}
		evidence.ErrorDetails = &info
	} else {
		evidence.Error = "No selected rating FortiGate could answer; see attempt_errors."
	}
	return evidence
}

type ratingChoice struct {
	profile, adom, device, vdom string
	selection                   string
	skip                        string
}

func (c ratingChoice) key() string {
	return strings.Join([]string{c.profile, c.adom, c.device, c.vdom}, "\x00")
}

// Resolve the configured and requested devices separately before deduplication.
func (s *Service) ratingDeviceChoices(profile string, snapshot inventory.Snapshot, input ratingScope) ([]ratingChoice, error) {
	rating := s.cfg.Rating
	ratingProfile := rating.FortiManagerProfile
	if ratingProfile == "" {
		ratingProfile = profile
	}
	var choices []ratingChoice
	for _, choice := range []ratingChoice{
		{profile: ratingProfile, device: rating.Device, adom: rating.ADOM, vdom: routeVDOM(rating.VDOM), selection: "configured rating device"},
		{profile: profile, device: input.Device, adom: input.ADOM, vdom: routeVDOM(input.VDOM), selection: "requested device"},
	} {
		if choice.device == "" {
			continue
		}
		device, err := scopedWebDevice(snapshot, choice.profile, choice.adom, choice.device)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", choice.selection, err)
		}
		if device != nil {
			choice.adom = device.ADOM
			if unavailable, reason := fortinet.DeviceUnavailable(*device); unavailable {
				choice.skip = "offline (" + reason + ")"
			}
		} else if choice.adom == "" {
			choice.skip = fmt.Sprintf("not in the inventory of profile %q; set the ADOM or check the device name", choice.profile)
		}
		if len(choices) == 0 || choices[0].key() != choice.key() {
			choices = append(choices, choice)
		}
	}
	return choices, nil
}

func (s *Service) applyRating(evidence *RatingEvidence, rating fortinet.URLRating, liveNames map[int]string, names map[int]CategoryRef) {
	for id, name := range liveNames {
		names[id] = CategoryRef{ID: id, Name: name, Group: names[id].Group, NameSource: "fortigate"}
	}
	for _, id := range rating.CategoryIDs {
		evidence.Categories = append(evidence.Categories, resolveCategory(id, names))
	}
	if len(rating.CategoryNames) > 0 {
		// Names may describe the IDs above or additional categories.
		byName := make(map[string][]int, len(names))
		for id, ref := range names {
			key := strings.ToLower(strings.TrimSpace(ref.Name))
			byName[key] = append(byName[key], id)
		}
		for _, name := range rating.CategoryNames {
			matches := byName[strings.ToLower(strings.TrimSpace(name))]
			if len(matches) == 0 {
				if category, known := fortinet.StaticCategoryByName(name); known {
					matches = []int{category.ID}
				}
			}
			if slices.ContainsFunc(matches, func(id int) bool { return slices.Contains(rating.CategoryIDs, id) }) {
				continue
			}
			if len(matches) != 1 {
				evidence.Categories = append(evidence.Categories, CategoryRef{Name: name, NameSource: "unresolved"})
				continue
			}
			evidence.Categories = append(evidence.Categories, resolveCategory(matches[0], names))
		}
	}
}

// cachedCategoryNames caches a FortiGate category catalogue per source.
func (s *Service) cachedCategoryNames(ctx context.Context, key string, fetch func(context.Context) (map[int]string, error)) map[int]string {
	epoch := s.cacheEpoch.Load()
	s.webFilter.mu.Lock()
	entry, ok := s.webFilter.categories[key]
	s.webFilter.mu.Unlock()
	if ok && time.Since(entry.created) < fortiGateCategoryTTL {
		return entry.names
	}
	names, err := fetch(ctx)
	if err != nil {
		return nil
	}
	s.webFilter.mu.Lock()
	defer s.webFilter.mu.Unlock()
	if !s.cacheWriteAllowed(epoch) {
		return names
	}
	evictOlderThan(s.webFilter.categories, fortiGateCategoryTTL, func(entry fortiGateCategoryEntry) time.Time { return entry.created })
	s.webFilter.categories[key] = fortiGateCategoryEntry{created: time.Now(), names: names}
	return names
}

func shortRatingReason(err error) string {
	info := fortinet.DescribeError(err)
	reason := string(info.Kind)
	switch {
	case info.FortiGateStatus != 0:
		reason = fmt.Sprintf("FortiGate HTTP %d (%s)", info.FortiGateStatus, info.Kind)
	case info.Code != 0:
		reason = fmt.Sprintf("FortiManager code %d (%s)", info.Code, info.Kind)
	case info.HTTPStatus != 0:
		reason = fmt.Sprintf("HTTP %d (%s)", info.HTTPStatus, info.Kind)
	case info.Kind == fortinet.ErrorKindResponse:
		reason = "FortiGate answered without a recognised category (invalid_response)"
	}
	if reason == "" {
		reason = err.Error()
	}
	return reason
}

// webFilterLoadFor returns the running or a new background load of an ADOM's
// web filter configuration and the policies of packageScope (all packages
// when nil). The load is bounded by the refresh timeout, independent of
// the caller, and serves concurrent lookups of the same scope.
func (s *Service) webFilterLoadFor(reader fortinet.WebFilterReader, manager fortinet.Manager, adom string, packageScope []string, table string, snapshotAt time.Time) *webFilterLoad {
	key := strings.Join([]string{manager.Name(), adom, table, strconv.FormatInt(snapshotAt.UnixNano(), 10)}, "\x00")
	if packageScope != nil {
		key += "\x00" + strings.Join(packageScope, "\x01")
	}
	epoch := s.cacheEpoch.Load()
	s.webFilter.mu.Lock()
	if load, running := s.webFilter.loads[key]; running && load.epoch == epoch {
		s.webFilter.mu.Unlock()
		return load
	}
	load := &webFilterLoad{epoch: epoch, configReady: make(chan struct{}), done: make(chan struct{})}
	s.webFilter.loads[key] = load
	s.webFilter.mu.Unlock()

	s.goBackground(func() {
		configClosed := false
		defer func() {
			if recovered := recover(); recovered != nil {
				if load.config == nil {
					load.config = &webFilterConfig{warnings: []string{fmt.Sprintf("web filter configuration read of ADOM %s failed: %v", adom, recovered)}}
				}
				load.policies = policySet{failed: true, warnings: []string{fmt.Sprintf("policy read of ADOM %s failed: %v", adom, recovered)}}
			}
			if !configClosed {
				close(load.configReady)
			}
			close(load.done)
			s.webFilter.mu.Lock()
			if current := s.webFilter.loads[key]; current == load {
				delete(s.webFilter.loads, key)
			}
			s.webFilter.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.backgroundContext(), s.cfg.RefreshTimeoutDuration())
		defer cancel()
		// The reads run one after another: the account's request lane is
		// serial anyway, and queueing them all at once would make every
		// other tool call wait behind the whole load.
		ctx, stats := fortinet.WithRequestStats(ctx)
		started := time.Now()
		load.config = s.webFilterConfigFor(ctx, reader, manager, adom)
		objectsDone := time.Since(started)
		close(load.configReady)
		configClosed = true
		// Cached web-filter objects can outlive a change in package assignments.
		packages, known := s.snapshotPackages(manager.Name(), adom)
		if !known {
			packages = load.config.packages
		}
		load.policies = s.loadPolicySet(ctx, manager, adom, scopePackages(packages, packageScope), table, snapshotAt)
		requests := stats.Snapshot()
		policies := 0
		for _, packages := range load.policies.tables {
			for _, list := range packages {
				policies += len(list)
			}
		}
		slog.Info("web filter configuration loaded", "profile", manager.Name(), "adom", adom, "packages", len(load.policies.packages), "policies", policies,
			"errors", len(load.config.errors)+len(load.policies.errors), "duration", time.Since(started).Round(time.Millisecond), "objects_duration", objectsDone.Round(time.Millisecond),
			"fortinet_requests", requests.Requests, "lane_wait", requests.LaneWait.Round(time.Millisecond), "lane_wait_failures", requests.LaneFailures, "wire_time", requests.Wire.Round(time.Millisecond), "slowest_resource", requests.SlowestResource)
	})
	return load
}

// view returns a per-call copy of the loaded configuration: complete when
// the load finished, with pending usage when only the objects are read, and
// ready=false when not even the objects are available yet.
func (l *webFilterLoad) view() (*webFilterConfig, bool) {
	select {
	case <-l.done:
		view := *l.config
		view.packages = l.policies.packages
		view.policies = l.policies.tables
		view.packagesFailed = view.packagesFailed || l.policies.failed
		view.errors = append(append([]inventory.RefreshError(nil), view.errors...), l.policies.errors...)
		view.warnings = append(append([]string(nil), view.warnings...), l.policies.warnings...)
		return &view, true
	default:
	}
	select {
	case <-l.configReady:
		view := *l.config
		view.packages = nil
		view.policies = nil
		view.usagePending = true
		return &view, true
	default:
		return nil, false
	}
}

// A nil scope requests the entire ADOM. An empty device scope selects none.
func scopePackages(packages []fortinet.PolicyPackage, scope []string) []fortinet.PolicyPackage {
	if scope == nil {
		return packages
	}
	var scoped []fortinet.PolicyPackage
	for _, pkg := range packages {
		if containsString(scope, pkg.Name) {
			scoped = append(scoped, pkg)
		}
	}
	return scoped
}

// webFilterConfigFor reads (or returns cached) web filter objects, profile
// groups and the package list of one ADOM. The objects share the /pm/config
// prefix and are read in one multiplexed request; the package list
// (/pm/pkg) is a second request. Policies are read separately so that a
// lookup for one device reads only that device's packages.
func (s *Service) webFilterConfigFor(ctx context.Context, reader fortinet.WebFilterReader, manager fortinet.Manager, adom string) *webFilterConfig {
	epoch := s.cacheEpoch.Load()
	key := manager.Name() + "\x00" + adom
	s.webFilter.mu.Lock()
	entry, ok := s.webFilter.config[key]
	s.webFilter.mu.Unlock()
	if ok && time.Since(entry.created) < webFilterConfigTTL {
		return entry
	}
	value, _ := s.sharedRead(ctx, "wf-config\x00"+key, func() (any, error) {
		s.webFilter.mu.Lock()
		cached, hit := s.webFilter.config[key]
		s.webFilter.mu.Unlock()
		if hit && time.Since(cached.created) < webFilterConfigTTL {
			return cached, nil
		}
		return s.readWebFilterConfig(ctx, reader, manager, adom, epoch, key), nil
	})
	if config, ok := value.(*webFilterConfig); ok && config != nil {
		return config
	}
	return &webFilterConfig{packagesFailed: true, errors: []inventory.RefreshError{serviceRefreshError(manager.Name(), adom, "", "", "list_webfilter_profiles", errors.New("web filter configuration was not read"))}}
}

func (s *Service) readWebFilterConfig(ctx context.Context, reader fortinet.WebFilterReader, manager fortinet.Manager, adom string, epoch uint64, key string) *webFilterConfig {
	config := &webFilterConfig{created: time.Now()}
	stageErrors := make(map[string]error)
	if objectReader, ok := reader.(fortinet.WebFilterObjectReader); ok {
		objects := objectReader.ReadWebFilterObjects(ctx, adom)
		config.profiles, config.tables, config.localRatings = objects.Profiles, objects.URLFilterTables, objects.LocalRatings
		config.localCategory, config.groups, config.fmgCategories = objects.LocalCategories, objects.ProfileGroups, objects.Categories
		maps.Copy(stageErrors, objects.Errors)
	} else {
		var err error
		if config.profiles, err = reader.ListWebFilterProfiles(ctx, adom); err != nil {
			stageErrors["list_webfilter_profiles"] = err
		}
		if config.tables, err = reader.ListURLFilterTables(ctx, adom); err != nil {
			stageErrors["list_urlfilter_tables"] = err
		}
		if config.localRatings, err = reader.ListLocalRatings(ctx, adom); err != nil {
			stageErrors["list_local_ratings"] = err
		}
		if config.localCategory, err = reader.ListLocalCategories(ctx, adom); err != nil {
			stageErrors["list_local_categories"] = err
		}
		if config.groups, err = reader.ListProfileGroups(ctx, adom); err != nil {
			stageErrors["list_profile_groups"] = err
		}
		if config.fmgCategories, err = reader.ListFortiGuardCategories(ctx, adom); err != nil {
			stageErrors["list_fortiguard_categories"] = err
		}
	}
	var packagesErr error
	if listed, known := s.snapshotPackages(manager.Name(), adom); known {
		config.packages = listed
	} else if config.packages, packagesErr = manager.ListPolicyPackages(ctx, adom); packagesErr != nil {
		stageErrors["list_policy_packages"] = packagesErr
		config.packagesFailed = true
	}
	for _, stage := range []string{"list_webfilter_profiles", "list_urlfilter_tables", "list_local_ratings", "list_local_categories", "list_profile_groups", "list_policy_packages"} {
		err := stageErrors[stage]
		if err == nil {
			continue
		}
		// The FortiGuard category catalogue is optional: names also come from
		// the static table and the FortiGates.
		config.errors = append(config.errors, serviceRefreshError(manager.Name(), adom, "", "", stage, err))
		config.warnings = append(config.warnings, fmt.Sprintf("%s/%s %s: %v", manager.Name(), adom, stage, err))
	}
	// Cache only complete reads so a transient failure is retried next time.
	if len(config.errors) == 0 {
		s.webFilter.mu.Lock()
		if s.cacheWriteAllowed(epoch) {
			evictOlderThan(s.webFilter.config, webFilterConfigTTL, func(entry *webFilterConfig) time.Time { return entry.created })
			s.webFilter.config[key] = config
		}
		s.webFilter.mu.Unlock()
	}
	return config
}

// loadPolicySet reads the policy tables of the given packages through the
// shared policy cache, one multiplexed request per package. Firewall
// policies are required; the legacy IPv6, NGFW security and explicit proxy
// tables are optional and often absent (cached as empty).
func (s *Service) loadPolicySet(ctx context.Context, manager fortinet.Manager, adom string, packages []fortinet.PolicyPackage, selectedTable string, snapshotAt time.Time) policySet {
	requested := policyTableNames
	if selectedTable != "" {
		requested = []string{selectedTable}
	}
	set := policySet{tables: make(map[string]map[string][]fortinet.FirewallPolicy), packages: packages}
	for _, pkg := range packages {
		if ctx.Err() != nil {
			set.failed = true
			set.errors = append(set.errors, serviceRefreshError(manager.Name(), adom, "", pkg.Name, "list_policies", ctx.Err()))
			continue
		}
		tables, errs := s.packagePolicies(ctx, manager, adom, pkg.Name, requested, snapshotAt)
		for _, table := range requested {
			if err := errs[table]; err != nil {
				// Schema-absent optional tables have already been normalized
				// to empty. A denied or failed read leaves usage unresolved.
				set.failed = true
				set.errors = append(set.errors, serviceRefreshError(manager.Name(), adom, "", pkg.Name, "list_policies", err))
				set.warnings = append(set.warnings, fmt.Sprintf("%s/%s package %s %s table: %v", manager.Name(), adom, pkg.Name, table, err))
				continue
			}
			if set.tables[table] == nil {
				set.tables[table] = make(map[string][]fortinet.FirewallPolicy)
			}
			set.tables[table][pkg.Name] = tables[table]
		}
	}
	return set
}

// globalWebFilterConfig reads shared web filter objects from the global
// ADOM. Failures (often a permission boundary) are cached like successes so
// a denied read is not repeated on every lookup.
func (s *Service) globalWebFilterConfig(ctx context.Context, reader fortinet.WebFilterReader, managerName string) *webFilterConfig {
	if !s.globalADOMAllowed(managerName) {
		return &webFilterConfig{created: time.Now(), warnings: []string{fmt.Sprintf("The global ADOM of %s was not read because the profile's ADOM allowlist does not name \"global\"; profiles and tables defined only there stay unresolved.", managerName)}}
	}
	epoch := s.cacheEpoch.Load()
	key := managerName + "\x00\x00global"
	s.webFilter.mu.Lock()
	entry, ok := s.webFilter.config[key]
	s.webFilter.mu.Unlock()
	if ok && time.Since(entry.created) < webFilterConfigTTL {
		return entry
	}
	config := &webFilterConfig{created: time.Now()}
	var failures []string
	if objectReader, ok := reader.(fortinet.WebFilterObjectReader); ok {
		// One multiplexed request for the three global tables.
		objects := objectReader.ReadWebFilterObjects(ctx, "")
		config.profiles, config.tables, config.groups = objects.Profiles, objects.URLFilterTables, objects.ProfileGroups
		for _, stage := range []string{"list_webfilter_profiles", "list_urlfilter_tables", "list_profile_groups"} {
			if err := objects.Errors[stage]; err != nil {
				failures = append(failures, err.Error())
			}
		}
	} else {
		var err error
		if config.profiles, err = reader.ListWebFilterProfiles(ctx, ""); err != nil {
			failures = append(failures, err.Error())
		}
		if config.tables, err = reader.ListURLFilterTables(ctx, ""); err != nil {
			failures = append(failures, err.Error())
		}
		if config.groups, err = reader.ListProfileGroups(ctx, ""); err != nil {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		config.warnings = append(config.warnings, fmt.Sprintf("Global ADOM web filter objects of %s could not be read completely (%s); profiles or tables defined only there are unresolved.", managerName, strings.Join(failures, "; ")))
	}
	if ctx.Err() == nil {
		s.webFilter.mu.Lock()
		if s.cacheWriteAllowed(epoch) {
			s.webFilter.config[key] = config
		}
		s.webFilter.mu.Unlock()
	}
	return config
}

// globalADOMAllowed reports whether a profile may read the FortiManager global
// database. A profile with an ADOM allowlist that does not name "global" keeps
// its reads inside the allowed ADOMs.
func (s *Service) globalADOMAllowed(managerName string) bool {
	configured, err := s.cfg.Profile(managerName, config.ProductFortiManager)
	if err != nil || len(configured.ADOMs) == 0 {
		return true
	}
	return containsFold(configured.ADOMs, "global")
}

// webFilterPolicyUsage maps profile name to the enabled policies that apply
// it directly or through a security profile group, with the device VDOMs
// each policy reaches through package scope or its own install-on list.
func webFilterPolicyUsage(config *webFilterConfig, groups []fortinet.ProfileGroup, snapshot inventory.Snapshot, managerName, adom string, input CheckWebFilterInput) map[string][]WebFilterPolicyUsage {
	groupProfile := make(map[string]string, len(groups))
	for _, group := range groups {
		if _, exists := groupProfile[group.Name]; !exists {
			groupProfile[group.Name] = group.WebFilterProfile
		}
	}
	type packageDevice struct {
		device fortinet.Device
		vdom   string
	}
	byPackage := make(map[string][]packageDevice)
	for _, device := range snapshot.Devices {
		if device.Profile != managerName || device.ADOM != adom {
			continue
		}
		for _, target := range device.PackageTargets {
			vdoms := []string{target.VDOM}
			if target.VDOM == "" {
				vdoms = device.VDOMs
				if len(vdoms) == 0 {
					vdoms = []string{input.VDOM}
				}
			}
			for _, vdom := range vdoms {
				byPackage[target.Package] = append(byPackage[target.Package], packageDevice{device: device, vdom: vdom})
			}
		}
	}
	usage := make(map[string][]WebFilterPolicyUsage)
	add := func(packageName, table string, policies []fortinet.FirewallPolicy) {
		for _, policy := range policies {
			if input.PolicyID != 0 && policy.PolicyID != input.PolicyID {
				continue
			}
			// Include an unfiltered rule in an ID collision. Dropping it would
			// make the filtered rule appear to be a unique carrying policy.
			profile, via := "", "none"
			missing := false
			if !strings.EqualFold(policy.Status, "disable") && !strings.EqualFold(policy.UTMStatus, "disable") {
				if strings.EqualFold(policy.ProfileType, "group") {
					var found bool
					profile, found = groupProfile[policy.ProfileGroup]
					missing = !found
					via = "profile-group:" + policy.ProfileGroup
				} else if policy.WebFilterProfile != "" {
					profile, via = policy.WebFilterProfile, "webfilter-profile"
				}
			}
			if profile == "" && !missing && input.PolicyID == 0 {
				continue
			}
			entry := WebFilterPolicyUsage{
				Package: packageName, Table: table, PolicyID: policy.PolicyID, Name: policy.Name,
				WebFilterProfile: profile, groupMissing: missing,
				Action: policy.Action, Via: via, SSLSSHProfile: policy.SSLSSHProfile, InstallOn: policy.Scope,
			}
			for _, candidate := range byPackage[packageName] {
				vdoms := []string{candidate.vdom}
				if len(policy.Scope) > 0 {
					vdoms = nil
					for _, member := range policy.Scope {
						for _, assigned := range inventory.MemberVDOMs(candidate.device, member) {
							if candidate.vdom != "" && assigned != "" && candidate.vdom != assigned {
								continue
							}
							if assigned == "" {
								assigned = candidate.vdom
							}
							if !slices.Contains(vdoms, assigned) {
								vdoms = append(vdoms, assigned)
							}
						}
					}
				}
				for _, vdom := range vdoms {
					vdom = routeVDOM(vdom)
					if input.Device != "" && (candidate.device.Name != input.Device || input.VDOM != "" && vdom != input.VDOM) {
						continue
					}
					if policy.Device != "" && policy.Device != candidate.device.Name || policy.VDOM != "" && policy.VDOM != vdom {
						continue
					}
					entry.devices = append(entry.devices, WebFilterDevice{
						Device: candidate.device.Name, VDOM: vdom, Package: packageName,
						ConfigStatus: candidate.device.ConfigStatus, ConnectionStatus: candidate.device.ConnectionStatus,
					})
					label := candidate.device.Name
					if vdom != "" {
						label += "/" + vdom
					}
					entry.Devices = append(entry.Devices, label)
				}
			}
			if input.Device != "" && len(entry.devices) == 0 && len(byPackage[packageName]) > 0 {
				continue // Install-on does not include this device/VDOM.
			}
			usage[profile] = append(usage[profile], entry)
		}
	}
	names := make(map[string]struct{})
	for _, packages := range config.policies {
		for name := range packages {
			names[name] = struct{}{}
		}
	}
	packageNames := make([]string, 0, len(names))
	for name := range names {
		packageNames = append(packageNames, name)
	}
	sort.Strings(packageNames)
	for _, name := range packageNames {
		for _, table := range policyTableNames {
			add(name, table, config.policies[table][name])
		}
	}
	return usage
}

// exemptsFortiGuard reports whether a URL filter exempt action skips
// FortiGuard category filtering. An empty list is the FortiOS default,
// which includes fortiguard.
func exemptsFortiGuard(exempt []string) bool {
	if len(exempt) == 0 {
		return true
	}
	return containsFold(exempt, "fortiguard") || containsFold(exempt, "all")
}

func evaluateWebFilterProfile(profile fortinet.WebFilterProfile, tables []fortinet.URLFilterTable, config *webFilterConfig, target webTarget, ratingIDs []int, ratingSource string, names map[int]CategoryRef) (result WebFilterProfileResult) {
	result = WebFilterProfileResult{
		Profile:             profile.Name,
		Decision:            "unknown",
		FortiGuardFiltering: "enabled",
		InspectionMode:      firstNonEmpty(profile.InspectionMode, profile.FeatureSet),
		URLFilterTable:      profile.URLFilterTable,
	}
	if profile.FortiGuardDisabled {
		result.FortiGuardFiltering = "disabled"
	}

	// Preserve readable evidence, even when an earlier uncertain stage
	// prevents the combined decision from being conclusive.
	defer func() {
		if result.urlUnknown {
			result.Decision, result.Reason = "unknown", "Static URL filtering could not be resolved. Later category evidence alone cannot determine the outcome."
		} else if result.categoryUnknown && result.Decision != "unknown" {
			result.Decision, result.Reason = "unknown", "Category actions or local rating overrides could not be resolved."
		}
	}()
	hasURL := target.Host != ""
	// 1. Static URL filter entries run before FortiGuard category filtering.
	if profile.URLFilterTable != "" && hasURL {
		table := findURLFilterTable(tables, profile.URLFilterTable)
		if table == nil {
			result.urlUnknown = true
			result.Warnings = append(result.Warnings, fmt.Sprintf("URL filter table %q referenced by the profile was not found in the ADOM or the global ADOM; static URL entries could not be evaluated.", profile.URLFilterTable))
		} else {
			result.URLFilterTable = table.Name
			entries := append([]fortinet.URLFilterEntry(nil), table.Entries...)
			sort.SliceStable(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
			for _, entry := range entries {
				match := matchURLFilterEntry(entry, target)
				if match.Unresolved {
					result.urlUnknown = true
					result.Warnings = append(result.Warnings, "URL filter: "+match.Note)
					continue
				}
				if !match.Matched {
					continue
				}
				entryType := firstNonEmpty(entry.Type, "simple")
				result.URLFilter = &URLFilterEvidence{Table: table.Name, EntryID: entry.ID, Pattern: entry.URL, Type: entryType, Action: entry.Action, Exempt: entry.Exempt}
				switch entry.Action {
				case "block":
					result.Decision = "blocked"
					result.Reason = fmt.Sprintf("Static URL filter table %q entry %d (%s %q) blocks the URL before FortiGuard category filtering.", table.Name, entry.ID, entryType, entry.URL)
					return result
				case "exempt":
					if exemptsFortiGuard(entry.Exempt) {
						result.Decision = "exempt"
						result.Reason = fmt.Sprintf("Static URL filter table %q entry %d (%s %q) exempts the URL from FortiGuard category filtering and the listed scans.", table.Name, entry.ID, entryType, entry.URL)
						return result
					}
					result.Warnings = append(result.Warnings, fmt.Sprintf("Static URL filter entry %d exempts only %s; FortiGuard category filtering still applies.", entry.ID, strings.Join(entry.Exempt, ", ")))
				case "allow", "pass":
					result.Warnings = append(result.Warnings, fmt.Sprintf("Static URL filter entry %d allows the URL, but FortiOS still applies FortiGuard category filtering after an Allow action.", entry.ID))
				case "monitor":
					result.Warnings = append(result.Warnings, fmt.Sprintf("Static URL filter entry %d monitors (logs) the URL; FortiGuard category filtering still applies.", entry.ID))
				default:
					result.urlUnknown = true
					result.Warnings = append(result.Warnings, fmt.Sprintf("Static URL filter entry %d has unrecognized action %q.", entry.ID, entry.Action))
				}
				break
			}
		}
	}

	// 2. Effective category: a stored local rating override wins over the
	// live FortiGuard rating.
	if hasURL && !profile.FortiGuardDisabled && config.failedStage("list_local_ratings") {
		result.categoryUnknown = true
	}
	effective := append([]int(nil), ratingIDs...)
	result.CategorySource = ratingSource
	if len(ratingIDs) == 0 {
		result.CategorySource = "none"
	}
	for _, local := range config.localRatings {
		if !hasURL || local.Status == "disable" || !matchSimpleURL(local.URL, target) {
			continue
		}
		ids := make([]int, 0, len(local.Rating))
		refs := make([]CategoryRef, 0, len(local.Rating))
		for _, value := range local.Rating {
			if id, ok := config.categoryID(value); ok {
				ids = append(ids, id)
				refs = append(refs, resolveCategory(id, names))
				continue
			}
			if !profile.FortiGuardDisabled {
				result.categoryUnknown = true
			}
			refs = append(refs, CategoryRef{Name: value, NameSource: "unresolved"})
		}
		result.LocalRating = &LocalRatingEvidence{URL: local.URL, Categories: refs}
		if len(ids) > 0 {
			effective = ids
			result.CategorySource = "local_rating_override"
		} else {
			if !profile.FortiGuardDisabled {
				result.categoryUnknown = true
			}
			result.Warnings = append(result.Warnings, fmt.Sprintf("Local rating override %q matches but its category %v could not be resolved.", local.URL, local.Rating))
		}
		break
	}
	for _, id := range effective {
		result.EffectiveCategories = append(result.EffectiveCategories, resolveCategory(id, names))
	}

	if profile.FortiGuardDisabled {
		result.Decision = "allowed"
		result.Reason = "FortiGuard category filtering is disabled in this profile (ftgd-disable); only static URL filter entries apply, and none blocked the URL."
		return result
	}
	if len(effective) == 0 {
		result.categoryUnknown = true
		result.Decision = "unknown"
		result.Reason = "No category is known (none given and no local rating override matched), so the category action cannot be determined; get it with rate_url."
		return result
	}

	// 3. Category actions. For each category the first filter entry that
	// names it (directly or through its category group) applies; a missing
	// entry means allow. Across several categories the strictest action wins.
	rank := map[string]int{"block": 4, "warning": 3, "authenticate": 2, "monitor": 1, "allow": 0}
	worst, worstAction := -1, "allow"
	for _, id := range effective {
		var applied *CategoryFilterEvidence
		for _, filter := range profile.Filters {
			token := strings.ToLower(strings.TrimSpace(filter.Category))
			viaGroup := ""
			if members, isGroup := fortinet.CategoryGroupMembers(token); isGroup {
				if !containsInt(members, id) {
					continue
				}
				viaGroup = token
			} else if filterID, ok := config.categoryID(token); ok {
				if filterID != id {
					continue
				}
			} else if strings.HasPrefix(token, "g") && len(token) == 3 {
				result.categoryUnknown = true
				result.Warnings = append(result.Warnings, fmt.Sprintf("Category group %q in filter entry %d is unknown to this server; verify its members on the FortiGate.", filter.Category, filter.ID))
				continue
			} else {
				result.Warnings = append(result.Warnings, fmt.Sprintf("Category %q in filter entry %d could not be resolved.", filter.Category, filter.ID))
				applied = &CategoryFilterEvidence{EntryID: filter.ID, Category: categoryLabel(id, names), Action: "unknown"}
				break
			}
			action := filter.Action
			if action == "" {
				action = "allow"
			}
			applied = &CategoryFilterEvidence{EntryID: filter.ID, Category: categoryLabel(id, names), Action: action, ViaGroup: viaGroup}
			break
		}
		if applied == nil {
			applied = &CategoryFilterEvidence{Category: categoryLabel(id, names), Action: "allow", Implicit: true}
		}
		result.CategoryFilters = append(result.CategoryFilters, *applied)
		if _, known := rank[applied.Action]; !known {
			result.categoryUnknown = true
		}
		if rank[applied.Action] > worst {
			worst, worstAction = rank[applied.Action], applied.Action
		}
	}
	switch worstAction {
	case "block":
		result.Decision = "blocked"
		result.Reason = "A FortiGuard category filter entry blocks the URL's category."
	case "warning":
		result.Decision = "warning"
		result.Reason = "The category action is warning: the user sees a warning page and may proceed."
	case "authenticate":
		result.Decision = "authenticate"
		result.Reason = "The category action is authenticate: access requires user authentication in the configured groups."
	case "monitor":
		result.Decision = "monitored"
		result.Reason = "The category action is monitor: the URL is allowed and logged."
	default:
		result.Decision = "allowed"
		result.Reason = "No category filter entry blocks the URL's category; FortiOS treats a missing entry as allow."
	}
	if result.URLFilter != nil && result.URLFilter.Action != "block" {
		result.Reason += fmt.Sprintf(" A static URL filter entry (%s) matched first but does not override category filtering.", result.URLFilter.Action)
	}
	return result
}

func findURLFilterTable(tables []fortinet.URLFilterTable, reference string) *fortinet.URLFilterTable {
	reference = strings.TrimSpace(reference)
	for index := range tables {
		if tables[index].Name == reference {
			return &tables[index]
		}
	}
	if id, err := strconv.Atoi(reference); err == nil {
		for index := range tables {
			if tables[index].ID == id {
				return &tables[index]
			}
		}
	}
	return nil
}

func (c *webFilterConfig) categoryID(value string) (int, bool) {
	wanted := strings.TrimSpace(value)
	if id, err := strconv.Atoi(wanted); err == nil {
		return id, true
	}
	id, found := fortinet.ParseCategoryReference(wanted)
	for _, category := range c.localCategory {
		if wanted != "" && strings.EqualFold(strings.TrimSpace(category.Description), wanted) {
			if category.ID == 0 || (found && id != category.ID) {
				return 0, false
			}
			id, found = category.ID, true
		}
	}
	return id, found
}

func resolveCategory(id int, names map[int]CategoryRef) CategoryRef {
	if ref, ok := names[id]; ok {
		ref.ID = id
		return ref
	}
	return CategoryRef{ID: id, NameSource: "unknown"}
}

func categoryLabel(id int, names map[int]CategoryRef) string {
	ref := resolveCategory(id, names)
	if ref.Name == "" {
		return strconv.Itoa(id)
	}
	return fmt.Sprintf("%d (%s)", id, ref.Name)
}

// A name without an ID has the same zero value as the real Unrated category.
// Only forward resolved IDs accepted by check_web_filter, even across scopes.
func categoryIDs(refs []CategoryRef) (category string, unresolved []string) {
	var ids []string
	for _, ref := range refs {
		switch {
		case ref.NameSource == "unresolved":
			unresolved = append(unresolved, ref.Name)
		case ref.ID < 0 || ref.ID > 255:
			unresolved = append(unresolved, strconv.Itoa(ref.ID))
		default:
			ids = append(ids, strconv.Itoa(ref.ID))
		}
	}
	return strings.Join(ids, ","), unresolved
}

func cloneCategoryNames(names map[int]CategoryRef) map[int]CategoryRef {
	clone := make(map[int]CategoryRef, len(names))
	maps.Copy(clone, names)
	return clone
}

func containsInt(values []int, wanted int) bool {
	return slices.Contains(values, wanted)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func appendUniqueStrings(target *[]string, values ...string) {
	for _, value := range values {
		if value == "" || containsString(*target, value) {
			continue
		}
		*target = append(*target, value)
	}
}
