package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type PolicyLookupInput struct {
	VRF *int `json:"vrf,omitempty" jsonschema:"Select one configured routing instance for interface and egress matching"`
	// sourceInterfaceSelectors holds the interface and zone names a route
	// trace resolved for the packet's ingress. It is set by investigate, where
	// several selectors belong to one hop, and is not part of the tool input.
	sourceInterfaceSelectors []string
	routingFlow              *WireFlow

	Profile         string `json:"profile,omitempty" jsonschema:"FortiManager profile name; all inventoried FortiManager profiles are searched when omitted"`
	ADOM            string `json:"adom,omitempty" jsonschema:"Limit candidates to one ADOM"`
	Device          string `json:"device,omitempty" jsonschema:"Limit candidates to one managed FortiGate name"`
	VDOM            string `json:"vdom,omitempty" jsonschema:"Limit candidates to one VDOM; overlapping VDOMs remain separate when omitted"`
	SourceIP        string `json:"source_ip" jsonschema:"Source IPv4 or IPv6 address of the flow"`
	DestinationIP   string `json:"destination_ip" jsonschema:"Destination IP address or FQDN; FQDNs are resolved with the MCP host's DNS and every same-family address is evaluated"`
	SourcePort      int    `json:"source_port,omitempty" jsonschema:"Source port for configured service constraints and live lookup; constrained services remain tentative when omitted"`
	DestinationPort int    `json:"destination_port,omitempty" jsonschema:"Destination port, 1-65535. Omit for ICMP, ICMPv6, GRE or ESP"`
	Protocol        string `json:"protocol,omitempty" jsonschema:"tcp, udp, sctp, icmp, icmpv6, gre, esp, any, or an IP protocol number 1-255. Omitted or any evaluates TCP and UDP separately"`
	ICMPType        *int   `json:"icmp_type,omitempty" jsonschema:"ICMP or ICMPv6 message type, 0-255, when known"`
	ICMPCode        *int   `json:"icmp_code,omitempty" jsonschema:"ICMP or ICMPv6 message code, 0-255, when known"`
	SourceInterface string `json:"source_interface,omitempty" jsonschema:"Ingress interface or zone name when inventory cannot infer it, for example for routed sources"`
}

type PolicyLookupOutput struct {
	Query                 PolicyLookupInput        `json:"query"`
	DestinationResolution DestinationResolution    `json:"destination_resolution"`
	SnapshotAt            time.Time                `json:"inventory_snapshot_at"`
	InventoryErrors       []inventory.RefreshError `json:"inventory_errors,omitempty"`
	Errors                []inventory.RefreshError `json:"errors,omitempty"`
	CandidateDevices      []PolicyCandidate        `json:"candidate_devices,omitempty"`
	// Decisions states the configured verdict per device, package and
	// destination and protocol: the first matching policy or the implicit deny.
	Decisions   []PolicyDecision   `json:"decisions,omitempty"`
	LiveLookups []LivePolicyLookup `json:"live_lookups,omitempty"`
	// Matches lists every matching policy in FortiOS evaluation order per
	// device, package, destination and protocol; first_match marks the verdict.
	Matches   []PolicyMatch    `json:"matches,omitempty"`
	Evaluated PolicyEvaluation `json:"evaluated"`
	// Complete is false when package scope is uncertain, a read failed or the
	// budget ended, so a missing match does not prove the implicit deny.
	Complete bool     `json:"complete"`
	Warnings []string `json:"warnings,omitempty"`
}

// PolicyDecision is the configured verdict of one package for one
// destination and protocol: the first matching policy in FortiOS evaluation order, or the
// implicit deny when no policy matches and every read succeeded.
type PolicyDecision struct {
	Table         string `json:"table,omitempty"`
	Profile       string `json:"profile"`
	ADOM          string `json:"adom"`
	Device        string `json:"device"`
	VDOM          string `json:"vdom,omitempty"`
	Package       string `json:"package"`
	DestinationIP string `json:"destination_ip"`
	Protocol      string `json:"protocol"`
	PolicyID      int    `json:"policy_id"`
	Action        string `json:"action"`
	Confidence    string `json:"confidence"`
	Note          string `json:"note,omitempty"`
}

type DestinationResolution struct {
	Input              string   `json:"input"`
	CanonicalName      string   `json:"canonical_name,omitempty"`
	Resolver           string   `json:"resolver,omitempty"`
	Addresses          []string `json:"addresses"`
	EvaluatedAddresses []string `json:"evaluated_addresses,omitempty"`
	ExcludedAddresses  []string `json:"excluded_addresses,omitempty"`
}

type PolicyCandidate struct {
	Profile               string                   `json:"profile"`
	ADOM                  string                   `json:"adom"`
	Device                string                   `json:"device"`
	VDOMs                 []string                 `json:"vdoms,omitempty"`
	SourceInterfaces      []string                 `json:"source_interfaces,omitempty"`
	DestinationInterfaces []string                 `json:"destination_interfaces,omitempty"`
	SourceZones           []string                 `json:"source_zones,omitempty"`
	DestinationZones      []string                 `json:"destination_zones,omitempty"`
	Packages              []string                 `json:"packages,omitempty"`
	PackageTargets        []fortinet.PackageTarget `json:"package_targets,omitempty"`
	Resolution            string                   `json:"resolution"`
	Routing               []RouteDecision          `json:"routing,omitempty"`
	Warnings              []string                 `json:"warnings,omitempty"`
}

type LivePolicyLookup struct {
	ReadAt          time.Time `json:"read_at,omitzero"`
	Package         string    `json:"configured_package,omitempty"`
	VRF             int       `json:"vrf"`
	Profile         string    `json:"profile"`
	ADOM            string    `json:"adom"`
	Device          string    `json:"device"`
	VDOM            string    `json:"vdom,omitempty"`
	SourceInterface string    `json:"source_interface"`
	SourceZone      string    `json:"source_zone,omitempty"`
	DestinationIP   string    `json:"destination_ip"`
	Protocol        string    `json:"protocol"`
	EvidenceType    string    `json:"evidence_type"`
	// PolicyID is the policy the FortiGate selected; StaticFirstMatch and
	// Agreement compare it with the configured verdict.
	PolicyID         *int                `json:"policy_id,omitempty"`
	StaticFirstMatch *int                `json:"static_first_match,omitempty"`
	Agreement        string              `json:"agreement,omitempty"`
	Result           any                 `json:"result,omitempty"`
	Error            string              `json:"error,omitempty"`
	ErrorDetails     *fortinet.ErrorInfo `json:"error_details,omitempty"`
}

type PolicyMatch struct {
	Table           string `json:"table"`
	UncertainEgress bool   `json:"uncertain_egress,omitempty"`
	Profile         string `json:"profile"`
	ADOM            string `json:"adom"`
	Device          string `json:"device"`
	VDOM            string `json:"vdom,omitempty"`
	Package         string `json:"package"`
	DestinationIP   string `json:"destination_ip"`
	Protocol        string `json:"protocol"`
	// Position is the policy's place in its package (evaluation order).
	Position              int                     `json:"position"`
	FirstMatch            bool                    `json:"first_match,omitempty"`
	Policy                fortinet.FirewallPolicy `json:"policy"`
	SourceInterfaces      []string                `json:"source_interfaces,omitempty"`
	DestinationInterfaces []string                `json:"destination_interfaces,omitempty"`
	SourceZones           []string                `json:"source_zones,omitempty"`
	DestinationZones      []string                `json:"destination_zones,omitempty"`
	AddressEvidence       []string                `json:"address_evidence,omitempty"`
	TranslationEvidence   []string                `json:"translation_evidence,omitempty"`
	ServiceEvidence       []string                `json:"service_evidence,omitempty"`
	Score                 int                     `json:"score"`
	Confidence            string                  `json:"confidence"`
	EvidenceType          string                  `json:"evidence_type"`
	Warnings              []string                `json:"warnings,omitempty"`
}

type PolicyEvaluation struct {
	Devices        int `json:"devices"`
	Packages       int `json:"packages"`
	Policies       int `json:"policies"`
	AddressObjects int `json:"address_objects"`
	ServiceObjects int `json:"service_objects"`
}

type addressResolver struct {
	ingress  []string
	objects  map[string]fortinet.AddressObject
	visiting map[string]bool
}

const (
	maxDestinationAddresses = 16
	// objectCacheTTL bounds how long address/service object tables are reused
	// between lookups. Object edits in FortiManager are rare within minutes,
	// and each miss costs up to six appliance reads per ADOM.
	objectCacheTTL = 5 * time.Minute
)

type serviceResolver struct {
	objects  map[string]fortinet.ServiceObject
	visiting map[string]bool
}

func (s *Service) LookupPolicies(ctx context.Context, input PolicyLookupInput) (PolicyLookupOutput, error) {
	if input.VRF != nil && *input.VRF < 0 {
		return PolicyLookupOutput{}, fmt.Errorf("vrf must not be negative")
	}
	input.Profile = strings.TrimSpace(input.Profile)
	input.ADOM = strings.TrimSpace(input.ADOM)
	input.Device = strings.TrimSpace(input.Device)
	input.VDOM = strings.TrimSpace(input.VDOM)
	input.SourceIP = strings.TrimSpace(input.SourceIP)
	input.DestinationIP = strings.TrimSpace(input.DestinationIP)
	sourceIP, err := parseIP(input.SourceIP)
	if err != nil {
		return PolicyLookupOutput{}, err
	}
	input.Protocol, err = flowProtocol(input.Protocol, sourceIP.To4() == nil)
	if err != nil {
		return PolicyLookupOutput{}, err
	}
	if input.Protocol == "" {
		input.Protocol = "any"
	}
	if input.DestinationPort < 0 || input.DestinationPort > 65535 {
		return PolicyLookupOutput{}, fmt.Errorf("destination_port must be between 0 and 65535")
	}
	if input.DestinationPort == 0 && !portlessProtocol(input.Protocol) {
		return PolicyLookupOutput{}, fmt.Errorf("destination_port must be between 1 and 65535. Portless policy lookup supports ICMP, ICMPv6, GRE and ESP")
	}
	if input.SourcePort < 0 || input.SourcePort > 65535 {
		return PolicyLookupOutput{}, fmt.Errorf("source_port must be between 0 and 65535")
	}
	if err := validateICMP(input.Protocol, input.ICMPType, input.ICMPCode); err != nil {
		return PolicyLookupOutput{}, err
	}
	if portlessProtocol(input.Protocol) {
		input.SourcePort, input.DestinationPort = 0, 0
	}
	protocols := policyProtocols(input.Protocol)

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	resolvedDestination, err := s.resolveDestination(ctx, input.DestinationIP)
	if err != nil {
		return PolicyLookupOutput{}, err
	}
	if s.store == nil {
		return PolicyLookupOutput{}, fmt.Errorf("inventory store is not configured")
	}
	snapshot := s.store.Snapshot()
	if snapshot.GeneratedAt.IsZero() {
		return PolicyLookupOutput{Query: input, DestinationResolution: resolvedDestination.info}, fmt.Errorf("%s", inventory.NotReadyMessage(snapshot))
	}
	output := PolicyLookupOutput{
		Query:                 input,
		DestinationResolution: resolvedDestination.info,
		SnapshotAt:            snapshot.GeneratedAt,
	}
	output.InventoryErrors = matchingInventoryErrors(snapshot, input)
	for _, state := range snapshot.Profiles {
		if !state.Stale || state.Error == "" {
			continue
		}
		if input.Profile != "" && state.Profile != input.Profile {
			continue
		}
		duplicate := false
		for _, refreshError := range output.InventoryErrors {
			if refreshError.Profile == state.Profile {
				duplicate = true
				break
			}
		}
		if !duplicate {
			refreshError := serviceRefreshError(state.Profile, "", "", "", "profile_refresh", fmt.Errorf("%s", state.Error))
			output.InventoryErrors = append(output.InventoryErrors, refreshError)
		}
	}
	for _, refreshError := range output.InventoryErrors {
		output.Warnings = append(output.Warnings, fmt.Sprintf("Inventory refresh %s/%s/%s failed: %s", refreshError.Profile, refreshError.ADOM, refreshError.Stage, refreshError.Message))
	}
	familyDestinationIPs := resolvedDestination.sameIPVersionAs(sourceIP)
	destinationIPs := familyDestinationIPs
	if len(destinationIPs) > maxDestinationAddresses {
		destinationIPs = append([]net.IP(nil), destinationIPs[:maxDestinationAddresses]...)
		output.Warnings = append(output.Warnings, fmt.Sprintf("Destination %q resolved to %d %s addresses; only the first %d were evaluated to bound lookup fan-out.", input.DestinationIP, len(familyDestinationIPs), ipVersion(sourceIP), maxDestinationAddresses))
	}
	output.DestinationResolution.EvaluatedAddresses = ipStrings(destinationIPs)
	output.DestinationResolution.ExcludedAddresses = differenceIPStrings(resolvedDestination.ips, destinationIPs)
	if len(destinationIPs) == 0 {
		return output, fmt.Errorf("destination %q resolved to no address matching source IP version", input.DestinationIP)
	}
	if len(destinationIPs) > 1 {
		output.Warnings = append(output.Warnings, fmt.Sprintf("Destination %q resolved to %d addresses; each address was evaluated independently.", input.DestinationIP, len(destinationIPs)))
	}
	if len(familyDestinationIPs) != len(resolvedDestination.ips) {
		output.Warnings = append(output.Warnings, fmt.Sprintf("Destination %q resolved to addresses in both IP families; only addresses matching source %s were evaluated.", input.DestinationIP, ipVersion(sourceIP)))
	}

	devices := make([]fortinet.Device, 0, len(snapshot.Devices))
	ambiguousVRF := false
	offlineDevices := make(map[string]bool)
	for _, device := range snapshot.Devices {
		if input.Profile != "" && device.Profile != input.Profile {
			continue
		}
		if input.ADOM != "" && device.ADOM != input.ADOM {
			continue
		}
		if !s.profileAllowsADOM(device.Profile, device.ADOM) {
			continue
		}
		if input.Device != "" && device.Name != input.Device {
			continue
		}
		// Offline FortiGates keep their FortiManager configuration, so static
		// evaluation still runs; only the live lookup through them is skipped.
		if unavailable, _ := fortinet.DeviceUnavailable(device); unavailable {
			offlineDevices[device.Profile+"\x00"+device.ADOM+"\x00"+device.Name] = true
			output.Errors = append(output.Errors, unavailableLookupError(device))
		}
		scoped, mixed := inventory.RoutingInstance(device, input.VRF)
		for _, candidate := range policyDeviceScopes(scoped, input.VDOM) {
			if mixed[candidate.VDOMs[0]] {
				ambiguousVRF = true
				output.Warnings = append(output.Warnings, "Multiple routing instances on "+device.Name+". Specify vrf.")
				continue
			}
			devices = append(devices, candidate)
		}
	}
	if len(devices) == 0 && ambiguousVRF {
		return output, fmt.Errorf("multiple configured routing instances; specify vrf")
	}
	if len(devices) == 0 {
		return output, fmt.Errorf("inventory has no matching FortiGates for profile %q, ADOM %q, device %q; check the names with inventory_status (profiles: %s)", input.Profile, input.ADOM, input.Device, s.profileNames(config.ProductFortiManager))
	}

	candidates := make([]candidateState, 0, len(devices))
	for _, device := range devices {
		if candidate, found := policyCandidate(device, sourceIP, destinationIPs, input); found {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) == 0 {
		if input.SourceInterface != "" {
			return output, fmt.Errorf("inventory could not identify a FortiGate/interface for source %s and destination %s", input.SourceIP, input.DestinationIP)
		}
		for _, device := range devices {
			candidates = append(candidates, candidateState{
				device: device,
				candidate: PolicyCandidate{
					Profile: device.Profile, ADOM: device.ADOM, Device: device.Name,
					VDOMs: append([]string(nil), device.VDOMs...), Packages: append([]string(nil), device.Packages...),
					PackageTargets: append([]fortinet.PackageTarget(nil), device.PackageTargets...),
					Resolution:     "fallback-all-inventory-devices",
					Warnings:       []string{"Neither source nor destination IP matched a known interface subnet; this candidate is a fallback across inventoried devices."},
				},
			})
		}
	}
	if len(candidates) == 0 {
		return output, fmt.Errorf("inventory could not identify a FortiGate/interface for source %s and destination %s", input.SourceIP, input.DestinationIP)
	}
	if allFallback(candidates) {
		output.Warnings = append(output.Warnings, "Neither IP matched a known interface subnet; policies were evaluated across all inventoried FortiGates.")
	}
	if len(candidates) > 1 {
		output.Warnings = append(output.Warnings, fmt.Sprintf("Multiple FortiGate/VDOM candidates (%d) matched the available inventory evidence; results are not uniquely scoped.", len(candidates)))
	}
	if input.Protocol == "any" {
		output.Warnings = append(output.Warnings, "Protocol is unspecified. Configured verdicts and live lookups are evaluated separately for TCP and UDP.")
	}

	output.CandidateDevices = make([]PolicyCandidate, 0, len(candidates))
	for i := range candidates {
		candidate := &candidates[i]
		s.routeCandidate(ctx, candidate, sourceIP, destinationIPs, input, snapshot.GeneratedAt)
		for _, warning := range candidate.candidate.Warnings {
			output.Warnings = append(output.Warnings, fmt.Sprintf("%s/%s/%s: %s", candidate.device.ADOM, candidate.device.Name, candidate.device.VDOMs[0], warning))
		}
		output.CandidateDevices = append(output.CandidateDevices, candidate.candidate)
	}
	output.Evaluated.Devices = len(candidates)

	// Stored configuration first: it answers without touching FortiGates and
	// is complete even when a FortiGate is slow. Live lookups follow within
	// the remaining budget.
	output.Complete = !ambiguousVRF
	ipv6 := sourceIP.To4() == nil
	objectReads := make(map[string]objectRead)      // one object read per ADOM and call
	packageLists := make(map[string]packageListing) // one package list per ADOM and call
	groupComplete := make(map[string]bool)
	var groupOrder []string
	var liveTargets []liveTarget
	for _, candidate := range candidates {
		manager, managerErr := s.manager(candidate.device.Profile)
		if managerErr != nil {
			output.Complete = false
			output.Warnings = append(output.Warnings, managerErr.Error())
			output.Errors = append(output.Errors, serviceRefreshError(candidate.device.Profile, candidate.device.ADOM, candidate.device.Name, "", "manager", managerErr))
			continue
		}
		if ctx.Err() != nil {
			output.Complete = false
			output.Warnings = append(output.Warnings, fmt.Sprintf("The request budget ended before %s/%s was evaluated; repeat the lookup, the reads made so far are cached.", candidate.device.ADOM, candidate.device.Name))
			continue
		}
		vdoms := candidate.device.VDOMs
		if len(vdoms) == 0 {
			vdoms = []string{"root"}
		}
		// FortiOS evaluates a live policy lookup against the ingress
		// interface; srcintf must name an interface, never a zone (FortiOS
		// answers HTTP 400 for a zone). Zones are used for static matching.
		liveInterfaces := candidate.candidate.SourceInterfaces
		if input.SourceInterface != "" {
			liveInterfaces = interfacesContaining(candidate.device.Interfaces, candidate.candidate.SourceInterfaces, sourceIP)
			for _, iface := range candidate.device.Interfaces {
				if iface.Name == input.SourceInterface {
					liveInterfaces = []string{iface.Name}
					break
				}
			}
			if !interfaceContainsName(candidate.device.Interfaces, input.SourceInterface) {
				output.Warnings = append(output.Warnings, fmt.Sprintf("Explicit source interface %q was not present in %s/%s inventory.", input.SourceInterface, candidate.device.ADOM, candidate.device.Name))
			} else if !interfaceContainsAddress(candidate.device.Interfaces, input.SourceInterface, sourceIP) {
				output.Warnings = append(output.Warnings, fmt.Sprintf("Explicit source interface %q was selected, but inventory could not prove that source IP %s belongs to its subnet on %s/%s.", input.SourceInterface, input.SourceIP, candidate.device.ADOM, candidate.device.Name))
			}
		}
		switch {
		case offlineDevices[candidate.device.Profile+"\x00"+candidate.device.ADOM+"\x00"+candidate.device.Name]:
			_, reason := fortinet.DeviceUnavailable(candidate.device)
			output.Warnings = append(output.Warnings, fmt.Sprintf("%s/%s is offline (%s): the live policy lookup was skipped and the FortiManager policy configuration was evaluated instead.", candidate.device.ADOM, candidate.device.Name, reason))
		case len(liveInterfaces) > 0:
			liveTargets = append(liveTargets, liveTarget{candidate: candidate, manager: manager, vdoms: vdoms, interfaces: liveInterfaces})
		default:
			output.Warnings = append(output.Warnings, fmt.Sprintf("No source interface was resolved for %s/%s; live policy lookup was skipped and package policies were used.", candidate.device.ADOM, candidate.device.Name))
		}

		selectedVDOM := selectedVDOMForCandidate(candidate, input.SourceInterface)
		gap := policyEvidenceGap(candidate.device, selectedVDOM)
		if gap != "" {
			output.Complete = false
			appendUniqueWarnings(&output, gap)
		}
		packages := packageNamesForCandidate(candidate.device, selectedVDOM)
		scopeUnavailable := packageScopeUnavailable(snapshot, candidate.device.Profile, candidate.device.ADOM)
		if len(packages) == 0 || scopeUnavailable {
			listingKey := candidate.device.Profile + "\x00" + candidate.device.ADOM
			listing, listed := packageLists[listingKey]
			if !listed {
				if known, ok := s.snapshotPackages(candidate.device.Profile, candidate.device.ADOM); ok {
					listing.packages = known
				} else {
					listing.packages, listing.err = manager.ListPolicyPackages(ctx, candidate.device.ADOM)
				}
				packageLists[listingKey] = listing
			}
			if listing.err != nil {
				scopeUnavailable = true
				output.Complete = false
				output.Warnings = append(output.Warnings, fmt.Sprintf("%s/%s packages: %v", candidate.device.ADOM, candidate.device.Name, listing.err))
				output.Errors = append(output.Errors, serviceRefreshError(candidate.device.Profile, candidate.device.ADOM, candidate.device.Name, "", "list_policy_packages", listing.err))
				if len(packages) == 0 {
					continue
				}
				output.Warnings = append(output.Warnings, fmt.Sprintf("Using last-known-good package associations for %s/%s; package scope is tentative.", candidate.device.ADOM, candidate.device.Name))
			} else {
				if scopeUnavailable {
					output.Complete = false
					output.Warnings = append(output.Warnings, fmt.Sprintf("%s/%s package assignments could not be verified; known targets are tentative and group assignments may be missing.", candidate.device.ADOM, candidate.device.Name))
				}
				for _, pkg := range listing.packages {
					if policyScopeIncludes(pkg.Members, candidate.device, selectedVDOM) {
						packages = append(packages, pkg.Name)
					}
				}
			}
		}
		packages = uniqueStrings(packages)
		objectKey := candidate.device.Profile + "\x00" + candidate.device.ADOM
		for _, packageName := range packages {
			output.Evaluated.Packages++
			policies, legacyStart, policyErr := s.familyPolicies(ctx, manager, candidate.device.ADOM, packageName, ipv6, output.SnapshotAt)
			if policyErr != nil {
				output.Complete = false
				output.Warnings = append(output.Warnings, fmt.Sprintf("%s/%s/%s policies: %v", candidate.device.Profile, candidate.device.ADOM, packageName, policyErr))
				output.Errors = append(output.Errors, serviceRefreshError(candidate.device.Profile, candidate.device.ADOM, candidate.device.Name, packageName, "list_policies", policyErr))
				if len(policies) == 0 {
					// Report the package as undecided rather than leaving it out,
					// so its absence is not read as "no policy matches".
					for _, destinationIP := range destinationIPs {
						for _, protocol := range protocols {
							key := decisionKey(manager.Name(), candidate.device.ADOM, candidate.device.Name, selectedVDOM, packageName, destinationIP.String(), protocol)
							if _, seen := groupComplete[key]; !seen {
								groupOrder = append(groupOrder, key)
							}
							groupComplete[key] = false
						}
					}
					continue
				}
			}
			output.Evaluated.Policies += len(policies)
			objects, read := objectReads[objectKey]
			if !read {
				objects = s.policyObjects(ctx, manager, candidate.device.ADOM, ipv6, true, output.SnapshotAt)
				objectReads[objectKey] = objects
				appendUniqueWarnings(&output, objects.warnings...)
				output.Errors = append(output.Errors, objects.errors...)
				output.Evaluated.AddressObjects += len(objects.addresses)
				output.Evaluated.ServiceObjects += len(objects.services)
			}
			complete := gap == "" && !scopeUnavailable && policyErr == nil && len(objects.errors) == 0
			if !complete {
				output.Complete = false
			}
			addressMatcher := scopedAddressResolver(objects.addresses, candidate.device, selectedVDOM)
			serviceMatcher := newServiceResolver(objects.services)
			for _, destinationIP := range destinationIPs {
				for _, protocol := range protocols {
					key := decisionKey(manager.Name(), candidate.device.ADOM, candidate.device.Name, selectedVDOM, packageName, destinationIP.String(), protocol)
					if _, seen := groupComplete[key]; !seen {
						groupOrder = append(groupOrder, key)
					}
					groupComplete[key] = complete
					scoped := candidate
					scoped.candidate = candidate.destinations[destinationScope{destinationIP.String(), protocol}]
					if scoped.candidate.routeUncertain() {
						groupComplete[key], output.Complete = false, false
						if scoped.candidate.localTraffic() {
							continue
						}
					}
					flow := input
					flow.Protocol = protocol
					for position, policy := range policies {
						matched, match := matchPolicy(policy, scoped, packageName, flow, sourceIP, destinationIP, addressMatcher, serviceMatcher)
						if matched {
							if match.UncertainEgress {
								groupComplete[key], output.Complete = false, false
							}
							if gap != "" {
								match.Confidence = "tentative"
								match.Warnings = append(match.Warnings, gap)
							}
							if scopeUnavailable {
								match.Confidence = "tentative"
								match.Warnings = append(match.Warnings, "Package assignment to this device and VDOM could not be verified.")
							}
							match.Profile = manager.Name()
							match.DestinationIP = destinationIP.String()
							match.Position = position + 1
							match.Table = "policy"
							if position >= legacyStart {
								match.Table = "policy6"
							}
							output.Matches = append(output.Matches, match)
						}
					}
				}
			}
		}
	}

	// FortiOS applies the first matching policy of a package in sequence
	// order, so matches are listed in that order per device, package and
	// destination and protocol; the first one is the configured verdict.
	sort.SliceStable(output.Matches, func(i, j int) bool {
		left, right := output.Matches[i], output.Matches[j]
		leftKey := decisionKey(left.Profile, left.ADOM, left.Device, left.VDOM, left.Package, left.DestinationIP, left.Protocol)
		rightKey := decisionKey(right.Profile, right.ADOM, right.Device, right.VDOM, right.Package, right.DestinationIP, right.Protocol)
		if leftKey != rightKey {
			return leftKey < rightKey
		}
		return left.Position < right.Position
	})
	output.Decisions = policyDecisions(output.Matches, groupOrder, groupComplete)
	s.runLiveLookups(ctx, &output, liveTargets, input, destinationIPs)
	return output, nil
}

type packageListing struct {
	packages []fortinet.PolicyPackage
	err      error
}

type liveTarget struct {
	candidate  candidateState
	manager    fortinet.Manager
	vdoms      []string
	interfaces []string
}

const (
	// maxLiveLookups bounds the live FortiOS policy lookups of one call;
	// each can wait PolicyLookupTimeoutSeconds for a FortiGate.
	maxLiveLookups = 4
	// liveLookupReserve is the budget a live lookup needs: the FortiGate
	// wait plus the FortiManager round trip.
	liveLookupReserve = time.Duration(fortinet.PolicyLookupTimeoutSeconds)*time.Second + 2*time.Second
)

// cachedPolicyLookup reuses one live tuple for liveLookupTTL and joins a
// second caller that asks for it while the first proxy call is in flight.
// Failures are not cached. refresh_inventory drops the map.
func (s *Service) cachedPolicyLookup(ctx context.Context, key string, lookup func() (fortinet.ProxyResult, error)) (fortinet.ProxyResult, error) {
	s.cacheMu.Lock()
	if entry, ok := s.liveLookupCache[key]; ok && time.Since(entry.created) < liveLookupTTL {
		result := entry.result
		s.cacheMu.Unlock()
		return result, nil
	}
	s.cacheMu.Unlock()
	epoch := s.cacheEpoch.Load()
	shared, err := s.sharedRead(ctx, "live\x00"+key, func() (any, error) {
		s.cacheMu.Lock()
		if entry, ok := s.liveLookupCache[key]; ok && time.Since(entry.created) < liveLookupTTL {
			result := entry.result
			s.cacheMu.Unlock()
			return result, nil
		}
		s.cacheMu.Unlock()
		result, lookupErr := lookup()
		result.ReadAt = time.Now()
		if lookupErr != nil {
			return nil, lookupErr
		}
		s.cacheMu.Lock()
		if s.cacheWriteAllowed(epoch) {
			if s.liveLookupCache == nil {
				s.liveLookupCache = make(map[string]liveLookupEntry)
			}
			evictOlderThan(s.liveLookupCache, liveLookupTTL, func(entry liveLookupEntry) time.Time { return entry.created })
			if len(s.liveLookupCache) >= maxLiveLookupEntries {
				var oldestKey string
				var oldest time.Time
				for cachedKey, entry := range s.liveLookupCache {
					if oldest.IsZero() || entry.created.Before(oldest) {
						oldestKey, oldest = cachedKey, entry.created
					}
				}
				delete(s.liveLookupCache, oldestKey)
			}
			s.liveLookupCache[key] = liveLookupEntry{created: time.Now(), result: result}
		}
		s.cacheMu.Unlock()
		return result, nil
	})
	if err != nil {
		return fortinet.ProxyResult{}, err
	}
	result, _ := shared.(fortinet.ProxyResult)
	return result, nil
}

func policyProtocols(protocol string) []string {
	if protocol == "any" {
		return []string{"tcp", "udp"}
	}
	return []string{protocol}
}

// runLiveLookups compares each live answer with the configured verdict.
func (s *Service) runLiveLookups(ctx context.Context, output *PolicyLookupOutput, targets []liveTarget, input PolicyLookupInput, destinationIPs []net.IP) {
	protocols := policyProtocols(input.Protocol)
	sent, capped, outOfBudget, afterTimeout := 0, 0, 0, 0
	timedOut := make(map[string]bool)
	for _, target := range targets {
		device := target.candidate.device
		deviceKey := device.Profile + "\x00" + device.ADOM + "\x00" + device.Name
		for _, protocol := range protocols {
			for _, sourceInterface := range target.interfaces {
				vdom := vdomForInterface(device.Interfaces, sourceInterface)
				if vdom == "" {
					vdom = target.vdoms[0]
				}
				for _, destinationIP := range destinationIPs {
					if target.candidate.destinations[destinationScope{destinationIP.String(), protocol}].localTraffic() {
						continue
					}
					switch {
					case timedOut[deviceKey]:
						afterTimeout++
						continue
					case sent >= maxLiveLookups:
						capped++
						continue
					}
					if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < liveLookupReserve {
						outOfBudget++
						continue
					}
					sent++
					lookupKey := strings.Join([]string{device.Profile, device.ADOM, device.Name, vdom, input.SourceIP, destinationIP.String(), protocol, strconv.Itoa(input.SourcePort), strconv.Itoa(input.DestinationPort), sourceInterface}, "\x00")
					if input.ICMPType != nil {
						lookupKey += "\x00type=" + strconv.Itoa(*input.ICMPType)
					}
					if input.ICMPCode != nil {
						lookupKey += "\x00code=" + strconv.Itoa(*input.ICMPCode)
					}
					live, liveErr := s.livePolicy(ctx, device, vdom, lookupKey, fortinet.PolicyLookupRequest{
						SourceIP: input.SourceIP, DestinationIP: destinationIP.String(), SourcePort: input.SourcePort,
						DestinationPort: input.DestinationPort, Protocol: protocol, SourceInterface: sourceInterface,
						ICMPType: input.ICMPType, ICMPCode: input.ICMPCode,
					})
					entry := LivePolicyLookup{ReadAt: live.ReadAt, VRF: deviceVRF(device, vdom),
						Profile: target.manager.Name(), ADOM: device.ADOM, Device: device.Name,
						VDOM: vdom, SourceInterface: sourceInterface, SourceZone: firstNonEmpty(interfaceZonesForNames(device.Interfaces, []string{sourceInterface})...),
						DestinationIP: destinationIP.String(), Protocol: protocol,
						EvidenceType: "live_policy_lookup",
					}
					if liveErr != nil {
						entry.Error = liveErr.Error()
						info := fortinet.DescribeError(liveErr)
						entry.ErrorDetails = &info
						output.Errors = append(output.Errors, serviceRefreshError(device.Profile, device.ADOM, device.Name, "", "policy_lookup", liveErr))
						if info.Kind == fortinet.ErrorKindTimeout {
							timedOut[deviceKey] = true
						}
					} else {
						entry.Result = live.Data
						entry.PolicyID = livePolicyID(live.Data)
						reconcileLive(&entry, output)
					}
					output.LiveLookups = append(output.LiveLookups, entry)
				}
			}
		}
	}
	if capped > 0 {
		output.Warnings = append(output.Warnings, fmt.Sprintf("%d further live policy lookups were skipped (at most %d per call); narrow the lookup with device, source_interface or protocol for live evidence on every path.", capped, maxLiveLookups))
	}
	if outOfBudget > 0 {
		message := fmt.Sprintf("%d live policy lookups were skipped because the remaining request budget could not wait for a FortiGate answer.", outOfBudget)
		if output.Complete {
			message += " The configured verdicts are complete."
		}
		output.Warnings = append(output.Warnings, message)
	}
	if afterTimeout > 0 {
		output.Warnings = append(output.Warnings, fmt.Sprintf("%d live policy lookups were skipped on FortiGates that did not answer a previous lookup within %d s.", afterTimeout, fortinet.PolicyLookupTimeoutSeconds))
	}
}

func decisionKey(profile, adom, device, vdom, pkg, destination, protocol string) string {
	return strings.Join([]string{profile, adom, device, vdom, pkg, destination, protocol}, "\x00")
}

// policyDecisions marks the first match of every device, package and
// destination/protocol and states the configured verdict: that policy's action, or
// the implicit deny when no policy matched and every read succeeded.
func policyDecisions(matches []PolicyMatch, order []string, complete map[string]bool) []PolicyDecision {
	first := make(map[string]int)
	for index := range matches {
		key := decisionKey(matches[index].Profile, matches[index].ADOM, matches[index].Device, matches[index].VDOM, matches[index].Package, matches[index].DestinationIP, matches[index].Protocol)
		if _, seen := first[key]; !seen {
			first[key] = index
			matches[index].FirstMatch = !matches[index].UncertainEgress
		}
	}
	decisions := make([]PolicyDecision, 0, len(order))
	for _, key := range order {
		parts := strings.Split(key, "\x00")
		decision := PolicyDecision{Profile: parts[0], ADOM: parts[1], Device: parts[2], VDOM: parts[3], Package: parts[4], DestinationIP: parts[5], Protocol: parts[6]}
		if index, ok := first[key]; ok {
			match := matches[index]
			if match.UncertainEgress {
				decision.Action, decision.Confidence = "unknown", "inconclusive"
				decision.Note = "Forwarding is unresolved. The listed policies are candidates until the egress is established."
				decisions = append(decisions, decision)
				continue
			}
			decision.Table = match.Table
			decision.VDOM, decision.PolicyID, decision.Action, decision.Confidence = match.VDOM, match.Policy.PolicyID, strings.ToLower(match.Policy.Action), match.Confidence
			if match.Confidence == "tentative" {
				decision.Note = "The first matching policy is tentative (see its warnings); if it does not apply, the next match in the list applies."
			}
		} else if complete[key] {
			decision.Action, decision.Confidence = "implicit_deny", "likely"
			decision.Note = "No configured policy of this package matches; FortiOS drops the traffic with the implicit deny (policy 0)."
		} else {
			decision.Action, decision.Confidence = "unknown", "inconclusive"
			decision.Note = "Inventory, package assignment, policies or objects could not be verified completely (see warnings and errors), so a missing match does not prove the implicit deny."
		}
		decisions = append(decisions, decision)
	}
	return decisions
}

const policyLookupResource = "/api/v2/monitor/firewall/policy-lookup"

func (s *Service) livePolicy(ctx context.Context, device fortinet.Device, vdom, key string, request fortinet.PolicyLookupRequest) (fortinet.ProxyResult, error) {
	monitor, err := s.deviceMonitor(device, vdom)
	if err != nil {
		return fortinet.ProxyResult{}, err
	}
	result, err := s.cachedPolicyLookup(ctx, monitor.generation+key, func() (fortinet.ProxyResult, error) {
		live, err := monitor.manager.PolicyLookup(ctx, device.ADOM, device.Name, vdom, request)
		if err != nil {
			return fortinet.ProxyResult{}, err
		}
		if err = monitor.validate(policyLookupResource, live); err != nil {
			return fortinet.ProxyResult{}, err
		}
		for _, data := range []any{live.Raw, live.Data} {
			if _, meta, _ := monitorRecords(data); meta.truncated {
				return fortinet.ProxyResult{}, fmt.Errorf("policy lookup response is incomplete")
			}
		}
		return live, nil
	})
	if monitor.generation != s.deviceCachePrefix() {
		return fortinet.ProxyResult{}, fmt.Errorf("inventory identity changed during policy lookup")
	}
	return result, err
}

// Compare only a single unambiguous ID. Policy zero denotes implicit deny.
func livePolicyID(data any) *int {
	var found *int
	var walk func(any) bool
	walk = func(value any) bool {
		switch typed := value.(type) {
		case map[string]any:
			if fortinet.MoreRecords(typed) {
				return false
			}
			for key, child := range typed {
				if strings.EqualFold(key, "policy_id") || strings.EqualFold(key, "policyid") {
					id, ok := fortinet.ParseJSONInt(json.Number(fmt.Sprint(child)))
					if !ok || id < 0 || found != nil && *found != id {
						return false
					}
					found = &id
				} else if !walk(child) {
					return false
				}
			}
		case []any:
			for _, child := range typed {
				if !walk(child) {
					return false
				}
			}
		case []map[string]any:
			for _, child := range typed {
				if !walk(child) {
					return false
				}
			}
		}
		return true
	}
	if !walk(data) {
		return nil
	}
	return found
}

// reconcileLive compares a live policy-lookup answer with the configured
// verdict of the same device, destination and protocol.
func reconcileLive(entry *LivePolicyLookup, output *PolicyLookupOutput) {
	if entry.PolicyID == nil {
		return
	}
	var selected *PolicyDecision
	for i := range output.Decisions {
		decision := &output.Decisions[i]
		if decision.Profile != entry.Profile || decision.ADOM != entry.ADOM || decision.Device != entry.Device || decision.VDOM != entry.VDOM || decision.DestinationIP != entry.DestinationIP || decision.Protocol != entry.Protocol {
			continue
		}
		if selected != nil {
			entry.Agreement = "ambiguous_configured_verdict"
			output.Warnings = append(output.Warnings, fmt.Sprintf("Live lookup on %s/%s/%s/%s to %s (%s) has several configured package verdicts; check the installed package before comparing policy IDs.", entry.Profile, entry.ADOM, entry.Device, entry.VDOM, entry.DestinationIP, entry.Protocol))
			return
		}
		selected = decision
	}
	if selected == nil || selected.Action == "unknown" {
		entry.Agreement = "no_configured_verdict"
		return
	}
	entry.Package = selected.Package
	static := selected.PolicyID
	entry.StaticFirstMatch = &static
	if static == *entry.PolicyID {
		entry.Agreement = "agrees"
		return
	}
	entry.Agreement = "differs"
	output.Warnings = append(output.Warnings, fmt.Sprintf("Live policy lookup on %s/%s/%s/%s (%s) selected policy %d, but the FortiManager configuration's first match in package %s is %d: check the installed package and unresolved match conditions.", entry.Profile, entry.ADOM, entry.Device, entry.VDOM, entry.Protocol, *entry.PolicyID, selected.Package, static))
}

type candidateState struct {
	device       fortinet.Device
	candidate    PolicyCandidate
	destinations map[destinationScope]PolicyCandidate
}

type destinationScope struct {
	ip, protocol string
}

type resolvedDestination struct {
	info DestinationResolution
	ips  []net.IP
}

func (s *Service) resolveDestination(ctx context.Context, value string) (resolvedDestination, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return resolvedDestination{}, fmt.Errorf("destination_ip is required")
	}
	if ip := net.ParseIP(value); ip != nil {
		ip = append(net.IP(nil), ip...)
		return resolvedDestination{
			info: DestinationResolution{Input: value, Resolver: "literal", Addresses: []string{ip.String()}},
			ips:  []net.IP{ip},
		}, nil
	}
	host := strings.TrimSuffix(value, ".")
	if err := validateDestinationHostname(host); err != nil {
		return resolvedDestination{}, err
	}
	// Use cached DNS lookups to reduce external DNS calls
	addresses, err := s.lookupIPAddrWithCache(ctx, host)
	if err != nil {
		return resolvedDestination{}, fmt.Errorf("resolve destination hostname %q: %w", value, err)
	}
	ips := make([]net.IP, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		if address.IP == nil {
			continue
		}
		ip := append(net.IP(nil), address.IP...)
		key := ip.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return resolvedDestination{}, fmt.Errorf("resolve destination hostname %q returned no IP addresses", value)
	}

	canonicalName := ""
	if canonical, cnameErr := s.lookupCNAMEWithCache(ctx, host); cnameErr == nil {
		canonical = strings.TrimSuffix(strings.TrimSpace(canonical), ".")
		if canonical != "" && !strings.EqualFold(canonical, host) {
			canonicalName = canonical
		}
	}
	resolved := resolvedDestination{info: DestinationResolution{Input: value, CanonicalName: canonicalName, Resolver: "system"}, ips: ips}
	resolved.info.Addresses = make([]string, 0, len(ips))
	for _, ip := range ips {
		resolved.info.Addresses = append(resolved.info.Addresses, ip.String())
	}
	return resolved, nil
}

func (d resolvedDestination) sameIPVersionAs(sourceIP net.IP) []net.IP {
	wantIPv6 := sourceIP.To4() == nil
	result := make([]net.IP, 0, len(d.ips))
	for _, ip := range d.ips {
		if (ip.To4() == nil) == wantIPv6 {
			result = append(result, ip)
		}
	}
	return result
}

func validateDestinationHostname(host string) error {
	if host == "" {
		return fmt.Errorf("destination_ip must be an IP address or hostname")
	}
	if len(host) > 253 || strings.ContainsAny(host, "/?#@:[] \t\r\n") {
		return fmt.Errorf("invalid destination hostname %q", host)
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid destination hostname %q", host)
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' && character != '_' {
				return fmt.Errorf("invalid destination hostname %q", host)
			}
		}
	}
	return nil
}

func ipVersion(ip net.IP) string {
	if ip.To4() == nil {
		return "IPv6"
	}
	return "IPv4"
}

// Isolate failed device reads from other candidates in the same lookup.
func policyEvidenceGap(device fortinet.Device, vdom string) string {
	if gap := forwardingEvidenceGap(device, vdom); gap != "" {
		return gap + " Configured matches are tentative and missing matches cannot establish an implicit deny."
	}
	return ""
}

func forwardingEvidenceGap(device fortinet.Device, vdom string) string {
	var missing []string
	for stage := range strings.SplitSeq(device.DataError, ",") {
		switch strings.TrimSpace(stage) {
		case "list_interfaces":
			missing = append(missing, "interfaces")
		case "list_interface_zones":
			if len(device.FailedZoneVDOMs) == 0 || containsString(device.FailedZoneVDOMs, vdom) {
				missing = append(missing, "zones")
			}
		case "list_routes":
			if len(device.FailedRouteVDOMs) == 0 || containsString(device.FailedRouteVDOMs, vdom) {
				missing = append(missing, "routes")
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%s/%s/%s has missing or retained %s.", device.Profile, device.ADOM, device.Name, vdom, strings.Join(missing, ", "))
}

// policyDeviceScopes preserves overlapping VDOMs as separate candidates.
func policyDeviceScopes(device fortinet.Device, wanted string) []fortinet.Device {
	vdoms := make([]string, 0, len(device.VDOMs)+len(device.Interfaces))
	for _, vdom := range device.VDOMs {
		vdoms = append(vdoms, routeVDOM(vdom))
	}
	for _, iface := range device.Interfaces {
		vdoms = append(vdoms, routeVDOM(iface.VDOM))
	}
	if len(vdoms) == 0 {
		vdoms = []string{"root"}
	}
	var scopes []fortinet.Device
	for _, vdom := range uniqueStrings(vdoms) {
		if wanted != "" && vdom != wanted {
			continue
		}
		scoped := device
		scoped.VDOMs = []string{vdom}
		scoped.Packages = packageNamesForCandidate(device, vdom)
		scoped.PackageTargets = nil
		for _, target := range device.PackageTargets {
			if target.VDOM == "" || target.VDOM == vdom {
				scoped.PackageTargets = append(scoped.PackageTargets, target)
			}
		}
		scoped.Interfaces = nil
		for _, iface := range device.Interfaces {
			if routeVDOM(iface.VDOM) == vdom {
				scoped.Interfaces = append(scoped.Interfaces, iface)
			}
		}
		scopes = append(scopes, scoped)
	}
	return scopes
}

// Routes alone cannot identify the device that received this flow.
func policyCandidate(device fortinet.Device, sourceIP net.IP, destinationIPs []net.IP, input PolicyLookupInput) (candidateState, bool) {
	source, connected := matchingInterfaces(device.Interfaces, sourceIP, destinationIPs, input.SourceInterface)
	if len(input.sourceInterfaceSelectors) > 0 {
		source = uniqueStrings(append(source, matchingSelectorInterfaces(device.Interfaces, input.sourceInterfaceSelectors)...))
	}
	if input.SourceInterface != "" && len(source) == 0 {
		return candidateState{}, false
	}
	if len(source) == 0 && len(connected) == 0 && !slices.ContainsFunc(destinationIPs, func(dst net.IP) bool {
		return inventory.DeviceHasAddress(device, device.VDOMs[0], netip.MustParseAddr(dst.String()))
	}) {
		return candidateState{}, false
	}
	if input.SourceInterface != "" && len(source) > 1 {
		// An explicit selector may name a zone with several members. Narrow it
		// to the member that carries the source IP, so a policy for the wrong
		// ingress member does not match the flow.
		source = interfacesContaining(device.Interfaces, source, sourceIP)
	}
	base := PolicyCandidate{
		Profile: device.Profile, ADOM: device.ADOM, Device: device.Name,
		VDOMs: append([]string(nil), device.VDOMs...), SourceInterfaces: source,
		SourceZones:    interfaceZonesForNames(device.Interfaces, source),
		Packages:       append([]string(nil), device.Packages...),
		PackageTargets: append([]fortinet.PackageTarget(nil), device.PackageTargets...),
		Resolution:     "inventory-interface-match",
	}
	if input.SourceInterface != "" {
		base.Resolution = "explicit-source-interface"
	} else if len(source) == 0 {
		base.Resolution = "destination-interface-only"
		base.Warnings = []string{"Source IP did not match an inventoried interface; this candidate was selected from destination interface evidence only."}
	}
	return candidateState{device: device, candidate: base}, true
}

// Once a device is selected, even by fallback, every flow needs its own
// forwarding decision. The aggregate is only for display.
func (s *Service) routeCandidate(ctx context.Context, state *candidateState, sourceIP net.IP, destinationIPs []net.IP, input PolicyLookupInput, snapshotAt time.Time) {
	base := state.candidate
	state.destinations = make(map[destinationScope]PolicyCandidate)
	for _, destination := range destinationIPs {
		for _, protocol := range policyProtocols(input.Protocol) {
			flow := base
			routeInput := input
			routeInput.Protocol = protocol
			s.routePolicyFlow(ctx, state.device, sourceIP, destination, routeInput, snapshotAt, &flow)
			state.destinations[destinationScope{destination.String(), protocol}] = flow
			state.candidate.DestinationInterfaces = append(state.candidate.DestinationInterfaces, flow.DestinationInterfaces...)
			state.candidate.DestinationZones = append(state.candidate.DestinationZones, flow.DestinationZones...)
			state.candidate.Routing = append(state.candidate.Routing, flow.Routing...)
			state.candidate.Warnings = append(state.candidate.Warnings, flow.Warnings...)
		}
	}
	state.candidate.DestinationInterfaces = uniqueStrings(state.candidate.DestinationInterfaces)
	state.candidate.DestinationZones = uniqueStrings(state.candidate.DestinationZones)
	state.candidate.Warnings = uniqueStrings(state.candidate.Warnings)
}

// Trace ingress already includes the physical interface. Re-expanding its
// zone would invent additional ingress interfaces for a routed source.
func matchingSelectorInterfaces(interfaces []fortinet.Interface, selectors []string) []string {
	var source []string
	for _, iface := range interfaces {
		for _, selector := range selectors {
			if iface.Name == selector {
				source = append(source, iface.Name)
				break
			}
		}
	}
	return uniqueStrings(source)
}

func matchingInterfaces(interfaces []fortinet.Interface, sourceIP net.IP, destinationIPs []net.IP, explicit string) ([]string, []string) {
	var source, destination []string
	for _, iface := range interfaces {
		if explicit != "" && interfaceSelectorMatches(iface, explicit) || explicit == "" && fortinetInterfaceContains(iface, sourceIP) {
			source = append(source, iface.Name)
		}
		for _, destinationIP := range destinationIPs {
			if fortinetInterfaceContains(iface, destinationIP) {
				destination = append(destination, iface.Name)
				break
			}
		}
	}
	return uniqueStrings(source), uniqueStrings(destination)
}

func (c PolicyCandidate) localTraffic() bool {
	return len(c.Routing) > 0 && (c.Routing[0].Stage == "local_in" || c.Routing[0].Stage == "local_out")
}

func (c PolicyCandidate) routeUncertain() bool {
	return len(c.Routing) > 0 && (c.Routing[0].Confidence == "tentative" || len(c.Routing[0].Egress) > 1)
}

// Candidate selection is independent of forwarding. Only after selecting a
// device do we apply the same route precedence as resolve_route.
func (s *Service) routePolicyFlow(ctx context.Context, device fortinet.Device, src, dst net.IP, input PolicyLookupInput, snapshotAt time.Time, flow *PolicyCandidate) {
	vdom := device.VDOMs[0]
	tuple := routeTuple{srcPort: input.SourcePort, dstPort: input.DestinationPort, ingress: uniqueStrings(append(slices.Clone(flow.SourceInterfaces), flow.SourceZones...))}
	tuple.src, _ = netip.AddrFromSlice(src)
	tuple.dst, _ = netip.AddrFromSlice(dst)
	tuple.src, tuple.dst = tuple.src.Unmap(), tuple.dst.Unmap()
	tuple.protocol, _ = protocolToNumber(input.Protocol)
	if f := input.routingFlow; f != nil {
		tuple.dst, tuple.dstPort = netip.MustParseAddr(f.DestinationIP), f.DestinationPort
	}
	var sink inventory.RouteResult
	resolver, notes := s.routeResolver(ctx, device, vdom, tuple.dst.Is6(), snapshotAt, &sink)
	decision := evaluateRouting(device, vdom, tuple, resolver)
	decision.Protocol = input.Protocol
	decision.Notes = append(decision.Notes, notes...)
	flow.DestinationInterfaces, flow.DestinationZones = decision.EgressInterfaces, decision.EgressZones
	// Preserve the compact shape of a simple connected match.
	if decision.Stage == "routing_table" && decision.Confidence == "configured" && len(decision.Routes) == 1 && decision.Routes[0].Kind == "connected" && input.routingFlow == nil {
		return
	}
	flow.Routing = []RouteDecision{decision}
	var warning string
	switch {
	case flow.localTraffic():
		warning = decision.Notes[0]
	case flow.routeUncertain():
		warning = "Forwarding is tentative or has multiple egress choices. The fallback route cannot establish a unique carrying policy."
		if decision.Confidence == "tentative" {
			flow.DestinationInterfaces, flow.DestinationZones = nil, nil
		}
	case decision.Stage == "blackhole":
		warning = fmt.Sprintf("Configured route for %s in VDOM %s is a blackhole. Verify the installed route.", dst, vdom)
	case decision.Stage == "no_route":
		warning = fmt.Sprintf("No configured route for %s in VDOM %s. The destination interface is unresolved.", dst, vdom)
	default:
		warning = fmt.Sprintf("Destination interface for %s derived from configured routing (%s, %s) in VDOM %s: %s. Verify dynamic routes and live SD-WAN health.", tuple.dst, decision.Stage, decision.Confidence, vdom, strings.Join(decision.EgressInterfaces, ", "))
	}
	flow.Warnings = append(slices.Clone(flow.Warnings), warning)
}

func interfaceContainsName(interfaces []fortinet.Interface, name string) bool {
	for _, iface := range interfaces {
		if interfaceSelectorMatches(iface, name) {
			return true
		}
	}
	return false
}

func interfaceContainsAddress(interfaces []fortinet.Interface, name string, address net.IP) bool {
	for _, iface := range interfaces {
		if interfaceSelectorMatches(iface, name) {
			if fortinetInterfaceContains(iface, address) {
				return true
			}
		}
	}
	return false
}

func interfaceSelectorMatches(iface fortinet.Interface, selector string) bool {
	return iface.Name == selector || (iface.Zone != "" && iface.Zone == selector)
}

func interfaceZonesForNames(interfaces []fortinet.Interface, names []string) []string {
	zones := make([]string, 0, len(names))
	for _, name := range names {
		for _, iface := range interfaces {
			if iface.Name == name && iface.Zone != "" {
				zones = append(zones, iface.Zone)
				break
			}
		}
	}
	return uniqueStrings(zones)
}

// interfacesContaining returns the named interfaces whose networks contain
// address, or all of them when none does (for example a routed source
// behind an explicitly named zone).
func interfacesContaining(interfaces []fortinet.Interface, names []string, address net.IP) []string {
	var containing []string
	for _, name := range names {
		for _, iface := range interfaces {
			if iface.Name == name && fortinetInterfaceContains(iface, address) {
				containing = append(containing, name)
				break
			}
		}
	}
	if len(containing) == 0 {
		return uniqueStrings(names)
	}
	return uniqueStrings(containing)
}

// Keep the network calculation local to the service package so interfaceNetwork
// remains an implementation detail of the Fortinet parser.
func fortinetInterfaceContains(iface fortinet.Interface, address net.IP) bool {
	if iface.Network != "" {
		if network, ok := parseSubnet(iface.Network); ok && usableInterfaceNetwork(network) && network.Contains(address) {
			return true
		}
	}
	for _, networkValue := range iface.Networks {
		if network, ok := parseSubnet(networkValue); ok && usableInterfaceNetwork(network) && network.Contains(address) {
			return true
		}
	}
	if iface.IP != "" && iface.IP != "0.0.0.0" && iface.IP != "0.0.0.0/0" {
		if network, ok := parseSubnet(iface.IP); ok && usableInterfaceNetwork(network) && network.Contains(address) {
			return true
		}
		if iface.Netmask != "" {
			if network, ok := parseSubnet(iface.IP + " " + iface.Netmask); ok && usableInterfaceNetwork(network) && network.Contains(address) {
				return true
			}
		}
	}
	for _, secondary := range iface.Addresses {
		if network, ok := parseSubnet(secondary); ok && usableInterfaceNetwork(network) && network.Contains(address) {
			return true
		}
	}
	for _, ipv6 := range iface.IPv6 {
		if network, ok := parseSubnet(ipv6); ok && usableInterfaceNetwork(network) && network.Contains(address) {
			return true
		}
	}
	return false
}

func usableInterfaceNetwork(network *net.IPNet) bool {
	ones, bits := network.Mask.Size()
	return bits != 0 && ones != 0
}

func vdomForInterface(interfaces []fortinet.Interface, name string) string {
	for _, iface := range interfaces {
		if interfaceSelectorMatches(iface, name) {
			return iface.VDOM
		}
	}
	return ""
}

func allFallback(candidates []candidateState) bool {
	for _, candidate := range candidates {
		if candidate.candidate.Resolution != "fallback-all-inventory-devices" {
			return false
		}
	}
	return len(candidates) > 0
}

func matchingInventoryErrors(snapshot inventory.Snapshot, input PolicyLookupInput) []inventory.RefreshError {
	result := make([]inventory.RefreshError, 0)
	for _, refreshError := range snapshot.Errors {
		if input.Profile != "" && refreshError.Profile != "" && refreshError.Profile != input.Profile {
			continue
		}
		if input.ADOM != "" && refreshError.ADOM != "" && refreshError.ADOM != input.ADOM {
			continue
		}
		if input.Device != "" && refreshError.Device != "" && refreshError.Device != input.Device {
			continue
		}
		result = append(result, refreshError)
	}
	return result
}

func unavailableLookupError(device fortinet.Device) inventory.RefreshError {
	_, reason := fortinet.DeviceUnavailable(device)
	return inventory.RefreshError{
		Profile:   device.Profile,
		ADOM:      device.ADOM,
		Device:    device.Name,
		Stage:     "live_policy_lookup",
		Kind:      fortinet.ErrorKindDeviceUnavailable,
		Retryable: true,
		Message:   fmt.Sprintf("live policy lookup skipped, device is offline: %s", reason),
		Hint:      "Static evaluation used the FortiManager configuration. A live FortiOS lookup needs the FortiGate to reconnect to FortiManager; an inventory refresh does not change that.",
	}
}

func ipStrings(values []net.IP) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, value.String())
	}
	return result
}

func differenceIPStrings(all, included []net.IP) []string {
	seen := make(map[string]struct{}, len(included))
	for _, value := range included {
		seen[value.String()] = struct{}{}
	}
	result := make([]string, 0)
	for _, value := range all {
		if _, exists := seen[value.String()]; !exists {
			result = append(result, value.String())
		}
	}
	return result
}

func selectedVDOMForCandidate(candidate candidateState, explicitInterface string) string {
	if explicitInterface != "" {
		if vdom := vdomForInterface(candidate.device.Interfaces, explicitInterface); vdom != "" {
			return vdom
		}
	}
	for _, interfaceName := range candidate.candidate.SourceInterfaces {
		if vdom := vdomForInterface(candidate.device.Interfaces, interfaceName); vdom != "" {
			return vdom
		}
	}
	if len(candidate.device.VDOMs) == 1 {
		return candidate.device.VDOMs[0]
	}
	return ""
}

func packageNamesForCandidate(device fortinet.Device, vdom string) []string {
	if len(device.PackageTargets) == 0 {
		return uniqueStrings(device.Packages)
	}
	packages := make([]string, 0, len(device.PackageTargets))
	for _, target := range device.PackageTargets {
		if target.VDOM == "" || vdom == "" || target.VDOM == vdom {
			packages = append(packages, target.Package)
		}
	}
	return uniqueStrings(packages)
}

func appendUniqueWarnings(output *PolicyLookupOutput, warnings ...string) {
	for _, warning := range warnings {
		if warning == "" || containsString(output.Warnings, warning) {
			continue
		}
		output.Warnings = append(output.Warnings, warning)
	}
}

func matchPolicy(policy fortinet.FirewallPolicy, candidate candidateState, packageName string, input PolicyLookupInput, sourceIP, destinationIP net.IP, addresses *addressResolver, services *serviceResolver) (bool, PolicyMatch) {
	if strings.EqualFold(policy.Status, "disable") {
		return false, PolicyMatch{}
	}
	if policy.Device != "" && policy.Device != candidate.device.Name {
		return false, PolicyMatch{}
	}
	if policy.VDOM != "" && len(candidate.device.VDOMs) > 0 && !containsString(candidate.device.VDOMs, policy.VDOM) {
		return false, PolicyMatch{}
	}

	matchVDOM := policy.VDOM
	if matchVDOM == "" {
		for _, interfaceName := range append(append([]string{}, candidate.candidate.SourceInterfaces...), candidate.candidate.DestinationInterfaces...) {
			interfaceVDOM := vdomForInterface(candidate.device.Interfaces, interfaceName)
			if interfaceVDOM == "" {
				continue
			}
			if matchVDOM != "" && matchVDOM != interfaceVDOM {
				matchVDOM = ""
				break
			}
			matchVDOM = interfaceVDOM
		}
	}
	if matchVDOM == "" && len(candidate.device.VDOMs) == 1 {
		matchVDOM = candidate.device.VDOMs[0]
	}
	match := PolicyMatch{
		UncertainEgress: candidate.candidate.routeUncertain(),
		ADOM:            candidate.device.ADOM, Device: candidate.device.Name, Package: packageName,
		VDOM: matchVDOM, Protocol: input.Protocol, Policy: policy,
		SourceInterfaces:      candidate.candidate.SourceInterfaces,
		DestinationInterfaces: candidate.candidate.DestinationInterfaces,
		SourceZones:           candidate.candidate.SourceZones,
		DestinationZones:      candidate.candidate.DestinationZones,
		EvidenceType:          "configured_policy",
	}
	// A policy installed only on selected devices (install-on) does not
	// exist on the others.
	if len(policy.Scope) > 0 && !policyScopeIncludes(policy.Scope, candidate.device, matchVDOM) {
		return false, PolicyMatch{}
	}
	match.Warnings = append(match.Warnings, candidate.candidate.Warnings...)
	if match.VDOM == "" {
		match.Warnings = append(match.Warnings, "VDOM could not be uniquely resolved from the policy and inventory.")
	}

	// FortiOS 6.4+ keeps IPv4 and IPv6 addresses (and internet services) of
	// one policy in separate columns; only the flow's family applies.
	ipv6 := sourceIP.To4() == nil
	sourceNames, destinationNames := policy.SourceAddresses, policy.DestinationAddresses
	otherSource, otherDestination := policy.SourceAddresses6, policy.DestinationAddresses6
	sourceISDB, destinationISDB := policy.SourceInternetService, policy.DestinationInternetService
	if ipv6 {
		sourceNames, destinationNames = policy.SourceAddresses6, policy.DestinationAddresses6
		otherSource, otherDestination = policy.SourceAddresses, policy.DestinationAddresses
		sourceISDB, destinationISDB = policy.SourceInternetService6, policy.DestinationInternetService6
	}
	if !sourceISDB && len(sourceNames) == 0 && len(otherSource) > 0 || !destinationISDB && len(destinationNames) == 0 && len(otherDestination) > 0 {
		// A policy with addresses of the other family only does not apply.
		return false, PolicyMatch{}
	}

	sourceSelectors := append(append([]string{}, candidate.candidate.SourceInterfaces...), candidate.candidate.SourceZones...)
	destinationSelectors := append(append([]string{}, candidate.candidate.DestinationInterfaces...), candidate.candidate.DestinationZones...)
	destinationResolved := len(candidate.candidate.DestinationInterfaces) > 0
	addresses.ingress = sourceSelectors
	sourceMatched, sourceKnown, sourceEvidence := addresses.side(sourceNames, sourceISDB, sourceIP, policy.SourceNegate, nil)
	destinationMatched, destinationKnown, destinationEvidence := addresses.side(destinationNames, destinationISDB, destinationIP, policy.DestinationNegate, &input)
	if !sourceMatched && sourceKnown || !destinationMatched && destinationKnown {
		return false, PolicyMatch{}
	}
	if !policy.DestinationNegate && !destinationISDB {
		targets, uncertain := addresses.vipTargets(destinationNames, destinationIP, input.DestinationPort, input.Protocol)
		match.TranslationEvidence = vipEvidence(targets)
		if input.routingFlow == nil && !match.UncertainEgress && (len(targets) > 0 || uncertain) {
			// A mapped range, unresolved override or competing VIPs cannot
			// select a single destination interface. Keep possible policies.
			var interfaces, zones []string
			if destinationKnown && !uncertain && len(targets) == 1 {
				interfaces, zones = vipEgress(candidate.device, matchVDOM, sourceSelectors, sourceIP, destinationIP, input, targets[0], addresses)
			}
			match.DestinationInterfaces, match.DestinationZones = interfaces, zones
			destinationSelectors = append(slices.Clone(interfaces), zones...)
			destinationResolved = len(interfaces) > 0
			if !destinationResolved {
				match.UncertainEgress = true
				match.Warnings = append(match.Warnings, "The configured VIP mapping does not establish a unique egress. Check scoped mappings and session evidence.")
			}
		}
	}
	if !interfacePolicyMatch(policy.SourceInterfaces, sourceSelectors) || !interfacePolicyMatch(policy.DestinationInterfaces, destinationSelectors) {
		return false, PolicyMatch{}
	}
	if len(sourceSelectors) > 0 {
		match.Score += 3
	}
	if len(destinationSelectors) > 0 {
		match.Score += 3
	}
	if len(candidate.candidate.SourceInterfaces) == 0 && len(policy.SourceInterfaces) > 0 && !containsFold(policy.SourceInterfaces, "any") {
		match.Warnings = append(match.Warnings, "Source interface was not resolved from inventory; policy interface was not used as a hard filter.")
	}
	if !destinationResolved && len(policy.DestinationInterfaces) > 0 && !containsFold(policy.DestinationInterfaces, "any") {
		match.Warnings = append(match.Warnings, "Destination interface was not resolved from inventory; policy interface was not used as a hard filter.")
	}

	match.AddressEvidence = append(match.AddressEvidence, sourceEvidence...)
	match.AddressEvidence = append(match.AddressEvidence, destinationEvidence...)
	if sourceISDB || destinationISDB {
		match.Warnings = append(match.Warnings, fmt.Sprintf("The policy matches an Internet Service (ISDB) entry (%s) instead of addresses; its address list is not in FortiManager, so the match is tentative.", strings.Join(policy.InternetServices, ", ")))
	}
	if len(policy.Users) > 0 || len(policy.Groups) > 0 {
		match.Warnings = append(match.Warnings, fmt.Sprintf("The policy also requires user identity (%s); the user of this flow is not evaluated.", strings.Join(append(append([]string(nil), policy.Users...), policy.Groups...), ", ")))
	}
	if sourceKnown {
		match.Score += 3
	} else {
		match.Warnings = append(match.Warnings, "Source address could not be proven from FortiManager objects; this is a tentative match.")
	}
	if destinationKnown {
		match.Score += 3
	} else {
		match.Warnings = append(match.Warnings, "Destination address could not be proven from FortiManager objects; this is a tentative match.")
	}

	serviceMatched, serviceKnown, serviceEvidence := services.matches(policy.Services, input, policy.ServiceNegate)
	if !serviceMatched && serviceKnown {
		return false, PolicyMatch{}
	}
	match.ServiceEvidence = serviceEvidence
	if serviceKnown {
		match.Score += 4
	} else if isICMP(input.Protocol) {
		match.Warnings = append(match.Warnings, "ICMP service conditions could not be proven; this is a tentative match. Provide icmp_type and icmp_code when the service restricts them.")
	} else {
		match.Warnings = append(match.Warnings, "Service conditions, including any source-port range, could not be proven; this is a tentative match. Provide source_port when the service restricts it.")
	}
	if len(policy.Schedule) > 0 && !containsFold(policy.Schedule, "always") {
		match.Warnings = append(match.Warnings, fmt.Sprintf("Policy schedule %s was not evaluated; the match only applies while that schedule is active.", strings.Join(policy.Schedule, ", ")))
	}
	// The parsed fields carry every attribute the match used; the appliance
	// record would only repeat them at several times the size.
	match.Policy.Raw = nil
	match.Confidence = "likely"
	if len(match.Warnings) > 0 {
		match.Confidence = "tentative"
	}
	return true, match
}

func interfacePolicyMatch(policyInterfaces, candidateInterfaces []string) bool {
	if len(policyInterfaces) == 0 || containsFold(policyInterfaces, "any") {
		return true
	}
	if len(candidateInterfaces) == 0 {
		// An absent candidate list means inventory could not infer that side of
		// the path. Keep the static result tentative instead of dropping a
		// policy whose destination is reached through routing/SD-WAN.
		return true
	}
	for _, policyInterface := range policyInterfaces {
		for _, candidateInterface := range candidateInterfaces {
			if strings.EqualFold(policyInterface, candidateInterface) {
				return true
			}
		}
	}
	return false
}

// Resolve per-device values on a private copy. The ADOM cache is shared
// by every device, so an ambiguous or unreadable override stays unknown.
func scopedAddressResolver(objects []fortinet.AddressObject, d fortinet.Device, vdom string) *addressResolver {
	r := newAddressResolver(objects)
	for name, o := range r.objects {
		if o.DynamicMappings == 0 || len(o.Mappings) != o.DynamicMappings || d.Name == "" {
			continue
		}
		selected := o
		selected.DynamicMappings = 0
		count := 0
		for _, mapping := range o.Mappings {
			if policyScopeIncludes(mapping.Scope, d, vdom) {
				selected = mapping.Value
				count++
			}
		}
		if count <= 1 {
			r.objects[name] = selected
		}
	}
	return r
}

func newAddressResolver(objects []fortinet.AddressObject) *addressResolver {
	resolver := &addressResolver{objects: make(map[string]fortinet.AddressObject, len(objects)), visiting: make(map[string]bool)}
	for _, object := range objects {
		resolver.objects[object.Name] = object
	}
	return resolver
}

// side evaluates one side (source or destination) of a firewall policy for
// the flow's IP family. An internet service replaces the address list and
// cannot be evaluated from FortiManager; an empty list (fields missing from
// the read) is unknown rather than "all".
func (r *addressResolver) side(names []string, internetService bool, ip net.IP, negate bool, flow *PolicyLookupInput) (matched, known bool, evidence []string) {
	if internetService {
		return true, false, []string{"internet-service"}
	}
	if len(names) == 0 {
		return true, false, nil
	}
	return r.matchesFlow(names, ip, negate, flow)
}

func (r *addressResolver) matches(names []string, ip net.IP, negate bool) (matched, known bool, evidence []string) {
	return r.matchesFlow(names, ip, negate, nil)
}

func (r *addressResolver) matchesFlow(names []string, ip net.IP, negate bool, flow *PolicyLookupInput) (matched, known bool, evidence []string) {
	if len(names) == 0 || containsFold(names, "all") || containsFold(names, "all_ipv4") && ip.To4() != nil || containsFold(names, "all_ipv6") && ip.To4() == nil {
		return !negate, true, []string{"all"}
	}
	unknown := false
	for _, name := range names {
		objectMatched, objectKnown := r.matchesOne(name, ip, flow)
		if objectMatched {
			evidence = append(evidence, name)
			if negate {
				return false, objectKnown, evidence
			}
			return true, objectKnown, evidence
		}
		if !objectKnown {
			unknown = true
		}
	}
	if negate {
		return !unknown, !unknown, evidence
	}
	return false, !unknown, evidence
}

func (r *addressResolver) matchesOne(name string, ip net.IP, flow *PolicyLookupInput) (bool, bool) {
	name = strings.TrimSpace(name)
	if strings.EqualFold(name, "all") {
		return true, true
	}
	if literal := net.ParseIP(name); literal != nil {
		return literal.Equal(ip), true
	}
	object, ok := r.objects[name]
	if !ok {
		return false, false
	}
	if r.visiting[name] {
		return false, false
	}
	r.visiting[name] = true
	defer delete(r.visiting, name)
	if object.DynamicMappings > 0 {
		return false, false
	}
	matched, known := r.matchesObject(object, ip, flow)
	if flow != nil && (object.MappedIP != "" || object.ExternalIP != "") && (matched || !known) {
		switch r.vipConstraint(object, flow.DestinationPort, flow.Protocol) {
		case noMatch:
			return false, true
		case unresolvedMatch:
			return false, false
		}
	}
	return matched, known
}

func (r *addressResolver) vipConstraint(o fortinet.AddressObject, port int, protocol string) matchState {
	state := fullMatch
	for _, allowed := range [][]string{o.ExternalInterfaces, o.SourceInterfaces} {
		if len(allowed) == 0 || containsFold(allowed, "any") {
			continue
		}
		if len(r.ingress) == 0 {
			state = unresolvedMatch
			continue
		}
		if !interfacePolicyMatch(allowed, r.ingress) {
			return noMatch
		}
	}
	if o.PortForward == "disable" {
		return state
	}
	if o.VIPProtocol != "" && o.VIPProtocol != "any" && o.VIPProtocol != "0" {
		if protocolFilter(protocol) == "" {
			state = unresolvedMatch
		} else if protocolFilter(o.VIPProtocol) != protocolFilter(protocol) {
			return noMatch
		}
	}
	if o.PortForward == "enable" && (o.ExternalPort == "" || o.VIPProtocol == "") {
		state = unresolvedMatch
	}
	if o.ExternalPort != "" && o.ExternalPort != "0" {
		if port <= 0 {
			state = unresolvedMatch
		} else if !portInRanges(o.ExternalPort, port) {
			return noMatch
		}
	}
	return state
}

func (r *addressResolver) matchesObject(object fortinet.AddressObject, ip net.IP, flow *PolicyLookupInput) (bool, bool) {
	if object.Subnet != "" {
		if network, ok := parseSubnet(object.Subnet); ok {
			return network.Contains(ip), true
		}
	}
	if object.StartIP != "" && object.EndIP != "" {
		start, startErr := parseIP(object.StartIP)
		end, endErr := parseIP(object.EndIP)
		if startErr == nil && endErr == nil {
			if (ip.To4() == nil) != (start.To4() == nil) || (ip.To4() == nil) != (end.To4() == nil) {
				return false, true
			}
			return bytesCompare(ip, start) >= 0 && bytesCompare(ip, end) <= 0, true
		}
	}
	if len(object.Members) > 0 {
		unknown := false
		for _, member := range object.Members {
			matched, known := r.matchesOne(member, ip, flow)
			if matched {
				if len(object.ExcludeMembers) > 0 {
					// exclude enable: addresses of the excluded members do not
					// match the group.
					for _, excluded := range object.ExcludeMembers {
						excludedMatch, excludedKnown := r.matchesOne(excluded, ip, flow)
						if excludedMatch {
							return false, excludedKnown && known
						}
						if !excludedKnown {
							known = false
						}
					}
				}
				return true, known
			}
			if !known {
				unknown = true
			}
		}
		return false, !unknown
	}
	// FQDN, dynamic, wildcard, geography, and interface-derived objects need
	// runtime FortiGate state and cannot be proven from the FMG object table.
	return false, false
}

// Visit VIPs once, including group members. A single address is usable
// only if every applicable mapping agrees and its conditions are known.
func (r *addressResolver) vipTargets(names []string, ip net.IP, port int, protocol string) ([]fortinet.AddressObject, bool) {
	seen := map[string]bool{}
	var targets []fortinet.AddressObject
	uncertain := false
	flow := PolicyLookupInput{Protocol: protocol, DestinationPort: port}
	var visit func(string)
	visit = func(name string) {
		o, ok := r.objects[strings.TrimSpace(name)]
		if !ok || seen[o.Name] {
			return
		}
		seen[o.Name] = true
		matched, known := r.matchesOne(o.Name, ip, &flow)
		if known && !matched {
			return
		}
		if o.MappedIP != "" || o.ExternalIP != "" {
			if !known {
				uncertain = true
				return
			}
			targets = append(targets, o)
		}
		for _, member := range o.Members {
			visit(member)
		}
	}
	for _, name := range names {
		visit(name)
	}
	return targets, uncertain
}

func vipEgress(device fortinet.Device, vdom string, ingress []string, src, dst net.IP, input PolicyLookupInput, vip fortinet.AddressObject, addresses *addressResolver) ([]string, []string) {
	// Only one literal is safe. Do not select the start of a mapped range.
	mapped, err := netip.ParseAddr(strings.TrimSpace(vip.MappedIP))
	if err != nil || mapped.Zone() != "" || mapped.IsUnspecified() || mapped.Unmap().Is4() != (dst.To4() != nil) {
		return nil, nil
	}
	tuple := routeTuple{ingress: ingress, srcPort: input.SourcePort, dstPort: input.DestinationPort, dst: mapped.Unmap()}
	source, _ := netip.AddrFromSlice(src)
	tuple.src = source.Unmap()
	tuple.protocol, _ = protocolToNumber(input.Protocol)
	if vip.MappedPort != "" && vip.PortForward != "disable" {
		tuple.dstPort, err = strconv.Atoi(vip.MappedPort)
		if err != nil || tuple.dstPort < 1 || tuple.dstPort > 65535 {
			return nil, nil
		}
	}
	route := evaluateRouting(device, vdom, tuple, addresses)
	if route.Confidence != "configured" || len(route.Egress) != 1 {
		return nil, nil
	}
	return route.EgressInterfaces, route.EgressZones
}

func vipEvidence(targets []fortinet.AddressObject) []string {
	var evidence []string
	for _, o := range targets {
		if o.MappedIP == "" {
			continue
		}
		value := o.Name + " -> " + o.MappedIP
		if o.MappedPort != "" && o.PortForward != "disable" {
			value += ":" + o.MappedPort
		}
		evidence = append(evidence, value)
	}
	return evidence
}

func parseSubnet(value string) (*net.IPNet, bool) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		return network, err == nil
	}
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return nil, false
	}
	ip := net.ParseIP(parts[0])
	maskIP := net.ParseIP(parts[1])
	if ip == nil || maskIP == nil || ip.To4() == nil || maskIP.To4() == nil {
		return nil, false
	}
	mask := net.IPMask(maskIP.To4())
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, true
}

func newServiceResolver(objects []fortinet.ServiceObject) *serviceResolver {
	resolver := &serviceResolver{objects: make(map[string]fortinet.ServiceObject, len(objects)), visiting: make(map[string]bool)}
	for _, object := range objects {
		resolver.objects[object.Name] = object
	}
	return resolver
}

func (r *serviceResolver) matches(names []string, input PolicyLookupInput, negate bool) (matched, known bool, evidence []string) {
	if len(names) == 0 || containsFold(names, "all") {
		return !negate, true, []string{"ALL"}
	}
	unknown := false
	for _, name := range names {
		objectMatched, objectKnown := r.matchesOne(name, input)
		if objectMatched && objectKnown {
			return !negate, true, []string{name}
		}
		if objectMatched {
			matched = true
			evidence = append(evidence, name)
		}
		unknown = unknown || !objectKnown
	}
	if negate {
		return !unknown, !unknown, evidence
	}
	return matched, !unknown, evidence
}

func (r *serviceResolver) matchesOne(name string, input PolicyLookupInput) (bool, bool) {
	name = strings.TrimSpace(name)
	protocol := input.Protocol
	switch strings.ToLower(name) {
	case "all":
		return true, true
	case "all_tcp":
		return protocol == "tcp", true
	case "all_udp":
		return protocol == "udp", true
	}
	object, ok := r.objects[name]
	if !ok {
		// The ADOM's own service objects win; the built-in definitions only
		// cover predefined services missing from the read.
		switch strings.ToLower(name) {
		case "all_icmp":
			return protocol == "icmp", true
		case "all_icmp6":
			return protocol == "icmpv6", true
		case "ping", "ping6":
			wantProtocol, echoType := "icmp", 8
			if strings.EqualFold(name, "ping6") {
				wantProtocol, echoType = "icmpv6", 128
			}
			if protocol != wantProtocol {
				return false, true
			}
			return matchICMPTypeCode(&echoType, nil, input)
		}
		if builtin, found := builtinServices[strings.ToLower(name)]; found {
			return builtinProtocolPort(builtin, protocol, input.DestinationPort), true
		}
		return false, false
	}
	if r.visiting[name] {
		return false, false
	}
	r.visiting[name] = true
	defer delete(r.visiting, name)
	if len(object.Members) > 0 {
		matched, known, _ := r.matches(object.Members, input, false)
		return matched, known
	}
	if strings.EqualFold(object.Protocol, "IP") || (object.Protocol == "" && object.ProtocolNumber != nil) {
		if object.ProtocolNumber == nil || *object.ProtocolNumber < 0 || *object.ProtocolNumber > 255 {
			return false, false
		}
		return *object.ProtocolNumber == 0 || normalizeProtocol(strconv.Itoa(*object.ProtocolNumber)) == protocol, true
	}
	if configuredProtocol := normalizeProtocol(object.Protocol); isICMP(configuredProtocol) {
		if configuredProtocol != protocol {
			return false, true
		}
		return matchICMPTypeCode(object.ICMPType, object.ICMPCode, input)
	}
	hasPortRange := object.TCPPortRange != "" || object.UDPPortRange != "" || object.SCTPPortRange != "" || object.PortRange != ""
	if object.Protocol != "" && !serviceProtocolMatches(object.Protocol, protocol) || portlessProtocol(protocol) && hasPortRange {
		return false, true
	}
	selected := object.PortRange
	switch protocol {
	case "tcp":
		if object.TCPPortRange != "" {
			selected = object.TCPPortRange
		}
	case "udp":
		if object.UDPPortRange != "" {
			selected = object.UDPPortRange
		}
	case "sctp":
		if object.SCTPPortRange != "" {
			selected = object.SCTPPortRange
		}
	}
	if selected == "" {
		if !hasPortRange {
			// The object restricts the protocol only, so every port of that
			// protocol is covered and the protocol check above already passed.
			return true, true
		}
		// The range belongs to another protocol, so this object does not
		// cover the flow.
		return false, true
	}
	return servicePortsMatch(selected, input.DestinationPort, input.SourcePort)
}

func matchICMPTypeCode(icmpType, icmpCode *int, input PolicyLookupInput) (bool, bool) {
	known := true
	for _, field := range [2]struct{ configured, actual *int }{{icmpType, input.ICMPType}, {icmpCode, input.ICMPCode}} {
		if field.configured == nil {
			continue
		}
		if field.actual == nil || *field.configured < 0 || *field.configured > 255 {
			known = false
			continue
		}
		if *field.configured != *field.actual {
			return false, true
		}
	}
	return true, known
}

type builtinService struct {
	protocol string
	ports    string
}

var builtinServices = map[string]builtinService{
	"http":   {protocol: "tcp", ports: "80"},
	"https":  {protocol: "tcp", ports: "443"},
	"ssh":    {protocol: "tcp", ports: "22"},
	"ftp":    {protocol: "tcp", ports: "21"},
	"telnet": {protocol: "tcp", ports: "23"},
	"smtp":   {protocol: "tcp", ports: "25"},
	"smtps":  {protocol: "tcp", ports: "465"},
	"dns":    {protocol: "tcp/udp", ports: "53"},
	"ntp":    {protocol: "udp", ports: "123"},
	"ldap":   {protocol: "tcp", ports: "389"},
	"ldaps":  {protocol: "tcp", ports: "636"},
	"rdp":    {protocol: "tcp", ports: "3389"},
}

func builtinProtocolPort(service builtinService, protocol string, port int) bool {
	if !serviceProtocolMatches(service.protocol, protocol) {
		return false
	}
	return portInRanges(service.ports, port)
}

func serviceProtocolMatches(value, wanted string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || wanted == "any" {
		return true
	}
	for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == ',' || r == ' ' || r == ';' }) {
		if normalizeProtocol(token) == wanted || token == wanted {
			return true
		}
	}
	return false
}

// servicePortsMatch evaluates paired destination:source ranges. An omitted
// source port leaves a matching restricted range unresolved.
func servicePortsMatch(value string, destinationPort, sourcePort int) (bool, bool) {
	tentative := false
	for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
		destination, source, paired := strings.Cut(strings.Trim(token, "[]()\""), ":")
		if !portInRanges(destination, destinationPort) {
			continue
		}
		if !paired || source == "" || source == "0-65535" {
			return true, true
		}
		if sourcePort == 0 {
			tentative = true
			continue
		}
		if portInRanges(source, sourcePort) {
			return true, true
		}
	}
	return tentative, !tentative
}

func portInRanges(value string, port int) bool {
	for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
		token = strings.Trim(token, "[]()\"")
		// FortiOS writes "dstlow-dsthigh:srclow-srchigh"; the destination
		// port range is the part before the colon.
		if colon := strings.Index(token, ":"); colon >= 0 {
			token = token[:colon]
		}
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.SplitN(token, "-", 2)
			start, startErr := strconv.Atoi(parts[0])
			end, endErr := strconv.Atoi(parts[1])
			if startErr == nil && endErr == nil && port >= start && port <= end {
				return true
			}
			continue
		}
		if parsed, err := strconv.Atoi(token); err == nil && parsed == port {
			return true
		}
	}
	return false
}

func normalizeProtocol(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if number, err := strconv.Atoi(value); err == nil {
		switch number {
		case 6:
			return "tcp"
		case 17:
			return "udp"
		case 132:
			return "sctp"
		case 1:
			return "icmp"
		case 58:
			return "icmpv6"
		}
		if number >= 1 && number <= 255 {
			return strconv.Itoa(number)
		}
		return ""
	}
	switch value {
	case "any", "all":
		return "any"
	case "gre":
		return "47"
	case "esp":
		return "50"
	case "icmp6", "icmpv6", "ipv6-icmp":
		return "icmpv6"
	case "tcp", "udp", "sctp", "icmp":
		return value
	default:
		return ""
	}
}

func portlessProtocol(protocol string) bool {
	return isICMP(protocol) || protocol == "47" || protocol == "50"
}

func isICMP(protocol string) bool {
	return protocol == "icmp" || protocol == "icmpv6"
}

func flowProtocol(value string, ipv6 bool) (string, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return "", nil
	}
	protocol := normalizeProtocol(raw)
	if protocol == "" {
		return "", fmt.Errorf("unsupported protocol %q; use tcp, udp, sctp, icmp, icmpv6, gre, esp, any, or a number from 1 to 255", raw)
	}
	if ipv6 && strings.EqualFold(raw, "icmp") {
		return "icmpv6", nil
	}
	if protocol == "icmp" && ipv6 || protocol == "icmpv6" && !ipv6 {
		return "", fmt.Errorf("protocol %q does not match the flow's IP version", raw)
	}
	return protocol, nil
}

func validateICMP(protocol string, icmpType, icmpCode *int) error {
	if !isICMP(protocol) && (icmpType != nil || icmpCode != nil) {
		return fmt.Errorf("icmp_type and icmp_code require ICMP or ICMPv6")
	}
	if icmpType != nil && (*icmpType < 0 || *icmpType > 255) {
		return fmt.Errorf("icmp_type must be between 0 and 255")
	}
	if icmpCode != nil && (*icmpCode < 0 || *icmpCode > 255) {
		return fmt.Errorf("icmp_code must be between 0 and 255")
	}
	return nil
}

func bytesCompare(left, right net.IP) int {
	left = left.To16()
	right = right.To16()
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] < right[i] {
			return -1
		}
		if left[i] > right[i] {
			return 1
		}
	}
	return 0
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func containsString(values []string, wanted string) bool {
	return slices.Contains(values, wanted)
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}
