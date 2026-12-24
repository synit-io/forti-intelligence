package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type PolicyInspectionQuery struct {
	DeviceScope
	Package  string          `json:"package" jsonschema:"Exact assigned package name or nested path"`
	Table    string          `json:"table" jsonschema:"Source policy table. Use policy for consolidated IPv4 and IPv6 policies."`
	PolicyID int             `json:"policy_id" jsonschema:"One positive rule ID in this package and table."`
	Incident *PolicyIncident `json:"incident,omitempty" jsonschema:"Optional exact TCP or UDP tuple and absolute incident window. Runs traffic and one inspection log search only when selected."`
}

type PolicyIncident struct {
	SourceIP        string    `json:"source_ip" jsonschema:"Source address seen by this firewall"`
	DestinationIP   string    `json:"destination_ip" jsonschema:"Destination address seen by this firewall"`
	SourcePort      int       `json:"source_port" jsonschema:"Source port seen by this firewall"`
	DestinationPort int       `json:"destination_port" jsonschema:"Destination port seen by this firewall"`
	Protocol        string    `json:"protocol" jsonschema:"tcp or udp"`
	LogProfile      string    `json:"log_profile" jsonschema:"Explicit FortiAnalyzer profile"`
	LogADOM         string    `json:"log_adom" jsonschema:"Explicit FortiAnalyzer ADOM"`
	Start           time.Time `json:"log_start" jsonschema:"Window start as RFC3339 with offset"`
	End             time.Time `json:"log_end" jsonschema:"Window end as RFC3339 with offset"`
	Type            string    `json:"inspection_type" jsonschema:"One inspection log type, for example attack for IPS"`
}

type inspectionAction struct {
	Section   string              `json:"section"`
	ID        *int                `json:"id,omitempty"`
	Action    string              `json:"action"`
	Status    string              `json:"status,omitempty"`
	Selectors map[string][]string `json:"selectors,omitempty"`
}

type inspectionEngine struct {
	Name    string             `json:"name"`
	Actions []inspectionAction `json:"actions,omitempty"`
}

func (s *Service) GetPolicyInspection(ctx context.Context, q PolicyInspectionQuery) (any, error) {
	if strings.TrimSpace(q.Package) == "" || strings.TrimSpace(q.VDOM) == "" || !slices.Contains(policyTableNames, q.Table) || q.PolicyID <= 0 {
		return nil, fmt.Errorf("supply device, vdom, package, table (policy, policy6, security-policy or proxy-policy) and a positive policy_id")
	}
	var flow WireFlow
	if in := q.Incident; in != nil {
		var err error
		flow, err = exactFlow(WireFlow{SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: in.DestinationPort, Protocol: in.Protocol})
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.LogProfile) == "" || strings.TrimSpace(in.LogADOM) == "" || in.Start.IsZero() || !in.Start.Before(in.End) || !slices.Contains(InspectionLogTypes, in.Type) {
			return nil, fmt.Errorf("incident requires log_profile, log_adom, log_start before log_end and a supported inspection_type")
		}
	}
	m, err := s.monitors(q.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	snapshot := s.snapshotGeneratedAt()
	device, ok := s.scopeDevice(m.Profile, m.ADOM, m.Device)
	if !ok || !slices.Contains(device.VDOMs, m.VDOM) {
		return nil, fmt.Errorf("select one inventory device and VDOM")
	}
	out := map[string]any{"package": q.Package, "table": q.Table, "policy_id": q.PolicyID, "snapshot_at": snapshot,
		"note": "Profiles and actions describe current configuration. Check status, UTM, profile conditions and installation. Only scoped incident events can show observed actions. Even matching UUIDs do not establish which configuration revision ran."}
	packages, known := s.snapshotPackages(m.Profile, m.ADOM)
	assigned := 0
	for _, pkg := range packages {
		if pkg.Name == q.Package && policyScopeIncludes(pkg.Members, device, m.VDOM) {
			assigned++
		}
	}
	if !known || assigned != 1 {
		m.gap("package", "No unique verified package assignment for this device and VDOM. Check inventory_status.")
		return m.result(out)
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	tables, errs := s.packagePolicies(ctx, m.manager, m.ADOM, q.Package, []string{q.Table}, snapshot)
	if err := errs[q.Table]; err != nil {
		m.gap("policy", "Cannot verify this policy table ("+string(fortinet.DescribeError(err).Kind)+").")
		return m.result(out)
	}
	var matches []fortinet.FirewallPolicy
	for _, p := range tables[q.Table] {
		if p.PolicyID != q.PolicyID || p.Device != "" && p.Device != m.Device || p.VDOM != "" && p.VDOM != m.VDOM || len(p.Scope) > 0 && !policyScopeIncludes(p.Scope, device, m.VDOM) {
			continue
		}
		if !scopeLabelsMatch(p.Raw, m.DeviceScope, m.serial) {
			m.gap("policy", "Returned policy labels conflict with the selected scope.")
			return m.result(out)
		}
		if raw := firstField(p.Raw, "_scope", "scope"); raw != nil && !emptyCollection(raw) && len(p.Scope) == 0 {
			m.gap("policy", "Cannot verify the rule's reported install targets.")
			return m.result(out)
		}
		matches = append(matches, p)
	}
	if len(matches) != 1 {
		m.gap("policy", "No unique matching rule in the verified scope. Check table, policy_id and install targets.")
		return m.result(out)
	}
	p := matches[0]
	out["rule"] = map[string]any{
		"uuid": p.UUID, "name": p.Name, "status": p.Status, "action": p.Action,
		"utm_status": p.UTMStatus, "inspection_mode": p.InspectionMode, "profile_type": p.ProfileType, "logtraffic": p.LogTraffic,
	}
	if (p.UTMStatus != "enable" && p.UTMStatus != "disable") || (p.Status != "enable" && p.Status != "disable") {
		m.gap("policy", "Policy status or UTM state unavailable. Check whether inspection is enabled.")
	}
	refs := map[string]string{
		"application/list": p.ApplicationList, "ips/sensor": p.IPSSensor,
		"dnsfilter/profile": p.DNSFilterProfile, "antivirus/profile": p.AVProfile,
		"webfilter/profile": p.WebFilterProfile, "firewall/ssl-ssh-profile": p.SSLSSHProfile,
	}
	fields := p.Raw
	grouped := strings.EqualFold(p.ProfileType, "group")
	if grouped {
		out["profile_group"] = p.ProfileGroup
		fields = m.readInspectionObject(ctx, "firewall/profile-group", p.ProfileGroup)
	} else if p.ProfileGroup != "" && p.ProfileType == "" || p.ProfileType != "" && !strings.EqualFold(p.ProfileType, "single") {
		m.gap("profile_group", "Missing or unsupported profile type. Cannot choose between group and individual references.")
		clear(refs)
	}
	anyReference := false
	for kind := range refs {
		key := usageFields[kind][0]
		value := firstField(fields, strings.ReplaceAll(key, "_", "-"), key)
		if grouped || value != nil {
			refs[kind] = ""
			names, ok := fortinet.ReferenceValues(value)
			if !ok || len(names) > 1 {
				m.gap(kind, "Ambiguous or unreadable profile reference.")
			} else if len(names) == 1 {
				refs[kind] = names[0]
			}
		}
		anyReference = anyReference || refs[kind] != ""
	}
	if !anyReference && strings.EqualFold(p.UTMStatus, "enable") {
		m.gap("policy", "Inspection enabled but no supported profile references were verified.")
	}
	out["references"] = refs
	engines := map[string]inspectionEngine{}
	for _, kind := range []string{"application/list", "ips/sensor", "dnsfilter/profile", "antivirus/profile"} {
		if name := refs[kind]; name != "" {
			engine := inspectionEngine{Name: name}
			if row := m.readInspectionObject(ctx, kind, name); row != nil {
				engine.Actions = m.profileActions(kind, row)
			}
			engines[kind] = engine
		}
	}
	out["configured_engines"] = engines
	if q.Incident != nil {
		m.inspectionEvents(ctx, *q.Incident, flow, p, q.Table, refs, out)
	}
	if !snapshot.Equal(s.snapshotGeneratedAt()) {
		return nil, fmt.Errorf("inventory changed during inspection. Retry with the current assignment")
	}
	return m.result(out)
}

// Only read exact ADOM objects referenced by the chosen policy. Do not
// substitute a global object or the base record of a dynamic mapping.
func (m *monitorReads) readInspectionObject(ctx context.Context, kind, name string) map[string]any {
	if strings.TrimSpace(name) == "" || name == "." || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		m.gap(kind, "Missing or unsupported profile name.")
		return nil
	}
	path := "/pm/config/adom/" + escapeSegment(m.ADOM) + "/obj/" + kind + "/" + escapeSegment(name)
	raw, err := m.manager.Read(ctx, path, map[string]any{"loadsub": 1})
	if err != nil {
		m.gap(kind, "Profile unavailable ("+string(fortinet.DescribeError(err).Kind)+"). Verify ADOM and permissions.")
		return nil
	}
	rows := recordsOf(raw)
	_, meta, skipped := monitorRecords(raw)
	if meta.truncated || skipped > 0 || len(rows) != 1 || monitorText(rows[0], "name") != name || !scopeLabelsMatch(rows[0], m.DeviceScope, m.serial) {
		m.gap(kind, "No unique profile in this scope.")
		return nil
	}
	row := rows[0]
	if mapping := firstField(row, "dynamic_mapping", "dynamic-mapping"); mapping != nil && !emptyCollection(mapping) {
		m.gap(kind, "Per-device profile overrides require separate verification.")
		return nil
	}
	m.readAt[kind] = time.Now()
	return row
}

func emptyCollection(value any) bool {
	switch v := value.(type) {
	case []any:
		return len(v) == 0
	case []map[string]any:
		return len(v) == 0
	}
	return false
}

func (m *monitorReads) profileActions(kind string, row map[string]any) []inspectionAction {
	const maxActions = 32
	var actions []inspectionAction
	incomplete := false
	add := func(section, field string, r map[string]any, selectors ...string) {
		action := monitorText(r, field, strings.ReplaceAll(field, "-", "_"))
		if action == "" || len(actions) >= maxActions {
			incomplete = true
			return
		}
		item := inspectionAction{Section: section, Action: action, ID: monitorNumber(r, "id"), Status: monitorText(r, "status"), Selectors: map[string][]string{}}
		for _, key := range selectors {
			if v := r[key]; v != nil {
				values, ok := fortinet.ReferenceValues(v)
				if !ok || len(values) == 0 || len(values) > 16 {
					incomplete = true
				}
				item.Selectors[key] = values[:min(16, len(values))]
			}
		}
		actions = append(actions, item)
	}
	entries := func(section string, v any, keys ...string) {
		records := recordsOf(v)
		if list, ok := v.([]any); ok && len(records) != len(list) {
			incomplete = true
		}
		if len(records) > maxActions || v != nil && !emptyCollection(v) && len(records) == 0 {
			incomplete = true
		}
		for _, r := range records[:min(len(records), maxActions)] {
			add(section, "action", r, keys...)
		}
	}
	switch kind {
	case "application/list":
		for _, key := range []string{"other-application-action", "unknown-application-action"} {
			if firstField(row, key, strings.ReplaceAll(key, "-", "_")) != nil {
				add(key, key, row)
			}
		}
		entries("entries", row["entries"], "application", "category", "risk")
	case "ips/sensor":
		if firstField(row, "block-malicious-url", "block_malicious_url") != nil {
			add("block-malicious-url", "block-malicious-url", row)
		}
		entries("entries", row["entries"], "rule", "severity", "protocol", "target")
	case "dnsfilter/profile":
		if firstField(row, "block-botnet", "block_botnet") != nil {
			add("block-botnet", "block-botnet", row)
		}
		ftgdRaw := firstField(row, "ftgd-dns", "ftgd_dns")
		ftgd, ok := ftgdRaw.(map[string]any)
		if ftgdRaw != nil && !ok {
			incomplete = true
		}
		entries("ftgd-dns.filters", ftgd["filters"], "category")
		domain, _ := firstField(row, "domain-filter", "domain_filter").(map[string]any)
		if id := firstField(domain, "domain-filter-table", "domain_filter_table"); id != nil && fmt.Sprint(id) != "0" {
			m.gap(kind, "Separate static domain filter table referenced. Verify its entries.")
		}
	case "antivirus/profile":
		for _, protocol := range []string{"http", "ftp", "smtp", "pop3", "imap", "mapi", "cifs", "nntp", "ssh"} {
			if section, ok := row[protocol].(map[string]any); ok {
				add(protocol, "av-scan", section)
			} else if row[protocol] != nil {
				incomplete = true
			}
		}
	}
	if incomplete || len(actions) == 0 {
		m.gap(kind, "Missing, unreadable or limited action details. Verify the original profile. Limits are 32 actions and 16 values per selector.")
	}
	return actions
}

func (m *monitorReads) inspectionEvents(ctx context.Context, in PolicyIncident, flow WireFlow, p fortinet.FirewallPolicy, table string, refs map[string]string, out map[string]any) {
	h := History{LogProfile: in.LogProfile, LogADOM: in.LogADOM, Start: in.Start, End: in.End, InspectionType: in.Type}
	hop := historyHop{DeviceScope: m.DeviceScope, Before: flow, Serial: m.serial}
	devices, err := m.app.analyzerDevices(ctx, in.LogProfile, in.LogADOM)
	name, reason := investigationLoggedName(devices, m.serial)
	if err != nil || reason != "" {
		m.gap("mapping", "Analyzer identity unavailable or ambiguous. No log search performed.")
		return
	}
	hop.LoggedName = name
	traffic, gap := m.app.historyEvents(ctx, h, &hop, nil)
	matches := func(event historyEvent) bool {
		return event.Policy == p.PolicyID && (event.PolicyTable == "" || event.PolicyTable == table) && (p.UUID == "" || event.PolicyUUID == "" || strings.EqualFold(event.PolicyUUID, p.UUID))
	}
	if gap != "" || len(traffic) != 1 || !matches(traffic[0]) {
		m.gap("traffic", "No unique complete traffic event matching the tuple and policy identity. Verify identity, window, page and policy UUID.")
		return
	}
	parent := traffic[0]
	observed := map[string]any{"incident": in, "devname": name, "traffic": parent, "link": "candidate_by_id"}
	out["observed"] = observed
	if parent.PolicyUUID != "" && p.UUID != "" {
		observed["link"] = "matching_uuid"
	} else {
		m.gap("policy_uuid", "No comparable traffic UUID. The rule ID could refer to another table, package or revision.")
	}
	events, gap := m.app.historyEvents(ctx, h, &hop, &parent)
	if gap != "" || len(events) == 0 || slices.ContainsFunc(events, func(e historyEvent) bool { return !matches(e) }) {
		m.gap("inspection", "No complete, unambiguous inspection page for this session and policy. Verify log visibility, time, IDs and inspection type.")
		return
	}
	observed["inspection"] = events
	engine := map[string]string{"app-ctrl": "application/list", "attack": "ips/sensor", "virus": "antivirus/profile", "dns": "dnsfilter/profile", "webfilter": "webfilter/profile", "ssl": "firewall/ssl-ssh-profile"}[in.Type]
	if slices.ContainsFunc(events, func(e historyEvent) bool { return e.Profile != "" && e.Profile != refs[engine] }) {
		m.gap("inspection_profile", "The logged profile could not be matched to the current reference. Verify the installed revision at the incident time.")
	}
}
