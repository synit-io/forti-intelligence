package service

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type SDWANQuery struct {
	DeviceScope
	Member          string `json:"member,omitempty" jsonschema:"One configured interface name, for example wan1. Omit for all members."`
	RuleID          int    `json:"rule_id,omitempty" jsonschema:"Positive configured SD-WAN service rule ID. Omit for all rules."`
	SourceIP        string `json:"source_ip,omitempty" jsonschema:"For flow mode supply both IP addresses, both ports and protocol instead of member or rule_id"`
	DestinationIP   string `json:"destination_ip,omitempty" jsonschema:"Destination IP of the exact flow"`
	SourcePort      int    `json:"source_port,omitempty" jsonschema:"Original source port of the flow"`
	DestinationPort int    `json:"destination_port,omitempty" jsonschema:"Original destination port of the flow"`
	Protocol        string `json:"protocol,omitempty" jsonschema:"tcp or udp for a flow"`
}

func (s *Service) InterfacesWithLive(ctx context.Context, scope DeviceScope, raw, fresh bool) (any, error) {
	if strings.TrimSpace(scope.VDOM) == "" {
		return nil, fmt.Errorf("include_live requires one explicit vdom")
	}
	m, err := s.monitors(scope, false)
	if err != nil {
		return nil, err
	}
	configured, err := s.GetInterfaces(ctx, m.Profile, m.ADOM, m.Device, m.VDOM, raw, fresh)
	if err != nil {
		return nil, err
	}
	live, err := m.result(map[string]any{"interfaces": m.interfaceLinks(ctx, nil)})
	if err != nil {
		return nil, err
	}
	configured.(map[string]any)["live"] = live
	return configured, nil
}

type linkSample struct {
	Interface string          `json:"interface"`
	Admin     any             `json:"admin"`
	Link      any             `json:"link"`
	Counters  map[string]*int `json:"counters"`
	Decreased []string        `json:"possible_reset_or_wrap,omitempty"`
	Previous  time.Time       `json:"previous_read_at,omitzero"`
}
type counterSample struct {
	generation, serial string
	at                 time.Time
	links              []linkSample
}

// A decrease in cumulative counts can signal a reset, wrap or replacement.
// Reusing a cached response must never produce a second observation.
func (m *monitorReads) compareLinks(links []linkSample) []linkSample {
	now := m.readAt["interfaces"]
	if now.IsZero() || len(links) == 0 || m.serial == "" {
		return links
	}
	s := m.app
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if !s.cacheWriteAllowed(m.epoch) {
		return links
	}
	if s.interfaceSamples == nil {
		s.interfaceSamples = make(map[DeviceScope]counterSample)
	}
	evictOlderThan(s.interfaceSamples, 5*time.Minute, func(v counterSample) time.Time { return v.at })
	prior := s.interfaceSamples[m.DeviceScope]
	if m.generation == prior.generation && prior.serial == m.serial {
		if now.Equal(prior.at) {
			return prior.links
		}
		if now.Before(prior.at) {
			return links
		}
		for i := range links {
			for _, old := range prior.links {
				if old.Interface != links[i].Interface {
					continue
				}
				links[i].Previous = prior.at
				for name, val := range links[i].Counters {
					if before := old.Counters[name]; before != nil && val != nil && *val < *before {
						links[i].Decreased = append(links[i].Decreased, name)
					}
				}
				slices.Sort(links[i].Decreased)
			}
		}
	}
	s.interfaceSamples[m.DeviceScope] = counterSample{m.generation, m.serial, now, links}
	return links
}

func (m *monitorReads) interfaceLinks(ctx context.Context, selected map[string]bool) []linkSample {
	data := m.read(ctx, "interfaces", "interfaces")
	var links []linkSample
	seen := map[string]bool{}
	for _, row := range namedMonitorRows(data, "name") {
		name := monitorText(row, "name", "interface")
		if name == "" || seen[name] {
			m.gap("interfaces", "Missing or duplicate interface name.")
			continue
		}
		seen[name] = true
		link := linkSample{Interface: name, Admin: firstField(row, "admin", "admin_status", "admin_state"), Link: firstField(row, "link", "link_status", "link_state"), Counters: map[string]*int{}}
		missing := link.Link == nil || link.Admin == nil
		for _, field := range []string{"rx_errors", "tx_errors", "rx_dropped", "tx_dropped"} {
			count := monitorNumber(row, field)
			if count == nil {
				count = monitorNumber(row, strings.ReplaceAll(field, "dropped", "drops"))
			}
			link.Counters[field] = count
			missing = missing || count == nil
		}
		if missing && (selected == nil || selected[name]) {
			m.gap("interfaces", name+": missing admin, link or error/drop counters. Null means unknown.")
		}
		links = append(links, link)
	}
	if data != nil && len(links) == 0 {
		m.gap("interfaces", "No readable interface samples.")
	}
	links = m.compareLinks(links)
	if selected == nil {
		return links
	}
	var filtered []linkSample
	for _, link := range links {
		if selected[link.Interface] {
			filtered = append(filtered, link)
		}
	}
	if len(filtered) < len(selected) {
		m.gap("interfaces", "Missing one or more member interfaces.")
	}
	return filtered
}

// Some monitor versions key results by interface rather than returning an array.
func namedMonitorRows(data any, key string) []map[string]any {
	obj, ok := data.(map[string]any)
	if !ok || monitorText(obj, "interface", "name", "link") != "" {
		return recordsOf(data)
	}
	for _, field := range []string{"results", "data", "response", "records"} {
		if obj[field] != nil {
			return namedMonitorRows(obj[field], key)
		}
	}
	var rows []map[string]any
	for _, name := range slices.Sorted(maps.Keys(obj)) {
		if entry, ok := obj[name].(map[string]any); ok {
			row := maps.Clone(entry)
			if row[key] == nil {
				row[key] = name
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func (s *Service) GetSDWANStatus(ctx context.Context, q SDWANQuery) (any, error) {
	flow := WireFlow{SourceIP: q.SourceIP, DestinationIP: q.DestinationIP, SourcePort: q.SourcePort, DestinationPort: q.DestinationPort, Protocol: q.Protocol}
	byFlow := flow != (WireFlow{})
	if q.RuleID < 0 || q.Member != "" && strings.TrimSpace(q.Member) == "" || q.Member != "" && q.RuleID != 0 || byFlow && (q.Member != "" || q.RuleID != 0) {
		return nil, fmt.Errorf("supply one member interface, positive rule_id or exact flow")
	}
	var err error
	if byFlow {
		flow, err = exactFlow(flow)
		if err != nil {
			return nil, err
		}
	}
	m, err := s.monitors(q.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	device, found := s.scopeDevice(m.Profile, m.ADOM, m.Device)
	config, ok := sdwanConfigFor(device, m.VDOM)
	fields := map[string]any{"configured_probes": config.Probes, "configured_at": device.SDWANAsOf, "configured_status": config.Status, "observed_selection": nil, "note": "Rule order and eligible members describe configuration. Probes measure individual targets. Only a verified session supplies observed egress. It cannot prove delivery or explain why this path was chosen."}
	if !found || !ok || device.DataError != "" || device.SDWANAsOf.IsZero() {
		m.gap("inventory", "Missing or potentially stale SD-WAN configuration. Verify inventory status.")
	}
	all := map[int]fortinet.SDWANMember{}
	for _, member := range config.Members {
		all[member.SeqNum] = member
	}
	var rules []fortinet.SDWANRule
	var eligible []fortinet.SDWANMember
	for _, rule := range config.Rules {
		if q.RuleID != 0 && rule.ID != q.RuleID {
			continue
		}
		candidates := sdwanRuleMembers(config, rule, all)
		if q.Member != "" && !slices.ContainsFunc(candidates, func(v fortinet.SDWANMember) bool { return v.Interface == q.Member }) {
			continue
		}
		rules = append(rules, rule)
		if q.RuleID != 0 && rule.Status != "disable" && config.Status != "disable" {
			eligible = append(eligible, candidates...)
		}
	}
	if q.RuleID != 0 && len(rules) != 1 {
		m.gap("rules", "Rule absent or ambiguous across families. Check configuration.")
		eligible = nil
	}
	if byFlow {
		route, e := s.ResolveRoute(ctx, RouteLookupInput{Profile: m.Profile, ADOM: m.ADOM, Device: m.Device, VDOM: m.VDOM, SourceIP: flow.SourceIP, IP: flow.DestinationIP, SourcePort: flow.SourcePort, DestinationPort: flow.DestinationPort, Protocol: flow.Protocol})
		fields["flow"], fields["configured_decisions"] = flow, route.Decisions
		if e != nil {
			m.gap("routing", e.Error())
		} else if len(route.Decisions) != 1 || route.Decisions[0].SDWANRule == nil || route.Decisions[0].Confidence == "tentative" {
			m.gap("routing", "No unique configured SD-WAN rule for this flow. Inspect the routing decision.")
		} else {
			eligible = route.Decisions[0].SDWANRule.Members
		}
		fields["observed_selection"] = m.sessionEgress(ctx, flow)
	}
	var members []fortinet.SDWANMember
	selected := map[string]bool{}
	for _, member := range config.Members {
		if q.RuleID != 0 && !slices.ContainsFunc(rules, func(rule fortinet.SDWANRule) bool {
			return (len(rule.PriorityMembers) == 0 && len(rule.PriorityZones) == 0) || slices.Contains(rule.PriorityMembers, member.SeqNum) || slices.Contains(rule.PriorityZones, member.Zone)
		}) {
			continue
		}
		if q.Member != "" && q.Member != member.Interface {
			continue
		}
		members = append(members, member)
		selected[member.Interface] = true
		if !byFlow && q.RuleID == 0 && member.Status != "disable" && config.Status != "disable" {
			eligible = append(eligible, member)
		}
	}
	fields["members"], fields["rules"], fields["eligible_members"] = members, rules, eligible
	if len(selected) == 0 {
		m.gap("members", "No matching configured members.")
		return m.result(fields)
	}
	fields["links"] = m.interfaceLinks(ctx, selected)
	fields["health"] = m.probes(ctx, "sdwan-health", selected)
	fields["sla"] = m.probes(ctx, "sdwan-sla", selected)
	if !byFlow {
		fields["selection_gap"] = "Supply an exact flow to check current session egress."
	}
	return m.result(fields)
}

func (m *monitorReads) sessionEgress(ctx context.Context, f WireFlow) any {
	v, err := m.app.GetFirewallSessions(ctx, SessionQuery{DeviceScope: m.DeviceScope, SourceIP: f.SourceIP, DestinationIP: f.DestinationIP, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol})
	if err != nil {
		m.gap("session", err.Error())
		return nil
	}
	sample := v.(map[string]any)
	m.readAt["session"], _ = sample["read_at"].(time.Time)
	rows := sample["sessions"].([]map[string]any)
	if len(rows) != 1 || sample["unreadable_rows"] != 0 || sample["indeterminate_rows"] != 0 || sample["limit_reached"] == true || rows[0]["egress_interface"] == nil {
		m.gap("session", "A unique exact session with explicit egress was unavailable. Selection unknown.")
		return nil
	}
	return map[string]any{"interface": rows[0]["egress_interface"], "source": "fortigate_session", "vrf": rows[0]["vrf"], "policy_id": rows[0]["policy_id"]}
}

func (m *monitorReads) probes(ctx context.Context, source string, selected map[string]bool) []map[string]any {
	data := m.read(ctx, source, source)
	seen := map[string]bool{}
	var samples []map[string]any
	missing := false
	for _, group := range namedMonitorRows(data, "health_check") {
		rows := []map[string]any{group}
		if monitorText(group, "interface", "link") == "" && group["health_check"] != nil {
			rows = namedMonitorRows(group, "interface")
		}
		for _, row := range rows {
			name := monitorText(row, "interface", "link", "name")
			if !selected[name] {
				continue
			}
			seen[name] = true
			sample := map[string]any{"interface": name, "probe": firstField(group, "health_check", "probe", "name"), "server": firstField(row, "server", "probe_target", "destination"), "state": firstField(row, "state", "status"), "sla_targets_met": firstField(row, "sla_targets_met"), "sla_map": firstField(row, "sla_map"), "latency": firstField(row, "latency", "latency_avg"), "jitter": firstField(row, "jitter", "jitter_avg"), "packet_loss": firstField(row, "packetloss", "packet_loss", "loss"), "timestamp": firstField(row, "timestamp", "time", "last_update")}
			for _, field := range []string{"server", "state", "sla_targets_met", "latency", "jitter", "packet_loss", "timestamp"} {
				missing = missing || sample[field] == nil
			}
			samples = append(samples, sample)
		}
	}
	if data != nil && (len(seen) < len(selected) || missing) {
		m.gap(source, "Missing member samples or probe fields. Null means unknown. read_at is the monitor read time.")
	}
	return samples
}
