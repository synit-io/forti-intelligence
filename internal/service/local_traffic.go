package service

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

// A local question is scoped to one endpoint. It never falls back to a
// transit policy, rating lookup, live session or ADOM-wide log search.
func (s *Service) InvestigateLocal(ctx context.Context, in InvestigateInput) (any, error) {
	src, e1 := netip.ParseAddr(in.SourceIP)
	dst, e2 := netip.ParseAddr(in.DestinationIP)
	if e1 != nil || e2 != nil || src.Zone() != "" || dst.Zone() != "" || src.IsUnspecified() || dst.IsUnspecified() || src.Unmap().Is4() != dst.Unmap().Is4() {
		return nil, fmt.Errorf("local mode requires two concrete IP addresses of the same family")
	}
	src, dst = src.Unmap(), dst.Unmap()
	in.SourceIP, in.DestinationIP = src.String(), dst.String()
	protocol, err := flowProtocol(in.Protocol, dst.Is6())
	if err != nil || protocolFilter(protocol) == "" {
		return nil, fmt.Errorf("local mode requires one explicit protocol, for example icmp, tcp or udp")
	}
	in.Protocol = protocol
	if err := validateICMP(protocol, in.ICMPType, in.ICMPCode); err != nil {
		return nil, err
	}
	if portlessProtocol(protocol) {
		if in.DestinationPort != 0 || in.SourcePort != 0 {
			return nil, fmt.Errorf("omit ports for ICMP, ICMPv6, GRE and ESP")
		}
	} else if in.DestinationPort < 1 || in.DestinationPort > 65535 || in.SourcePort < 0 || in.SourcePort > 65535 || in.IncludeLogs && in.SourcePort == 0 {
		return nil, fmt.Errorf("supply destination_port and any known source_port in 1..65535. Both are required for local logs")
	}
	if strings.TrimSpace(in.VDOM) == "" || in.VRF != nil && *in.VRF < 0 || in.TraceNAT || in.IncludeReturnPath || in.PerHopLogs || in.URL != "" {
		return nil, fmt.Errorf("local mode requires device and vdom, optional nonnegative vrf and no transit, session or URL options")
	}
	if !in.IncludeLogs && (in.LogProfile != "" || in.LogADOM != "" || !in.LogStart.IsZero() || !in.LogEnd.IsZero()) {
		return nil, fmt.Errorf("enable include_logs for local log options")
	}
	if in.IncludeLogs && (strings.TrimSpace(in.LogProfile) == "" || strings.TrimSpace(in.LogADOM) == "" || in.LogStart.IsZero() || !in.LogStart.Before(in.LogEnd)) {
		return nil, fmt.Errorf("local logs require log_profile, log_adom and absolute log_start before log_end")
	}
	m, err := s.monitors(DeviceScope{Profile: in.Profile, ADOM: in.ADOM, Device: in.Device, VDOM: in.VDOM}, false)
	if err != nil {
		return nil, err
	}
	snapshot := s.snapshotGeneratedAt()
	device, ok := s.scopeDevice(m.Profile, m.ADOM, m.Device)
	if !ok || !slices.Contains(device.VDOMs, m.VDOM) {
		return nil, fmt.Errorf("select one inventory device and VDOM")
	}
	d, mixed := inventory.RoutingInstance(device, in.VRF)
	if mixed[m.VDOM] {
		return nil, fmt.Errorf("multiple routing instances in this VDOM. Supply vrf")
	}
	out := map[string]any{"mode": "local", "snapshot_at": snapshot, "data_as_of": d.DataAsOf, "flow": WireFlow{SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: in.DestinationPort, Protocol: protocol},
		"classification": "no_local_match", "note": "Exact inventory addresses identify candidates only. Check translations, service listeners and incident logs. No transit verdict or administrator settings are read."}
	if in.ICMPType != nil {
		out["icmp_type"] = *in.ICMPType
	}
	if in.ICMPCode != nil {
		out["icmp_code"] = *in.ICMPCode
	}
	uncertainInventory := policyEvidenceGap(d, m.VDOM) != "" || packageScopeUnavailable(s.store.Snapshot(), m.Profile, m.ADOM)
	if uncertainInventory {
		m.gap("inventory", "Some inventory reads failed or were retained. Verify current interface ownership.")
	}
	var owners []fortinet.Interface
	var ingress []string
	var inbound, outbound bool
	for _, iface := range d.Interfaces {
		if routeVDOM(iface.VDOM) != m.VDOM {
			continue
		}
		if in.SourceInterface != "" && iface.Name == in.SourceInterface {
			ingress = []string{iface.Name}
			if iface.Zone != "" {
				ingress = append(ingress, iface.Zone)
			}
		}
		to, from := inventory.InterfaceHasAddress(iface, dst), inventory.InterfaceHasAddress(iface, src)
		if to || from {
			owners = append(owners, iface)
		}
		inbound, outbound = inbound || to, outbound || from
	}
	if len(owners) == 0 {
		m.gap("interface", "Neither endpoint matches an interface address in scope. Use current mode to investigate possible forwarding.")
		return m.result(out)
	}
	if len(owners) != 1 || inbound && outbound {
		out["classification"] = "ambiguous"
		m.gap("interface", "Several local endpoint matches. Check VDOM, VRF and addresses before selecting a direction.")
		return m.result(out)
	}
	owner := owners[0]
	out["interface"], out["vrf"] = owner.Name, owner.VRF
	if in.SourceInterface != "" && len(ingress) == 0 {
		return nil, fmt.Errorf("supply one physical source_interface in this VDOM and VRF or omit it")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if outbound {
		out["classification"] = "local_out"
		out["note"] = "Possible firewall-originated traffic or source NAT. Inbound permissions and local-in rules do not decide local-out traffic. Verify the initiating service, source selection and routing separately."
	} else {
		out["classification"] = "local_in"
		if len(ingress) > 0 {
			out["source_interface"] = in.SourceInterface
		}
		out["allowaccess"] = m.interfaceAccess(ctx, owner, dst)
		if uncertainInventory {
			// A missing zone must not rule out its members or a corresponding VIP.
			ingress = nil
		}
		objects := s.policyObjects(ctx, m.manager, m.ADOM, dst.Is6(), true, snapshot)
		addresses := scopedAddressResolver(objects.addresses, d, m.VDOM)
		addresses.ingress = ingress
		services := newServiceResolver(objects.services)
		incomplete := len(objects.errors) > 0 || len(objects.warnings) > 0 || len(services.objects) != len(objects.services) || len(addresses.objects) != len(objects.addresses)
		if incomplete {
			m.gap("objects", "Incomplete manager address or service data. Verify VIPs and rule conditions separately.")
		}
		m.localVIPs(addresses, in, incomplete || uncertainInventory, out)
		m.localRules(ctx, in, addresses, services, dst.Is6(), incomplete || uncertainInventory, out)
		out["note"] = "An interface address can also be translated. The device reports interface permissions and local-in rules. Rule candidates use FortiManager objects. Verify schedules, service listeners, custom ports and installed objects separately. No transit or final access verdict."
	}
	if in.IncludeLogs {
		m.localLogs(ctx, in, owner.VRF, out)
	}
	if !snapshot.Equal(s.snapshotGeneratedAt()) {
		return nil, fmt.Errorf("inventory changed during local investigation. Retry with current interface ownership")
	}
	return m.result(out)
}

// Only return the permission list for the matching address. In particular
// secondary addresses can override the primary interface's permissions.
func (m *monitorReads) interfaceAccess(ctx context.Context, owner fortinet.Interface, ip netip.Addr) []string {
	if owner.Name == "" || owner.Name == "." || strings.ContainsAny(owner.Name, "/\\") || strings.Contains(owner.Name, "..") {
		m.gap("local_interface", "Unsupported interface name.")
		return nil
	}
	path := "/api/v2/cmdb/system/interface/" + url.PathEscape(owner.Name) + "?format=name%7Cvdom%7Cvrf%7Cip%7Callowaccess%7Csecondaryip%7Cipv6"
	rows := recordsOf(m.read(ctx, "local_interface", path))
	if len(rows) != 1 || monitorText(rows[0], "name") != owner.Name {
		m.gap("local_interface", "No unique interface record.")
		return nil
	}
	row := rows[0]
	vrf := monitorNumber(row, "vrf")
	if vrf != nil && *vrf != owner.VRF || vrf == nil && (row["vrf"] != nil || owner.VRF != 0) {
		m.gap("local_interface", "Unverified routing instance.")
		return nil
	}
	var permissions []any
	collect := func(record map[string]any, address, access string) {
		fields := strings.Fields(monitorText(record, address))
		if len(fields) == 0 {
			return
		}
		host, _, _ := strings.Cut(fields[0], "/")
		if value, e := netip.ParseAddr(host); e == nil && value.Unmap() == ip {
			permissions = append(permissions, record[access])
		}
	}
	if ip.Is4() {
		collect(row, "ip", "allowaccess")
		for _, secondary := range recordsOf(row["secondaryip"]) {
			collect(secondary, "ip", "allowaccess")
		}
	} else {
		v6, _ := row["ipv6"].(map[string]any)
		collect(v6, "ip6-address", "ip6-allowaccess")
		for _, secondary := range recordsOf(v6["ip6-extra-addr"]) {
			collect(secondary, "prefix", "allowaccess")
		}
	}
	if len(permissions) == 1 {
		if text, ok := permissions[0].(string); ok {
			return strings.Fields(text)
		}
		if list, ok := permissions[0].([]any); ok {
			names := []string{}
			for _, item := range list {
				name, ok := item.(string)
				if !ok {
					m.gap("local_interface", "Unreadable service permissions.")
					return nil
				}
				names = append(names, name)
			}
			return names
		}
	}
	m.gap("local_interface", "Address or permission list unavailable, conflicting or duplicated. Do not infer access.")
	return nil
}

func (m *monitorReads) localVIPs(addresses *addressResolver, in InvestigateInput, unknown bool, out map[string]any) {
	var names []string
	for _, obj := range addresses.objects {
		if obj.ExternalIP == "" && obj.MappedIP == "" {
			continue
		}
		constraint := addresses.vipConstraint(obj, in.DestinationPort, in.Protocol)
		if constraint == noMatch && obj.DynamicMappings == 0 {
			continue
		}
		hit, known := natLiteral(net.ParseIP(in.DestinationIP), obj.ExternalIP)
		if obj.DynamicMappings > 0 || !known || obj.ExternalIP == "0.0.0.0" || obj.ExternalIP == "::" {
			unknown = true
		} else if hit {
			if constraint != fullMatch {
				unknown = true
			}
			names = append(names, obj.Name)
		}
	}
	out["vip_overlap"] = "none_found"
	if len(names) > 0 {
		slices.Sort(names)
		out["vip_overlap"], out["vip_candidates"] = "possible", names[:min(25, len(names))]
		m.gap("vip", "A configured VIP could use this address. Check the original tuple and translation before assuming local delivery. Up to 25 names shown.")
	} else if unknown {
		out["vip_overlap"] = "unknown"
		m.gap("vip", "Cannot exclude translation for this address.")
	}
}

type localRule struct {
	ID           *int     `json:"policy_id"`
	Order        int      `json:"order"`
	Action       string   `json:"action"`
	Status       string   `json:"status"`
	Interfaces   []string `json:"interfaces"`
	Sources      []string `json:"source_addresses"`
	Destinations []string `json:"destination_addresses"`
	Services     []string `json:"services"`
	Schedule     string   `json:"schedule"`
	Match        string   `json:"conditions"`
	Negated      []string `json:"negated,omitempty"`
}

func (m *monitorReads) localRules(ctx context.Context, in InvestigateInput, addresses *addressResolver, services *serviceResolver, ipv6, incomplete bool, out map[string]any) {
	table := "local-in-policy"
	if ipv6 {
		table += "6"
	}
	out["local_rule_table"] = table
	path := "/api/v2/cmdb/firewall/" + table + "?count=100&format=policyid%7Cstatus%7Caction%7Cintf%7Csrcaddr%7Cdstaddr%7Cservice%7Cschedule%7Csrcaddr-negate%7Cdstaddr-negate%7Cservice-negate%7Cinternet-service-src%7Cha-mgmt-intf-only"
	data := m.read(ctx, "local_rules", path)
	if data == nil {
		return
	}
	rows := recordsOf(data)
	if len(rows) >= 100 {
		m.gap("local_rules", "Reached the 100-rule scan limit. Check remaining rules separately.")
	}
	if len(rows) == 0 && !emptyCollection(data) {
		m.gap("local_rules", "No readable rule collection.")
		return
	}
	rules := []localRule{}
	flow := PolicyLookupInput{SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: in.DestinationPort, Protocol: in.Protocol, ICMPType: in.ICMPType, ICMPCode: in.ICMPCode}
	tentative := false
	for i, r := range rows[:min(100, len(rows))] {
		rule := localRule{ID: monitorNumber(r, "policyid"), Order: i + 1, Action: monitorText(r, "action"), Status: monitorText(r, "status"), Schedule: monitorText(r, "schedule"), Match: "match"}
		if rule.Status == "disable" {
			continue
		}
		rule.Interfaces, _ = fortinet.ReferenceValues(r["intf"])
		rule.Sources, _ = fortinet.ReferenceValues(r["srcaddr"])
		rule.Destinations, _ = fortinet.ReferenceValues(r["dstaddr"])
		rule.Services, _ = fortinet.ReferenceValues(r["service"])
		if len(rule.Interfaces) > 0 && len(addresses.ingress) > 0 && !interfacePolicyMatch(rule.Interfaces, addresses.ingress) {
			continue
		}
		unknownIngress := len(rule.Interfaces) == 0 || len(addresses.ingress) == 0 && !containsFold(rule.Interfaces, "any")
		if rule.ID == nil || rule.Status != "enable" || (rule.Action != "accept" && rule.Action != "deny") ||
			rule.Schedule != "always" || unknownIngress || monitorText(r, "ha-mgmt-intf-only") == "enable" {
			rule.Match = "tentative"
		}
		unknownFlags := false
		for _, flag := range []string{"srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service-src", "ha-mgmt-intf-only"} {
			if v, ok := r[flag]; ok && v != "enable" && v != "disable" {
				unknownFlags = true
			}
		}
		negate := func(field string) bool {
			value := monitorText(r, field+"-negate")
			if value == "enable" {
				rule.Negated = append(rule.Negated, field)
				return true
			}
			return false
		}
		srcMatch, srcKnown, _ := addresses.side(rule.Sources, monitorText(r, "internet-service-src") == "enable", net.ParseIP(in.SourceIP), negate("srcaddr"), nil)
		dstMatch, dstKnown, _ := addresses.side(rule.Destinations, false, net.ParseIP(in.DestinationIP), negate("dstaddr"), nil)
		svcMatch, svcKnown, _ := services.matches(rule.Services, flow, negate("service"))
		// Missing objects can change the meaning of built-in names. Keep
		// candidates when we cannot reliably disprove the condition.
		if !incomplete && !unknownFlags && (srcKnown && !srcMatch || dstKnown && !dstMatch || len(rule.Services) != 0 && svcKnown && !svcMatch) {
			continue
		}
		if incomplete || unknownFlags || !srcKnown || !dstKnown || !svcKnown || len(rule.Services) == 0 {
			rule.Match = "tentative"
		}
		if rule.Match == "tentative" {
			tentative = true
		}
		if len(rules) == 25 {
			m.gap("local_rules", "More than 25 candidate rules. Verify remaining entries.")
			break
		}
		rules = append(rules, rule)
	}
	if tentative {
		m.gap("local_rules", "Some conditions are unresolved. Check ingress, schedule, objects, status and service constraints.")
	}
	out["local_in_candidates"] = rules
}

// Require the analyzer's local traffic subtype. An address alone could
// match a forwarded connection through a VIP.
func (m *monitorReads) localLogs(ctx context.Context, in InvestigateInput, vrf int, out map[string]any) {
	devices, err := m.app.analyzerDevices(ctx, in.LogProfile, in.LogADOM)
	name, reason := investigationLoggedName(devices, m.serial)
	if err != nil || reason != "" {
		m.gap("logs", "No verified logged device name. Local search skipped.")
		return
	}
	filter := andFilter(investigationLogFilter(in, RouteLookupOutput{}), "vd="+strconv.Quote(m.VDOM)+` AND subtype="local"`)
	rows, gap := m.app.eventPage(ctx, in.LogProfile, fortinet.LogSearchRequest{ADOM: in.LogADOM, Device: name, LogType: "traffic", StartTime: in.LogStart, EndTime: in.LogEnd, Filter: filter})
	if gap != "" {
		m.gap("logs", "No complete, readable local log page. Check mapping, log receipt, permissions and incident window.")
		return
	}
	var events []map[string]any
	skipped, unverified := false, false
	for _, row := range rows {
		at := historyTime(row)
		action := monitorText(row, "action")
		policyType := monitorText(row, "policytype")
		inbound := out["classification"] == "local_in" && (policyType == "local-in-policy" || policyType == "local-in-policy6")
		outbound := out["classification"] == "local_out" && policyType == "local-out-policy"
		if at.IsZero() || at.Before(in.LogStart) || at.After(in.LogEnd) || action == "" || monitorText(row, "subtype") != "local" || row["type"] != nil && row["type"] != "traffic" ||
			!eventScopeMatches(row, in.LogADOM, name, m.serial, m.VDOM) ||
			!sessionAddressMatches(monitorText(row, "srcip"), in.SourceIP) || !sessionAddressMatches(monitorText(row, "dstip"), in.DestinationIP) || fmt.Sprint(row["proto"]) != protocolFilter(in.Protocol) ||
			!portlessProtocol(in.Protocol) && (valueOrZero(monitorNumber(row, "srcport")) != in.SourcePort || valueOrZero(monitorNumber(row, "dstport")) != in.DestinationPort) ||
			in.SourceInterface != "" && monitorText(row, "srcintf") != in.SourceInterface ||
			row["policytype"] != nil && !inbound && !outbound {
			skipped = true
			continue
		}
		matches := true
		if policyType == "" {
			unverified = true
		}
		checkVRF := in.VRF
		if row["vrf"] != nil || vrf != 0 {
			checkVRF = &vrf
		}
		for key, want := range map[string]*int{"icmptype": in.ICMPType, "icmpcode": in.ICMPCode, "vrf": checkVRF} {
			if want == nil {
				continue
			}
			if got := monitorNumber(row, key); got == nil {
				if row[key] != nil {
					matches = false
				} else {
					unverified = true
				}
			} else if *got != *want {
				matches = false
			}
		}
		if !matches {
			skipped = true
			continue
		}
		events = append(events, map[string]any{
			"at": at, "action": action, "policy_type": policyType,
			"policy_id": monitorNumber(row, "policyid"), "session_id": monitorNumber(row, "sessionid"),
			"srcintf": monitorText(row, "srcintf"), "dstintf": monitorText(row, "dstintf"),
		})
	}
	if skipped {
		m.gap("logs", "Some rows did not verify local identity, direction, time or flow. Excluded those rows.")
	}
	if unverified {
		m.gap("logs", "Some records lack policy direction or requested ICMP or VRF fields. Treat events as candidates.")
	}
	out["observed_local"] = map[string]any{"log_profile": in.LogProfile, "log_adom": in.LogADOM, "devname": name, "start": in.LogStart, "end": in.LogEnd, "events": events}
}
