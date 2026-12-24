package service

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// Use the fixed phase-2 selector projection only. Never read a phase-1
// configuration or interpolate a user-supplied tunnel name into a resource.
const phase2Resource = "/api/v2/cmdb/vpn.ipsec/phase2-interface?format=name%7Cphase1name%7Csrc-addr-type%7Cdst-addr-type%7Csrc-subnet%7Cdst-subnet%7Csrc-subnet6%7Cdst-subnet6%7Csrc-port%7Cdst-port%7Cprotocol"

type VPNQuery struct {
	DeviceScope
	Tunnel          string `json:"tunnel,omitempty" jsonschema:"Exact IPsec tunnel name. Reads only IPsec and phase-2 selectors, omitting SSL-VPN users."`
	Direction       string `json:"direction,omitempty" jsonschema:"Inner flow direction relative to the tunnel, outbound (default) or inbound"`
	SourceIP        string `json:"source_ip,omitempty" jsonschema:"Original inner source address. With tunnel supply both addresses, both ports and protocol."`
	DestinationIP   string `json:"destination_ip,omitempty" jsonschema:"Original inner destination address"`
	SourcePort      int    `json:"source_port,omitempty" jsonschema:"Original TCP or UDP source port"`
	DestinationPort int    `json:"destination_port,omitempty" jsonschema:"Original TCP or UDP destination port"`
	Protocol        string `json:"protocol,omitempty" jsonschema:"tcp or udp for an inner flow"`
}

type vpnSelector struct {
	Name        string `json:"name"`
	Local       string `json:"local_subnet"`
	Remote      string `json:"remote_subnet"`
	Protocol    *int   `json:"protocol"`
	LocalPort   *int   `json:"local_port"`
	RemotePort  *int   `json:"remote_port"`
	Match       string `json:"flow_match,omitempty"`
	Association string `json:"association"`
}

type vpnCounters struct {
	Incoming  *int   `json:"incoming_bytes"`
	Outgoing  *int   `json:"outgoing_bytes"`
	Direction string `json:"counter_pattern"`
}
type vpnAssociation struct {
	Name  string `json:"name"`
	State string `json:"state"`
	vpnCounters
}

func (s *Service) VPNStatus(ctx context.Context, q VPNQuery) (any, error) {
	f := WireFlow{SourceIP: q.SourceIP, DestinationIP: q.DestinationIP, SourcePort: q.SourcePort, DestinationPort: q.DestinationPort, Protocol: q.Protocol}
	byFlow := f != (WireFlow{})
	if q.Tunnel == "" && !byFlow && q.Direction == "" {
		return s.GetVPNStatus(ctx, q.DeviceScope)
	}
	if strings.TrimSpace(q.Tunnel) == "" {
		return nil, fmt.Errorf("an exact tunnel name is required for an inner flow")
	}
	if q.Direction != "" && (!byFlow || q.Direction != "outbound" && q.Direction != "inbound") {
		return nil, fmt.Errorf("direction requires a complete flow and must be outbound or inbound")
	}
	if byFlow {
		var err error
		if f, err = exactFlow(f); err != nil {
			return nil, err
		}
		if q.Direction == "" {
			q.Direction = "outbound"
		}
	}
	m, err := s.monitors(q.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"tunnel": q.Tunnel, "note": "A phase-2 name links configuration to reported association state, not a particular packet. Counters are cumulative. One direction at zero cannot prove a return-path failure. Check both ends and incident logs."}
	var tunnels []map[string]any
	for _, row := range recordsOf(m.read(ctx, "tunnel", "ipsec")) {
		if monitorText(row, "name", "p1name", "parent") == q.Tunnel {
			tunnels = append(tunnels, row)
		}
	}
	var active []vpnAssociation
	associationGap := false
	if len(tunnels) != 1 {
		m.gap("tunnel", "No unique tunnel observation. Check the name, VDOM and dial-up peers.")
	} else {
		row := tunnels[0]
		state := monitorText(row, "status", "state", "connection_status")
		if state == "" {
			state = "unknown"
			m.gap("tunnel", "Missing tunnel state. Verify parent and child status separately.")
		}
		out["tunnel_state"] = state
		out["counters"] = m.vpnCounts(row)
		rawSA := firstField(row, "proxyid", "proxyid_list", "phase2")
		observations := recordsOf(rawSA)
		if list, ok := rawSA.([]any); ok && len(observations) != len(list) {
			associationGap = true
			m.gap("tunnel", "Incomplete association list.")
		}
		for _, sa := range observations {
			if len(active) == 100 {
				associationGap = true
				m.gap("tunnel", "Association limit reached.")
				break
			}
			name := monitorText(sa, "p2name", "name")
			if name == "" {
				associationGap = true
				m.gap("tunnel", "A phase-2 record lacks a name.")
				continue
			}
			state := strings.ToLower(monitorText(sa, "status", "state"))
			if state != "up" && state != "down" {
				state = "unknown"
				m.gap("tunnel", "Missing or unsupported association state.")
			}
			active = append(active, vpnAssociation{Name: name, State: state, vpnCounters: m.vpnCounts(sa)})
		}
		if len(active) == 0 {
			m.gap("tunnel", "No readable phase-2 associations. Tunnel state alone is insufficient.")
		}
	}
	out["associations"] = active
	oriented := f
	if q.Direction == "inbound" {
		oriented = f.reverse()
	}
	var selectors []vpnSelector
	seen := map[string]int{}
	for _, row := range recordsOf(m.read(ctx, "phase2", phase2Resource)) {
		if monitorText(row, "phase1name", "phase1_name") != q.Tunnel {
			continue
		}
		if len(selectors) == 100 {
			associationGap = true
			m.gap("phase2", "Selector limit reached.")
			break
		}
		sel := vpnSelector{Name: monitorText(row, "name"), Local: vpnNetwork(row, "src"), Remote: vpnNetwork(row, "dst"),
			Protocol: monitorNumber(row, "protocol"), LocalPort: monitorNumber(row, "src-port"), RemotePort: monitorNumber(row, "dst-port"), Association: "unknown"}
		if !byFlow && (sel.Local == "" || sel.Remote == "" || sel.Protocol == nil || sel.LocalPort == nil || sel.RemotePort == nil) {
			m.gap("phase2", "Selector fields unavailable. Verify named or range selectors separately.")
		}
		if sel.Name == "" || seen[sel.Name] > 0 {
			m.gap("phase2", "Missing or duplicate selector name.")
		}
		seen[sel.Name]++
		if byFlow {
			sel.Match = sel.match(oriented)
			if sel.Match == "unknown" {
				m.gap("phase2", "Incomplete subnet, protocol or ports. Named and range selectors need separate verification.")
			}
		}
		selectors = append(selectors, sel)
	}
	if len(selectors) == 0 {
		m.gap("phase2", "No readable phase2-interface selector for this tunnel. Check permissions and tunnel type.")
	}
	for i := range selectors {
		sel := &selectors[i]
		var matches []string
		for _, sa := range active {
			if sa.Name == sel.Name {
				matches = append(matches, sa.State)
			}
		}
		if len(matches) == 1 && !associationGap && seen[sel.Name] == 1 && sel.Name != "" {
			sel.Association = matches[0]
		} else {
			m.gap("association", "Selector has no unique observed association.")
		}
	}
	out["selectors"] = selectors
	if byFlow {
		out["inner_flow"], out["direction"] = f, q.Direction
		m.vpnForwarding(ctx, q.Tunnel, q.Direction, f, out)
	}
	return m.result(out)
}

func (m *monitorReads) vpnCounts(row map[string]any) vpnCounters {
	c := vpnCounters{Incoming: monitorNumber(row, "incoming_bytes"), Outgoing: monitorNumber(row, "outgoing_bytes"), Direction: "unknown"}
	switch {
	case c.Incoming == nil || c.Outgoing == nil:
		m.gap("counters", "Directional byte counters missing. Unitless counters are not converted.")
	case *c.Incoming > 0 && *c.Outgoing > 0:
		c.Direction = "both"
	case *c.Incoming > 0:
		c.Direction = "incoming_only"
	case *c.Outgoing > 0:
		c.Direction = "outgoing_only"
	default:
		c.Direction = "both_zero"
	}
	return c
}

func vpnNetwork(row map[string]any, side string) string {
	kind := monitorText(row, side+"-addr-type")
	field := side + "-subnet"
	switch kind {
	case "subnet6":
		field += "6"
	case "subnet":
	case "":
		if row[field] == nil {
			field += "6"
		} else if row[field+"6"] != nil {
			return ""
		}
	default:
		return ""
	}
	value := strings.Join(fortinet.ObjectReferences(row[field]), " ")
	network, ok := parseSubnet(value)
	if !ok {
		return ""
	}
	_, bits := network.Mask.Size()
	if bits == 0 || (bits == 128) != strings.HasSuffix(field, "6") {
		return ""
	}
	return network.String()
}

func (sel vpnSelector) match(f WireFlow) string {
	local, e1 := netip.ParsePrefix(sel.Local)
	remote, e2 := netip.ParsePrefix(sel.Remote)
	if e1 != nil || e2 != nil || local.Addr().Is4() != remote.Addr().Is4() || sel.Protocol == nil || *sel.Protocol > 255 || sel.LocalPort == nil || *sel.LocalPort > 65535 || sel.RemotePort == nil || *sel.RemotePort > 65535 {
		return "unknown"
	}
	if !local.Contains(netip.MustParseAddr(f.SourceIP)) || !remote.Contains(netip.MustParseAddr(f.DestinationIP)) ||
		*sel.Protocol != 0 && strconv.Itoa(*sel.Protocol) != protocolFilter(f.Protocol) || *sel.LocalPort != 0 && *sel.LocalPort != f.SourcePort || *sel.RemotePort != 0 && *sel.RemotePort != f.DestinationPort {
		return "mismatch"
	}
	return "match"
}

// Reuse the ordinary scoped policy evaluator, but never include raw lookup
// documents, comments, identity conditions or unrelated policy rows.
func (m *monitorReads) vpnForwarding(ctx context.Context, tunnel, direction string, f WireFlow, out map[string]any) {
	ingress := ""
	if direction == "inbound" {
		ingress = tunnel
	}
	route, err := m.app.ResolveRoute(ctx, RouteLookupInput{Profile: m.Profile, ADOM: m.ADOM, Device: m.Device, VDOM: m.VDOM, SourceIP: f.SourceIP, IP: f.DestinationIP, Protocol: f.Protocol, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, SourceInterface: ingress})
	var paths []map[string]any
	for _, d := range route.Decisions {
		paths = append(paths, map[string]any{"vrf": d.VRF, "stage": d.Stage, "confidence": d.Confidence, "egress_interfaces": d.EgressInterfaces})
	}
	out["configured_routes"] = paths
	out["route_snapshot_at"] = route.GeneratedAt
	if err != nil || len(paths) != 1 || route.Decisions[0].Confidence == "tentative" {
		m.gap("route", "No unique confident route. Verify ingress and routing instance.")
	}
	if direction == "outbound" && len(paths) == 1 {
		d := route.Decisions[0]
		if len(d.EgressInterfaces) == 1 && d.Confidence == "configured" {
			out["configured_egress_matches_tunnel"] = d.EgressInterfaces[0] == tunnel
		} else {
			m.gap("route", "No unique configured tunnel egress.")
		}
	}
	policy, e := m.app.LookupPolicies(ctx, PolicyLookupInput{Profile: m.Profile, ADOM: m.ADOM, Device: m.Device, VDOM: m.VDOM, SourceIP: f.SourceIP, DestinationIP: f.DestinationIP, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol, SourceInterface: ingress})
	out["policy_snapshot_at"] = policy.SnapshotAt
	out["configured_policies"] = policy.Decisions
	if e != nil || !policy.Complete || len(policy.Decisions) == 0 {
		m.gap("policy", "Incomplete configured policy evidence. Check lookup_firewall_policy with this inner flow and ingress.")
	}
	var lookups []map[string]any
	for _, v := range policy.LiveLookups {
		if v.Error != "" || v.PolicyID == nil {
			m.gap("policy_lookup", "No verified live policy ID.")
			continue
		}
		lookups = append(lookups, map[string]any{"ingress": v.SourceInterface, "policy_id": *v.PolicyID, "read_at": v.ReadAt, "agreement": v.Agreement, "vrf": v.VRF})
	}
	out["live_policy_lookups"] = lookups
	if len(lookups) == 0 {
		m.gap("policy_lookup", "No live policy lookup confirmed this ingress.")
	}
}
