package service

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type RoutingNeighborQuery struct {
	DeviceScope
	Peer   string `json:"peer,omitempty" jsonschema:"Exact neighbor IP and BGP learned-from address. Omit to compare peers. Never matches a next hop or router ID."`
	Prefix string `json:"prefix,omitempty" jsonschema:"Exact network CIDR, e.g. 10.30.0.0/24. Adds discovered BGP paths and active routes for that prefix."`
	Family string `json:"family,omitempty" jsonschema:"ipv4 or ipv6. Inferred from prefix or peer, otherwise ipv4. IPv6 uses BGP monitors only for neighbors."`
	VRF    *int   `json:"vrf,omitempty" jsonschema:"One reported routing instance, including zero. Older releases may support fewer VRFs."`
}

const routingRowLimit = 32

type routingNeighbor struct {
	IP        string `json:"neighbor_ip"`
	VRF       *int   `json:"vrf"`
	State     string `json:"state,omitempty"`
	RouterID  string `json:"router_id,omitempty"`
	RemoteAS  *int   `json:"remote_as,omitempty"`
	Priority  *int   `json:"priority,omitempty"`
	Interface string `json:"interface,omitempty"`
}

type bgpPath struct {
	Prefix             string `json:"prefix"`
	VRF                *int   `json:"vrf"`
	LearnedFrom        string `json:"learned_from,omitempty"`
	PeerState          string `json:"peer_state,omitempty"`
	NextHop            string `json:"next_hop,omitempty"`
	Origin             string `json:"origin,omitempty"`
	ASPath             string `json:"as_path,omitempty"`
	LocalPreference    *int   `json:"local_preference,omitempty"`
	MED                *int   `json:"med,omitempty"`
	Weight             *int   `json:"weight,omitempty"`
	Received           *bool  `json:"received"`
	Selected           *bool  `json:"selected"`
	Installed          *bool  `json:"installed"`
	Advertised         *bool  `json:"advertised"`
	ActiveNextHopMatch *bool  `json:"active_next_hop_match"`
}

type installedRoute struct {
	Prefix string `json:"prefix"`
	VRF    *int   `json:"vrf"`
	LiveRouteNextHop
}

type routingEvidence struct {
	*monitorReads
	query  RoutingNeighborQuery
	status map[string]string
}

func (q *RoutingNeighborQuery) validate() error {
	if q.VRF != nil && (*q.VRF < 0 || *q.VRF > 511) {
		return fmt.Errorf("vrf must be between 0 and 511")
	}
	if q.Family != "" && q.Family != "ipv4" && q.Family != "ipv6" {
		return fmt.Errorf("family must be ipv4 or ipv6")
	}
	if q.Prefix != "" {
		p, err := netip.ParsePrefix(q.Prefix)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return fmt.Errorf("prefix must be an IPv4 or IPv6 network CIDR with no host bits")
		}
		q.Prefix = p.String()
		if q.Family == "" {
			q.Family = routeFamily(p.Addr())
		} else if q.Family != routeFamily(p.Addr()) {
			return fmt.Errorf("prefix and family must agree")
		}
	}
	if q.Peer != "" {
		ip, valid := routingAddress(q.Peer)
		if !valid || ip.IsUnspecified() {
			return fmt.Errorf("peer must be one unicast IPv4 or IPv6 address")
		}
		if q.Family != "" && q.Family != routeFamily(ip) {
			return fmt.Errorf("peer, prefix and family must use the same address family")
		}
		q.Peer, q.Family = ip.String(), routeFamily(ip)
	}
	if q.Family == "" {
		q.Family = "ipv4"
	}
	return nil
}

func routingAddress(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	return ip, err == nil && ip.Zone() == "" && !ip.Is4In6() && !ip.IsMulticast() && ip.String() != "255.255.255.255"
}

func routeFamily(ip netip.Addr) string {
	if ip.Is6() {
		return "ipv6"
	}
	return "ipv4"
}

// RoutingNeighbors preserves the original three-monitor overview. An exact
// prefix opts into the potentially large BGP path monitor.
func (s *Service) RoutingNeighbors(ctx context.Context, q RoutingNeighborQuery) (any, error) {
	if q.Peer == "" && q.Prefix == "" && q.Family == "" && q.VRF == nil {
		return s.GetRoutingNeighbors(ctx, q.DeviceScope)
	}
	if err := q.validate(); err != nil {
		return nil, err
	}
	m, err := s.monitors(q.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	device, ok := s.scopeDevice(m.Profile, m.ADOM, m.Device)
	if !ok || len(policyDeviceScopes(device, m.VDOM)) != 1 {
		return nil, fmt.Errorf("filtered routing checks require one inventoried device and VDOM")
	}

	r := routingEvidence{monitorReads: m, query: q, status: map[string]string{}}
	suffix := ""
	if q.Family == "ipv6" {
		suffix = "6"
	}
	out := map[string]any{"family": q.Family, "source_status": r.status}
	if q.Peer != "" {
		out["peer"] = q.Peer
	}
	if q.VRF != nil {
		out["vrf"] = q.VRF
	}
	// Identify the peers for the prefix before limiting the neighbor list.
	var paths []bgpPath
	if q.Prefix != "" {
		resource := "/api/v2/monitor/router/bgp/paths" + suffix
		if q.VRF != nil {
			resource += "?vrf=" + strconv.Itoa(*q.VRF)
		}
		paths = r.paths(ctx, resource)
	}
	bgp := r.neighbors(ctx, "bgp", "/api/v2/monitor/router/bgp/neighbors"+suffix, paths)
	out["bgp_neighbors"] = bgp
	if q.Family == "ipv4" {
		out["ospf_neighbors"] = r.neighbors(ctx, "ospf", canonicalFortiGateResource("ospf-neighbors"), nil)
	}
	if q.Prefix != "" {
		routes := r.installed(ctx, "/api/v2/monitor/router/"+q.Family+"?ip_mask="+url.QueryEscape(q.Prefix))
		r.correlate(paths, bgp, routes)
		out["prefix"], out["bgp_paths"], out["installed_routes"] = q.Prefix, paths, routes
		out["selection"] = r.selection(paths)
		out["note"] = "Selection covers matching BGP paths. Active routes cover the exact prefix across protocols, independent of peer. Matching next hops do not identify a peer. Null flags are unknown. Verify received and advertised routes separately on the device."
	}
	return m.result(out)
}

// Keep independent sources usable when another monitor fails. Never echo a
// rejected response or include arbitrary appliance fields in the projection.
func (r *routingEvidence) rows(ctx context.Context, source, resource string) ([]map[string]any, *int) {
	r.status[source] = "unavailable"
	proxy, err := r.app.readProxy(ctx, r.manager, r.DeviceScope, resource, r.monitorReads)
	if err != nil {
		r.gap(source, "Monitor unavailable ("+string(fortinet.DescribeError(err).Kind)+"). Verify scope, permissions and firmware support.")
		return nil, nil
	}
	// The decoder may strip scope and pagination from the raw reply. Read
	// both envelopes, then project only the decoded table.
	var table routingTable
	_, rawOK := table.unwrap(proxy.Raw, r.query.Family)
	data, ok := table.unwrap(proxy.Data, r.query.Family)
	if !rawOK || !ok || table.vrf != nil && r.query.VRF != nil && *table.vrf != *r.query.VRF {
		r.gap(source, "Monitor returned conflicting tables, address families or VRFs.")
		return nil, nil
	}
	if single, ok := data.(map[string]any); ok {
		if _, found := fieldValue(single, "neighbor_ip", "nlri_prefix"); found {
			data = []any{single}
		}
	}
	rows, meta, skipped := monitorRecords(data)
	if rows == nil {
		r.gap(source, "Unrecognized monitor response. Verify the device's routing monitor format.")
		return nil, nil
	}
	r.readAt[source] = proxy.ReadAt
	r.status[source] = "available"
	if table.incomplete || meta.truncated || skipped > 0 {
		r.incomplete(source, "Some rows were unreadable or the monitor returned an incomplete page.")
	}
	return rows, table.vrf
}

type routingTable struct {
	vrf        *int
	incomplete bool
}

// A single-device request must have one table. Flattening multiple target
// responses would discard the VRF and continuation flags of each target.
func (t *routingTable) unwrap(value any, family string) (any, bool) {
	envelope, _ := value.(map[string]any)
	if list, ok := value.([]any); ok {
		if len(list) == 1 {
			envelope, _ = list[0].(map[string]any)
		} else {
			for _, item := range list {
				row, _ := item.(map[string]any)
				// The proxy decoder can merge separate data or payload arrays.
				if _, wrapped := fieldValue(row, "response", "data", "payload"); wrapped {
					return nil, false
				}
			}
		}
	}
	// Choosing between two tables could validate a different envelope from
	// the one the proxy decoder selected.
	var nested any
	for key, child := range envelope {
		switch strings.ToLower(key) {
		case "response", "results", "records", "data", "payload", "items", "details", "sessions":
			if child != nil {
				if nested != nil {
					return nil, false
				}
				nested = child
			}
		}
	}
	if nested == nil {
		return value, true
	}
	var ok bool
	t.vrf, ok = routingLabels(envelope, family, t.vrf)
	if !ok {
		return nil, false
	}
	t.incomplete = t.incomplete || fortinet.MoreRecords(envelope)
	return t.unwrap(nested, family)
}

// One warning per source keeps a large table of malformed rows bounded.
func (r *routingEvidence) incomplete(source, reason string) {
	if r.status[source] == "available" {
		r.status[source] = "partial"
		r.gap(source, reason)
	}
}

func routingLabels(row map[string]any, family string, vrf *int) (*int, bool) {
	for key, raw := range row {
		switch strings.ToLower(key) {
		case "ip_version", "family":
			v := strings.ToLower(fmt.Sprint(raw))
			if v != family && "ipv"+v != family {
				return nil, false
			}
		case "vrf", "vrf_id", "vrf-id":
			n, err := strconv.Atoi(fmt.Sprint(raw))
			if err != nil || n < 0 || n > 511 || vrf != nil && *vrf != n {
				return nil, false
			}
			vrf = &n
		}
	}
	return vrf, true
}

func (r *routingEvidence) instance(source string, row map[string]any, tableVRF *int) (*int, bool) {
	vrf, ok := routingLabels(row, r.query.Family, tableVRF)
	if !ok {
		r.incomplete(source, "Invalid or conflicting routing instance or address family.")
		return nil, false
	}
	if vrf == nil {
		r.incomplete(source, "Missing VRF. Unscoped rows cannot be joined or used for a specific VRF.")
		return nil, r.query.VRF == nil
	}
	return vrf, r.query.VRF == nil || *r.query.VRF == *vrf
}

func (r *routingEvidence) nextHop(source string, row map[string]any) string {
	address, ok := haLabel(row, "next_hop", "nexthop", "gateway")
	if ok && address == "" {
		return ""
	}
	ip, valid := routingAddress(address)
	if !ok || !valid || routeFamily(ip) != r.query.Family {
		r.incomplete(source, "A next hop could not be verified.")
		return ""
	}
	return ip.String()
}

func (r *routingEvidence) full(source string, n int) bool {
	if n < routingRowLimit {
		return false
	}
	r.incomplete(source, "Only the first 32 matching rows are shown. Narrow the scope or check the full table on the device.")
	return true
}

func (r *routingEvidence) neighbors(ctx context.Context, source, resource string, paths []bgpPath) []routingNeighbor {
	result := []routingNeighbor{}
	peers := make(map[string]bool)
	for _, p := range paths {
		if p.LearnedFrom != "" {
			peers[p.LearnedFrom] = true
		}
	}
	rows, tableVRF := r.rows(ctx, source, resource)
	for _, row := range rows {
		address, ok := haLabel(row, "neighbor_ip", "neighbor-ip", "remote_ip", "ip", "peer_ip")
		ip, valid := routingAddress(address)
		if !ok || !valid || ip.IsUnspecified() || routeFamily(ip) != r.query.Family {
			r.incomplete(source, "Invalid or missing neighbor address.")
			continue
		}
		if r.query.Peer != "" && ip.String() != r.query.Peer || len(peers) > 0 && !peers[ip.String()] {
			continue
		}
		vrf, ok := r.instance(source, row, tableVRF)
		if !ok {
			continue
		}
		if r.full(source, len(result)) {
			break
		}
		n := routingNeighbor{IP: ip.String(), VRF: vrf, State: monitorText(row, "state", "status"), RouterID: monitorText(row, "router_id", "router-id"), Interface: monitorText(row, "interface")}
		if n.State == "" {
			r.incomplete(source, "Missing neighbor state.")
		}
		if source == "bgp" {
			n.RemoteAS = monitorNumber(row, "remote_as")
		} else {
			n.Priority = monitorNumber(row, "priority")
		}
		result = append(result, n)
	}
	return result
}

// FortiOS can split BGP network layer reachability information into an
// address and length. Active route rows usually carry a single ip_mask.
func routeMonitorPrefix(row map[string]any) (netip.Prefix, bool) {
	var prefix netip.Prefix
	for _, key := range []string{"nlri_prefix", "prefix", "ip_mask", "network", "destination"} {
		value, ok := row[key]
		if !ok {
			continue
		}
		raw, _ := value.(string)
		if !strings.Contains(raw, "/") {
			length := firstField(row, "nlri_prefix_len", "prefix_len", "prefix_length")
			raw += "/" + fmt.Sprint(length)
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() || prefix.IsValid() && prefix != p {
			return netip.Prefix{}, false
		}
		prefix = p
	}
	for _, key := range []string{"nlri_prefix_len", "prefix_len", "prefix_length"} {
		if row[key] != nil {
			n := monitorNumber(row, key)
			if n == nil || *n != prefix.Bits() {
				return netip.Prefix{}, false
			}
		}
	}
	return prefix, prefix.IsValid()
}

func (r *routingEvidence) match(source string, row map[string]any, tableVRF *int) (*int, bool) {
	p, ok := routeMonitorPrefix(row)
	if !ok || routeFamily(p.Addr()) != r.query.Family {
		r.incomplete(source, "Some route prefixes or address families could not be verified.")
		return nil, false
	}
	if p.String() != r.query.Prefix {
		return nil, false
	}
	return r.instance(source, row, tableVRF)
}

func (r *routingEvidence) flag(row map[string]any, fields ...string) *bool {
	var flag *bool
	for _, key := range fields {
		raw, ok := row[key]
		if !ok || raw == nil {
			continue
		}
		value, err := strconv.ParseBool(fmt.Sprint(raw))
		if err != nil || flag != nil && *flag != value {
			r.incomplete("bgp_paths", "Invalid or conflicting BGP path flags.")
			return nil
		}
		flag = &value
	}
	return flag
}

func (r *routingEvidence) paths(ctx context.Context, resource string) []bgpPath {
	const source = "bgp_paths"
	result := []bgpPath{}
	rows, tableVRF := r.rows(ctx, source, resource)
	for _, row := range rows {
		vrf, ok := r.match(source, row, tableVRF)
		if !ok {
			continue
		}
		peer, valid := haLabel(row, "learned_from", "peer", "peer_ip", "neighbor_ip")
		ip, unicast := routingAddress(peer)
		if !valid || !unicast || ip.IsUnspecified() || routeFamily(ip) != r.query.Family {
			r.incomplete(source, "No verified learned-from address on a path. A gateway cannot identify its peer.")
			peer = ""
		} else {
			peer = ip.String()
		}
		if r.query.Peer != "" && peer != r.query.Peer {
			continue
		}
		if r.full(source, len(result)) {
			break
		}
		p := bgpPath{
			Prefix: r.query.Prefix, VRF: vrf, LearnedFrom: peer,
			NextHop: r.nextHop(source, row),
			Origin:  monitorText(row, "origin"), ASPath: monitorText(row, "as_path", "aspath"),
			LocalPreference: monitorNumber(row, "local_pref"), MED: monitorNumber(row, "med"), Weight: monitorNumber(row, "weight"),
			Received:   r.flag(row, "received", "is_received"),
			Selected:   r.flag(row, "is_best", "best", "selected", "is_selected"),
			Installed:  r.flag(row, "installed", "is_installed"),
			Advertised: r.flag(row, "advertised", "is_advertised"),
		}
		if p.LocalPreference == nil {
			p.LocalPreference = monitorNumber(row, "local_preference")
		}
		if p.Selected == nil {
			r.incomplete(source, "The path monitor did not report a usable best-path flag.")
		}
		if p.NextHop == "" {
			r.incomplete(source, "A BGP path lacks a next hop.")
		}
		result = append(result, p)
	}
	return result
}

func (r *routingEvidence) installed(ctx context.Context, resource string) []installedRoute {
	const source = "installed_routes"
	result := []installedRoute{}
	rows, tableVRF := r.rows(ctx, source, resource)
	for _, row := range rows {
		vrf, ok := r.match(source, row, tableVRF)
		if !ok {
			continue
		}
		if r.full(source, len(result)) {
			break
		}
		if _, valid := haLabel(row, "type", "protocol"); !valid {
			r.incomplete(source, "Invalid or conflicting routing protocols.")
			continue
		}
		hop := liveNextHop(row)
		hop.Gateway = r.nextHop(source, row)
		if hop.Type == "" || hop.Gateway == "" && (hop.Interface == "" || strings.EqualFold(hop.Type, "bgp")) {
			r.incomplete(source, "An active route lacks its protocol or next hop.")
		}
		result = append(result, installedRoute{Prefix: r.query.Prefix, VRF: vrf, LiveRouteNextHop: hop})
	}
	return result
}

func (r *routingEvidence) correlate(paths []bgpPath, neighbors []routingNeighbor, routes []installedRoute) {
	ambiguous := false
	for i := range paths {
		p := &paths[i]
		if p.VRF == nil {
			continue
		}
		if p.LearnedFrom != "" && r.status["bgp"] == "available" {
			var states []string
			for _, n := range neighbors {
				if n.VRF != nil && *n.VRF == *p.VRF && n.IP == p.LearnedFrom {
					states = append(states, n.State)
				}
			}
			if len(states) == 1 {
				p.PeerState = states[0]
			} else {
				ambiguous = true
			}
		}
		// Compare only BGP next hops for this exact prefix and VRF. Recursive
		// resolution may change the installed gateway, even for the best path.
		if p.NextHop == "" || p.NextHop == "0.0.0.0" || p.NextHop == "::" || r.status["installed_routes"] != "available" {
			continue
		}
		p.ActiveNextHopMatch = new(false)
		for _, active := range routes {
			if active.VRF != nil && *active.VRF == *p.VRF && strings.EqualFold(active.Type, "bgp") && active.Gateway == p.NextHop {
				*p.ActiveNextHopMatch = true
				break
			}
		}
	}
	if ambiguous {
		r.gap("correlation", "No unique neighbor for a learned-from address and VRF. Verify the peer state.")
	}
}

func (r *routingEvidence) selection(paths []bgpPath) string {
	if r.status["bgp_paths"] != "available" {
		return "unknown"
	}
	if len(paths) == 0 {
		return "no_matching_path"
	}
	selected := false
	for _, p := range paths {
		if p.VRF == nil || *p.VRF != *paths[0].VRF || p.Selected == nil {
			return "unknown"
		}
		selected = selected || *p.Selected
	}
	if selected {
		return "selected"
	}
	return "not_selected"
}
