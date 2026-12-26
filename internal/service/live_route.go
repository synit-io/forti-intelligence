package service

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type LiveRouteEvidence struct {
	ReadAt time.Time `json:"read_at,omitzero"`
	VRF    *int      `json:"vrf,omitempty"`
	DeviceScope
	Status   string           `json:"status"`
	Resource string           `json:"resource"`
	Matches  []LiveRouteMatch `json:"matches"`
	Warnings []string         `json:"warnings,omitempty"`
	Error    string           `json:"error,omitempty"`
}

type LiveRouteMatch struct {
	Prefix   string             `json:"prefix"`
	VRF      *int               `json:"vrf,omitempty"`
	NextHops []LiveRouteNextHop `json:"next_hops"`
}

type LiveRouteNextHop struct {
	Gateway   string `json:"gateway,omitempty"`
	Interface string `json:"interface,omitempty"`
	Type      string `json:"type,omitempty"`
	Distance  *int   `json:"distance,omitempty"`
	Metric    *int   `json:"metric,omitempty"`
	Priority  *int   `json:"priority,omitempty"`
	EqualCost bool   `json:"equal_cost,omitempty"`
}

func (s *Service) liveRoute(ctx context.Context, snapshot inventory.Snapshot, scope inventory.RouteQuery, dest netip.Addr) *LiveRouteEvidence {
	resource := "/api/v2/monitor/router/ipv4"
	if dest.Is6() {
		resource = "/api/v2/monitor/router/ipv6"
	}
	evidence := &LiveRouteEvidence{
		DeviceScope: DeviceScope{Profile: scope.Profile, ADOM: scope.ADOM, Device: scope.Device, VDOM: scope.VDOM}, VRF: scope.VRF,
		Status: "unavailable", Resource: resource, Matches: []LiveRouteMatch{},
	}
	var devices []fortinet.Device
	for _, device := range snapshot.Devices {
		if device.Name == scope.Device && (scope.Profile == "" || scope.Profile == device.Profile) && (scope.ADOM == "" || scope.ADOM == device.ADOM) {
			devices = append(devices, device)
		}
	}
	if len(devices) != 1 {
		evidence.Error = fmt.Sprintf("Device %q matches %d inventory scopes. Use a unique device, profile and ADOM after inventory is ready.", scope.Device, len(devices))
		return evidence
	}
	device := devices[0]
	evidence.Profile, evidence.ADOM = device.Profile, device.ADOM
	if len(policyDeviceScopes(device, scope.VDOM)) == 0 {
		evidence.Error = fmt.Sprintf("VDOM %q is not inventoried on this device", scope.VDOM)
		return evidence
	}
	monitor, err := s.deviceMonitor(device, scope.VDOM)
	if err != nil {
		evidence.Error = err.Error()
		return evidence
	}
	proxy, err := s.readProxy(ctx, monitor.manager, monitor.DeviceScope, resource, monitor)
	if err != nil {
		evidence.Error = err.Error()
		return evidence
	}
	if monitor.generation != s.deviceCachePrefix() {
		evidence.Error = "Inventory identity changed during route lookup."
		return evidence
	}
	evidence.ReadAt = proxy.ReadAt
	readLiveRoute(proxy, dest, evidence)
	return evidence
}

func readLiveRoute(proxy fortinet.ProxyResult, dest netip.Addr, evidence *LiveRouteEvidence) {
	// A VRF can be present only on the envelope stripped by the proxy decoder.
	family := routeFamily(dest)
	var table routingTable
	_, rawOK := table.unwrap(proxy.Raw, family)
	data, ok := table.unwrap(proxy.Data, family)
	if !rawOK || !ok || table.vrf != nil && evidence.VRF != nil && *table.vrf != *evidence.VRF {
		evidence.Error = "The routing monitor returned conflicting tables, address families or VRFs."
		return
	}
	rows, envelope, skipped := monitorRecords(data)
	if rows == nil {
		evidence.Error = "The routing monitor returned an unrecognized response."
		return
	}
	if envelope.vdom != "" && envelope.vdom != evidence.VDOM {
		evidence.Error = fmt.Sprintf("The routing monitor returned VDOM %q instead of %q.", envelope.vdom, evidence.VDOM)
		return
	}
	evidence.Status = "available"
	partial := func(warning string) {
		evidence.Status = "partial"
		evidence.Warnings = append(evidence.Warnings, warning)
	}
	if table.incomplete || envelope.truncated {
		partial("The appliance indicated that more routing rows were available.")
	}
	type bestPrefix struct {
		bits  int
		match LiveRouteMatch
	}
	const unknownVRF = -1
	best := make(map[int]bestPrefix)
	missingVRF := false
	parsed := 0
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(monitorText(row, "ip_mask", "prefix", "network", "destination"))
		if err != nil || prefix.Addr().Is4() != dest.Is4() {
			skipped++
			continue
		}
		if vdom := monitorText(row, "vdom"); vdom != "" && vdom != evidence.VDOM {
			skipped++
			continue
		}
		vrf, ok := routingLabels(row, family, table.vrf)
		if !ok {
			skipped++
			continue
		}
		parsed++
		if !prefix.Contains(dest) {
			continue
		}
		vrfKey := unknownVRF
		if vrf != nil {
			vrfKey = *vrf
		} else {
			missingVRF = true
		}
		if evidence.VRF != nil && *evidence.VRF != vrfKey {
			continue
		}
		group, exists := best[vrfKey]
		if !exists || prefix.Bits() > group.bits {
			group = bestPrefix{bits: prefix.Bits(), match: LiveRouteMatch{Prefix: prefix.Masked().String(), VRF: vrf}}
		}
		if prefix.Bits() == group.bits {
			group.match.NextHops = append(group.match.NextHops, liveNextHop(row))
			best[vrfKey] = group
		}
	}
	if skipped > 0 {
		partial(fmt.Sprintf("%d routing monitor rows could not be interpreted for this address family, VDOM and VRF.", skipped))
	}
	if parsed == 0 && skipped > 0 {
		evidence.Status = "unavailable"
		evidence.Error = "No routing monitor rows could be interpreted for the requested scope."
		return
	}
	if missingVRF {
		partial("Some matching rows omit VRF. They are grouped separately and cannot establish equal-cost paths in a known routing instance.")
	}
	vrfs := make([]int, 0, len(best))
	for vrf := range best {
		vrfs = append(vrfs, vrf)
	}
	sort.Ints(vrfs)
	unknownCost := false
	for _, vrf := range vrfs {
		match := best[vrf].match
		hops := match.NextHops
		type cost struct {
			routeType                  string
			distance, metric, priority int
		}
		firstByCost := make(map[cost]int)
		for i := range hops {
			hop := &hops[i]
			if !hop.hasCosts() {
				unknownCost = unknownCost || len(hops) > 1
				continue
			}
			if vrf == unknownVRF {
				continue
			}
			key := cost{strings.ToLower(hop.Type), *hop.Distance, *hop.Metric, *hop.Priority}
			first, exists := firstByCost[key]
			if !exists {
				firstByCost[key] = i
			} else if hop.Gateway != hops[first].Gateway || hop.Interface != hops[first].Interface {
				hop.EqualCost, hops[first].EqualCost = true, true
			}
		}
		evidence.Matches = append(evidence.Matches, match)
	}
	if unknownCost {
		partial("Some matching rows omit route type or costs needed to compare next hops.")
	}
}

func liveNextHop(row map[string]any) LiveRouteNextHop {
	return LiveRouteNextHop{
		Gateway: monitorText(row, "gateway"), Interface: monitorText(row, "interface"), Type: monitorText(row, "type", "protocol"),
		Distance: monitorNumber(row, "distance"), Metric: monitorNumber(row, "metric"), Priority: monitorNumber(row, "priority"),
	}
}

func (hop LiveRouteNextHop) hasCosts() bool {
	return hop.Type != "" && hop.Distance != nil && hop.Metric != nil && hop.Priority != nil && (hop.Gateway != "" || hop.Interface != "")
}

func monitorText(row map[string]any, fields ...string) string {
	value, _ := firstField(row, fields...).(string)
	return strings.TrimSpace(value)
}

func monitorNumber(row map[string]any, field string) *int {
	n, err := strconv.Atoi(fmt.Sprint(firstField(row, field)))
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// Compare like-for-like forwarding entries, never a policy-route decision
// against the monitor's ordinary routing table.
type RouteComparison struct {
	DeviceScope
	VRF          *int      `json:"vrf,omitempty"`
	Destination  string    `json:"destination"`
	ConfiguredAt time.Time `json:"configured_at"`
	InstalledAt  time.Time `json:"installed_at,omitzero"`
	Status       string    `json:"status"`
	Reason       string    `json:"reason,omitempty"`
	Differences  []string  `json:"differences,omitempty"`
}

func compareRoutes(out RouteLookupOutput) *RouteComparison {
	live := out.LiveRoute
	c := &RouteComparison{DeviceScope: live.DeviceScope, VRF: live.VRF, Destination: out.IP, ConfiguredAt: out.GeneratedAt, InstalledAt: live.ReadAt, Status: "inconclusive"}
	if live.Status != "available" || !out.Ready || len(out.Errors) > 0 {
		c.Reason = "Incomplete monitor or inventory evidence."
		return c
	}
	for _, p := range out.Profiles {
		if p.Profile == live.Profile && p.Stale {
			c.Reason = "Retained configuration is stale."
			return c
		}
	}
	if len(live.Matches) > 1 || out.Ambiguous {
		c.Reason = "Multiple routing instances or scopes. Specify vrf."
		return c
	}
	if len(out.Decisions) != 1 || len(live.Matches) != 1 {
		c.Reason = "One or both tables lack a comparable route."
		return c
	}
	d, m := out.Decisions[0], live.Matches[0]
	if d.Stage != "routing_table" || d.Confidence != "configured" || len(d.Routes) == 0 || m.VRF == nil || len(m.NextHops) == 0 {
		c.Reason = "Only ordinary routing table entries with a known VRF can be compared."
		return c
	}
	if c.VRF == nil && *m.VRF != d.VRF {
		c.Reason = "Configured and installed VRFs differ."
		return c
	}
	c.VRF = m.VRF
	var configured, installed []string
	for _, r := range d.Routes {
		if len(r.SDWANMembers) > 0 || r.Interface == "" {
			c.Reason = "Configured egress is unresolved or uses SD-WAN."
			return c
		}
		configured = append(configured, routePair(r.Interface, r.Gateway))
	}
	for _, h := range m.NextHops {
		if h.Interface == "" {
			c.Reason = "Installed interface is unknown."
			return c
		}
		installed = append(installed, routePair(h.Interface, h.Gateway))
	}
	slices.Sort(configured)
	slices.Sort(installed)
	if d.Routes[0].Destination != m.Prefix {
		c.Differences = append(c.Differences, "prefix")
	}
	if !slices.Equal(slices.Compact(configured), slices.Compact(installed)) {
		c.Differences = append(c.Differences, "next_hops")
	}
	c.Status = "match"
	if len(c.Differences) > 0 {
		c.Status = "different"
	}
	return c
}

func routePair(iface, gateway string) string {
	if ip, err := netip.ParseAddr(gateway); err == nil {
		gateway = ip.String()
		if ip.IsUnspecified() {
			gateway = ""
		}
	}
	return iface + "\x00" + gateway
}
