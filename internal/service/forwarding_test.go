package service

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

const forwardingADOM = "test-adom-primary"

func forwardingFixture(t *testing.T) (*Service, *fakeManager) {
	t.Helper()
	wan := lanToWAN(1, "accept", "ALL")
	dmz := lanToWAN(2, "deny", "ALL")
	dmz.DestinationInterfaces = []string{"dmz"}
	return lookupFixture(t, []fortinet.FirewallPolicy{wan, dmz}, nil, nil)
}

func TestForwardingAgreement(t *testing.T) {
	for _, tc := range []struct {
		name, dst, want, stage string
		id                     int
	}{
		{"connected", "203.0.113.50", "wan", "routing_table", 1},
		{"host route", "203.0.113.50", "dmz", "routing_table", 2},
		{"down", "203.0.113.50", "dmz", "routing_table", 2},
		{"override", "203.0.113.50", "dmz", "policy_route", 2},
		{"policy only", "192.0.2.15", "dmz", "policy_route", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, m := forwardingFixture(t)
			d := &m.devices[forwardingADOM][0]
			switch tc.name {
			case "host route":
				d.Routes = []fortinet.Route{{Destination: tc.dst + "/32", Interface: "dmz", Gateway: "10.0.5.2"}}
			case "down":
				m.interfaces[forwardingADOM+"/fgt"][2].Status = "down"
				d.Routes = []fortinet.Route{{Destination: "0.0.0.0/0", Interface: "dmz", Gateway: "10.0.5.2"}}
			case "override", "policy only":
				d.PolicyRoutes = []fortinet.PolicyRoute{{InputDevices: []string{"lan"}, OutputDevice: "dmz", Gateway: "10.0.5.2", Protocol: 6}}
			}
			app.store.Refresh(t.Context())
			in := InvestigateInput{SourceIP: "10.0.0.42", DestinationIP: tc.dst, DestinationPort: 443, Protocol: "tcp", Device: "fgt", VDOM: "root"}
			route, err := app.ResolveRoute(t.Context(), RouteLookupInput{SourceIP: in.SourceIP, IP: tc.dst, DestinationPort: 443, Protocol: "tcp", Device: "fgt", Follow: true})
			if err != nil || len(route.Decisions) != 1 || route.Decisions[0].Stage != tc.stage || !slices.Equal(route.Decisions[0].EgressInterfaces, []string{tc.want}) || len(route.Path.Hops) != 1 || route.Path.Hops[0].Stage != tc.stage {
				t.Errorf("route decisions %v, error %v", route.Decisions, err)
			}
			out := lookup(t, app, PolicyLookupInput{DestinationIP: tc.dst})
			if len(out.Decisions) != 1 || out.Decisions[0].PolicyID != tc.id || !slices.Equal(out.CandidateDevices[0].DestinationInterfaces, []string{tc.want}) {
				t.Errorf("lookup %v, want policy %d via %s", out.Decisions, tc.id, tc.want)
			}
			trace, err := app.Investigate(t.Context(), in)
			if err != nil || len(trace.Hops) != 1 || trace.Policy == nil || len(trace.Policy.Decisions) != 1 || trace.Policy.Decisions[0].PolicyID != tc.id || !slices.Equal(trace.Hops[0].Route.EgressInterfaces, []string{tc.want}) {
				t.Errorf("investigation disagrees with route %s and policy %d: %v", tc.want, tc.id, err)
			}
		})
	}
}

func TestUncertainForwardingDoesNotExcludeRules(t *testing.T) {
	resolver := newAddressResolver([]fortinet.AddressObject{{Name: "site", Subnet: "203.0.113.0/24", DynamicMappings: 1}})
	for _, negate := range []bool{false, true} {
		if got, _ := matchRouteAddress(nil, []string{"site"}, negate, netip.MustParseAddr("203.0.113.50"), resolver, "destination"); got != unresolvedMatch {
			t.Errorf("dynamic mapping negate=%v gave %v", negate, got)
		}
	}
	app, m := forwardingFixture(t)
	m.devices[forwardingADOM][0].PolicyRoutes = []fortinet.PolicyRoute{{OutputDevice: "dmz", StartSourcePort: 3000, EndSourcePort: 4000}}
	app.store.Refresh(t.Context())
	out := lookup(t, app, PolicyLookupInput{})
	if out.Complete || len(out.Matches) != 2 || out.Decisions[0].Action != "unknown" || out.Matches[0].FirstMatch || out.Matches[0].Confidence != "tentative" {
		t.Errorf("tentative route chose %v, matches %v", out.Decisions, matchedIDs(out))
	}
	if got := lookup(t, app, PolicyLookupInput{SourcePort: 3200}); !got.Complete || got.Decisions[0].PolicyID != 2 {
		t.Error("known source port did not resolve route")
	}
}

func TestRoutedIngressDoesNotExpandZone(t *testing.T) {
	app, m := forwardingFixture(t)
	ifaces := m.interfaces[forwardingADOM+"/fgt"]
	ifaces[0].Zone = "access"
	ifaces[1].Zone = "access"
	m.devices[forwardingADOM][0].PolicyRoutes = []fortinet.PolicyRoute{{InputDevices: []string{"dmz"}, OutputDevice: "dmz"}}
	app.store.Refresh(t.Context())
	out, err := app.Investigate(t.Context(), InvestigateInput{Device: "fgt", SourceInterface: "lan", SourceIP: "192.0.2.10", DestinationIP: "203.0.113.50", Protocol: "tcp", DestinationPort: 443})
	if err != nil || out.Policy == nil || len(out.Policy.Decisions) != 1 || out.Policy.Decisions[0].PolicyID != 1 || !slices.Equal(out.Policy.CandidateDevices[0].SourceInterfaces, []string{"lan"}) {
		t.Fatalf("sibling ingress affected policy: %v, %v", out.Policy, err)
	}
}

func TestZoneWithoutProvenMember(t *testing.T) {
	app, m := forwardingFixture(t)
	ifaces := m.interfaces[forwardingADOM+"/fgt"]
	ifaces[0].Zone, ifaces[1].Zone = "access", "access"
	m.devices[forwardingADOM][0].PolicyRoutes = []fortinet.PolicyRoute{{InputDevices: []string{"dmz"}, OutputDevice: "dmz"}}
	app.store.Refresh(t.Context())
	in := InvestigateInput{Device: "fgt", SourceInterface: "access", SourceIP: "192.0.2.10", DestinationIP: "203.0.113.50", Protocol: "tcp", DestinationPort: 443}
	out, err := app.Investigate(t.Context(), in)
	if err != nil || out.Route.Path == nil || out.Route.Path.End != "tentative_decision" || out.Policy == nil || out.Policy.Complete || len(out.Policy.Decisions) != 1 || out.Policy.Decisions[0].Action != "unknown" {
		t.Errorf("unknown member must not select a route or policy: %v %v", out.Route.Path, err)
	}
	in.SourceIP = "10.0.0.42"
	out, err = app.Investigate(t.Context(), in)
	if err != nil || out.Policy == nil || len(out.Policy.Decisions) != 1 || out.Policy.Decisions[0].PolicyID != 1 || out.Route.Path.End != "destination_connected" {
		t.Errorf("known zone member should resolve: %v %v", out.Route.Path, err)
	}
}

func TestZoneIngressIgnoresSameNamedInterfaceInOtherVDOM(t *testing.T) {
	app, m := forwardingFixture(t)
	key := forwardingADOM + "/fgt"
	ifaces := m.interfaces[key]
	ifaces[0].Zone, ifaces[1].Zone = "access", "access"
	m.interfaces[key] = append(ifaces, fortinet.Interface{Name: "lan", VDOM: "blue", Networks: []string{"192.0.2.0/24"}})
	m.devices[forwardingADOM][0].PolicyRoutes = []fortinet.PolicyRoute{{InputDevices: []string{"lan"}, OutputDevice: "dmz"}}
	app.store.Refresh(t.Context())
	out, err := app.ResolveRoute(t.Context(), RouteLookupInput{
		Device: "fgt", VDOM: "root", SourceInterface: "access", SourceIP: "192.0.2.10", IP: "203.0.113.50", Follow: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Path == nil || out.Path.End != "tentative_decision" {
		t.Fatalf("blue/lan must not establish the root ingress: %+v", out.Path)
	}
}

func TestGatewayWithoutAttachmentDoesNotAdvance(t *testing.T) {
	app := twoHopFixture(t)
	m := app.managers["fmg"].(*multiRouteManager)
	d := m.routed["branch"]
	d.Routes = []fortinet.Route{{Destination: "0.0.0.0/0", Gateway: "172.16.0.2"}}
	m.routed["branch"] = d
	app.store.Refresh(t.Context())
	got, err := app.ResolveRoute(t.Context(), RouteLookupInput{Device: "branch", IP: "192.0.2.5", Follow: true})
	if err != nil || got.Path == nil || len(got.Path.Hops) != 1 || got.Path.End != "tentative_decision" {
		t.Errorf("gateway without an egress advanced: %v %v", got.Path, err)
	}
}

func TestMixedEgressAndDuplicateOwnerStopWalk(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		app := twoHopFixture(t)
		m := app.managers["fmg"].(*multiRouteManager)
		if duplicate {
			k := forwardingADOM + "/hub"
			m.interfaces[k] = append(m.interfaces[k], fortinet.Interface{Name: "other", VDOM: "root", IP: "172.16.0.2", Network: "172.16.0.0/30"})
		} else {
			d := m.routed["branch"]
			d.Routes = append(d.Routes, fortinet.Route{Interface: "tunnel", Distance: 10, Destination: "0.0.0.0/0"})
			m.routed["branch"] = d
		}
		app.store.Refresh(t.Context())
		got, err := app.ResolveRoute(t.Context(), RouteLookupInput{Device: "branch", IP: "192.0.2.5", Follow: true})
		if err != nil || got.Path == nil || got.Path.End != "ambiguous_next_hop" || len(got.Path.Hops) != 1 {
			t.Errorf("duplicate=%v path continued: %v %v", duplicate, got.Path, err)
		}
	}
}

func TestLocalTrafficWithholdsTransitVerdict(t *testing.T) {
	for _, tc := range []struct{ src, dst, end string }{
		{"10.0.0.42", "203.0.113.1", "local_in"}, {"10.0.0.42", "203.0.113.7", "local_in"}, {"2001:db8:1::2", "2001:db8:2::1", "local_in"}, {"10.0.0.1", "203.0.113.9", "local_out"}, {"10.0.0.42", "203.0.113.9", "destination_connected"},
	} {
		app, m := lookupFixture(t, nil, []fortinet.AddressObject{{Name: "overlap", StartIP: tc.dst, EndIP: tc.dst, MappedIP: "10.0.5.2"}}, nil)
		interfaces := m.interfaces[forwardingADOM+"/fgt"]
		interfaces[2].Addresses = []string{"203.0.113.7/24"}
		interfaces[2].IPv6 = []string{"2001:db8:2::1/64"}
		interfaces[0].Networks = append(interfaces[0].Networks, "2001:db8:1::/64")
		interfaces[2].Networks = append(interfaces[2].Networks, "2001:db8:2::/64")
		app.store.Refresh(t.Context())
		out, err := app.Investigate(t.Context(), InvestigateInput{Device: "fgt", SourceIP: tc.src, DestinationIP: tc.dst, Protocol: "icmp"})
		if err != nil || out.Route.Path == nil || out.Route.Path.End != tc.end || out.Policy == nil {
			t.Errorf("%s to %s: %v %v", tc.src, tc.dst, out.Route.Path, err)
			continue
		}
		if tc.end != "destination_connected" {
			if out.Policy.Complete || len(out.Policy.Matches) > 0 || m.policyLookupCalls != 0 {
				t.Errorf("local flow received transit policy %v", out.Policy.Decisions)
			}
			for _, d := range out.Policy.Decisions {
				if d.Action != "unknown" {
					t.Errorf("local verdict %v", d)
				}
			}
		} else if m.policyLookupCalls == 0 {
			t.Error("ordinary transit lookup skipped")
		}
	}
}

func TestVIPTupleAndRange(t *testing.T) {
	vip := fortinet.AddressObject{Name: "web", StartIP: "203.0.113.50", EndIP: "203.0.113.50", ExternalPort: "443", MappedIP: "10.0.5.20", Raw: map[string]any{"protocol": "tcp", "portforward": "enable", "extintf": "lan"}}
	rule := lanToWAN(8, "accept", "ALL")
	rule.DestinationAddresses = []string{"web"}
	rule.DestinationInterfaces = []string{"dmz"}
	app, _ := lookupFixture(t, []fortinet.FirewallPolicy{rule}, []fortinet.AddressObject{vip}, nil)
	for _, proto := range []string{"udp", "tcp", "udp", "any"} {
		out := lookup(t, app, PolicyLookupInput{Protocol: proto})
		if (proto == "udp" && len(out.Matches) != 0) || (proto != "udp" && (len(out.Matches) != 1 || out.Matches[0].Protocol != "tcp")) {
			t.Errorf("%s: %v", proto, matchedIDs(out))
		}
	}
}

func TestSessionCompetition(t *testing.T) {
	for _, tc := range []struct {
		dst  string
		want bool
	}{{"192.0.2.1", false}, {"192.0.2.2", true}} {
		app, m, in := traceFixture(t)
		m.sessions["branch"] = append(m.sessions["branch"], map[string]any{"src": in.SourceIP, "dst": tc.dst, "dport": 443, "proto": 6, "snat": "172.16.0.10"})
		in.TraceNAT = true
		sample, err := app.GetFirewallSessions(t.Context(), SessionQuery{DeviceScope: DeviceScope{Device: "branch"}, SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: in.DestinationPort, Protocol: in.Protocol})
		if err != nil {
			t.Fatal(err)
		}
		result := sample.(map[string]any)
		if result["returned"] != 1 || (result["indeterminate_rows"] == 0) != tc.want {
			t.Errorf("wrong session counts for destination %s: %v", tc.dst, result)
		}
		out, err := app.Investigate(t.Context(), in)
		if err != nil || len(out.Hops) == 0 || (out.Hops[0].Route.Translation != nil) != tc.want {
			t.Errorf("partial row destination %s: selected NAT should be %v, err %v", tc.dst, tc.want, err)
		}
	}
}

func TestSDWANFamilyAndEgressPairing(t *testing.T) {
	d := fortinet.Device{Interfaces: []fortinet.Interface{{Name: "wan", VDOM: "root", VRF: 7}, {Name: "wan", VDOM: "other", VRF: 8, Status: "down"}},
		Routes: []fortinet.Route{{Destination: "::/0", SDWANZone: "uplinks"}, {Destination: "0.0.0.0/0", SDWANZone: "uplinks"}},
		SDWAN:  []fortinet.SDWANConfig{{VDOM: "root", Members: []fortinet.SDWANMember{{SeqNum: 1, Zone: "uplinks", Interface: "wan", Gateway: "192.0.2.1", Gateway6: "2001:db8::1"}}, Rules: []fortinet.SDWANRule{{ID: 1, Family: "ipv4"}, {ID: 2, Family: "ipv6"}}}}}
	for _, tc := range []struct {
		dst, want string
		id        int
	}{{"2001:db8:1::1", "2001:db8::1", 2}, {"198.51.100.1", "192.0.2.1", 1}} {
		got := evaluateRouting(d, "root", routeTuple{dst: netip.MustParseAddr(tc.dst)}, nil)
		if got.SDWANRule == nil || got.SDWANRule.ID != tc.id || len(got.Egress) != 1 || got.Egress[0].VRF != 7 || got.Egress[0].Interface != "wan" || got.Egress[0].Gateway != tc.want || !slices.Equal(got.Gateways, []string{tc.want}) {
			t.Errorf("%s selected %+v", tc.dst, got)
		}
	}
	d.SDWAN[0].Members[0].Gateway6 = ""
	got := evaluateRouting(d, "root", routeTuple{dst: netip.MustParseAddr("2001:db8:1::1")}, nil)
	if len(got.Gateways) != 0 || got.Egress[0].Gateway != "" {
		t.Error("IPv6 inherited IPv4 gateway")
	}
}

func TestScopedMappingBeforeDefault(t *testing.T) {
	obj := fortinet.AddressObject{Name: "server", Subnet: "192.0.2.0/24", DynamicMappings: 1, Mappings: []fortinet.AddressMapping{{Scope: []fortinet.PackageMember{{Device: "edge", VDOM: "blue"}}, Value: fortinet.AddressObject{Name: "server", Subnet: "198.51.100.0/24"}}}}
	for _, tc := range []struct {
		vdom  string
		match matchState
	}{{"blue", fullMatch}, {"root", noMatch}, {"blue", fullMatch}} {
		r := scopedAddressResolver([]fortinet.AddressObject{obj}, fortinet.Device{Name: "edge"}, tc.vdom)
		if got, _ := matchRouteAddress(nil, []string{"server"}, false, netip.MustParseAddr("198.51.100.8"), r, "destination"); got != tc.match {
			t.Errorf("scoped object %s: %v", tc.vdom, got)
		}
	}
	obj.Mappings = append(obj.Mappings, obj.Mappings[0])
	obj.DynamicMappings = 2
	r := scopedAddressResolver([]fortinet.AddressObject{obj}, fortinet.Device{Name: "edge"}, "blue")
	if _, known, _ := r.matches([]string{"server"}, net.ParseIP("192.0.2.8"), true); known {
		t.Error("multiple overrides treated as known")
	}
}

func TestVIPIngressAndObservedDestination(t *testing.T) {
	vip := fortinet.AddressObject{Name: "web", StartIP: "203.0.113.50", EndIP: "203.0.113.50", MappedIP: "10.0.5.20", ExternalInterfaces: []string{"lan"}, PortForward: "disable", VIPProtocol: "tcp", ExternalPort: "80"}
	rule := lanToWAN(8, "accept", "ALL")
	rule.DestinationAddresses = []string{"web"}
	rule.SourceInterfaces = []string{"any"} // Only the VIP restricts the ingress.
	dmz := rule
	dmz.PolicyID = 9
	dmz.DestinationInterfaces = []string{"dmz"}
	app, _ := lookupFixture(t, []fortinet.FirewallPolicy{rule, dmz}, []fortinet.AddressObject{vip}, nil)
	if out := lookup(t, app, PolicyLookupInput{SourceInterface: "wan"}); len(out.Matches) != 0 {
		t.Error("VIP accepted wrong ingress")
	}
	if out := lookup(t, app, PolicyLookupInput{Protocol: "udp"}); !slices.Equal(matchedIDs(out), []int{9}) {
		t.Errorf("stale port filter on one-to-one VIP: %v", matchedIDs(out))
	}
	out := lookup(t, app, PolicyLookupInput{routingFlow: &WireFlow{DestinationIP: "203.0.113.22", DestinationPort: 443}})
	if !slices.Equal(matchedIDs(out), []int{8}) {
		t.Errorf("configuration replaced measured DNAT egress: %v", matchedIDs(out))
	}
	vip.MappedIP = "10.0.5.20-10.0.5.30"
	app, _ = lookupFixture(t, []fortinet.FirewallPolicy{rule, dmz}, []fortinet.AddressObject{vip}, nil)
	out = lookup(t, app, PolicyLookupInput{})
	if len(out.Matches) != 2 || out.Decisions[0].Action != "unknown" || out.Matches[0].FirstMatch || out.Matches[0].Confidence != "tentative" {
		t.Errorf("range fixed egress %v", matchedIDs(out))
	}
}

func TestNATFamilyAndScopedCandidates(t *testing.T) {
	app, base := forwardingFixture(t)
	app.managers["fmg"] = &natManager{fakeManager: base, tables: map[string][]any{
		"vip6": {map[string]any{"name": "web6", "extip": "2001:db8::4"}},
		"vip":  {map[string]any{"name": "web", "extip": "192.0.2.1", "dynamic_mapping": []any{map[string]any{"_scope": []any{map[string]any{"name": "fgt", "vdom": "root"}}, "extip": "192.0.2.5"}}}},
	}}
	q := NATQuery{DeviceScope: DeviceScope{Device: "fgt"}, DestinationIP: "2001:db8::4"}
	v, err := app.GetNATMapping(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	out := v.(map[string]any)
	coverage := out["coverage"].(map[string]any)
	if out["complete"] != false || len(out["vip"].([]map[string]any)) != 1 ||
		coverage["central_snat"].(map[string]any)["complete"] != false ||
		coverage["ippool"].(map[string]any)["object_type"] != "firewall/ippool6" ||
		coverage["vip"].(map[string]any)["object_type"] != "firewall/vip6" {
		t.Fatal("IPv6 coverage incorrect")
	}
	q.SourceIP = "192.0.2.10"
	if _, err := app.GetNATMapping(t.Context(), q); err == nil {
		t.Error("mixed-family NAT scan accepted")
	}
	q.SourceIP = ""
	q.DestinationIP = "192.0.2.5"
	v, err = app.GetNATMapping(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	rows := v.(map[string]any)["vip"].([]map[string]any)
	if len(rows) != 1 || rows[0]["dynamic_mapping"] != nil || rows[0]["extip"] != "192.0.2.5" {
		t.Errorf("wrong scoped row: %v", rows)
	}
}

func TestSessionEnvelopeBeforeFlattening(t *testing.T) {
	for _, envelope := range []map[string]any{{"has_more": true}, {"limit_reached": true}, {"vdom": "other"}, {"target": "another-device"}} {
		app, m, in := traceFixture(t)
		envelope["results"] = m.sessions["branch"]
		m.raw = []any{map[string]any{"data": envelope}}
		in.TraceNAT = true
		out, err := app.Investigate(t.Context(), in)
		if err != nil || len(out.Hops) == 0 || out.Hops[0].Route.Translation != nil {
			t.Errorf("incomplete or conflicting envelope propagated a translation: %v", err)
		}
	}
}

func TestTranslationSampleBoundaries(t *testing.T) {
	app, m, in := traceFixture(t)
	row := m.sessions["branch"][0].(map[string]any)
	delete(row, "dnat")
	delete(row, "dnat_port")
	in.TraceNAT = true
	out, err := app.Investigate(t.Context(), in)
	if err != nil || len(out.Hops) == 0 {
		t.Fatal(err)
	}
	tr := out.Hops[0].Route.Translation
	if tr == nil || !slices.Equal(tr.ReportedFields, []string{"snat", "snat_port"}) || !slices.Equal(tr.AssumedUnchanged, []string{"dnat", "dnat_port"}) || tr.ReadAt.IsZero() {
		t.Errorf("field provenance: %+v", tr)
	}
	m.sessions["branch"] = []any{map[string]any{"response": map[string]any{"results": []any{row}, "has_more": true}}}
	out, err = app.Investigate(t.Context(), in)
	if err != nil || len(out.Hops) == 0 || out.Hops[0].Route.Translation != nil {
		t.Error("truncated sample propagated translation")
	}
}

func TestOffSubnetSourceKeepsDestinationRoutesSeparate(t *testing.T) {
	app, m := forwardingFixture(t)
	m.devices[forwardingADOM][0].Routes = []fortinet.Route{{Destination: "0.0.0.0/0", Interface: "dmz", Gateway: "10.0.5.2", VDOM: "root", Family: "ipv4"}}
	app.store.Refresh(t.Context())
	app.resolver = &fakeDNSResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.50")}, {IP: net.ParseIP("192.0.2.50")}}}
	for _, destination := range []string{"192.0.2.50", "servers.example"} {
		out := lookup(t, app, PolicyLookupInput{Device: "fgt", VDOM: "root", SourceIP: "198.51.100.55", DestinationIP: destination})
		want := map[string]int{"192.0.2.50": 2}
		if destination == "servers.example" {
			want["203.0.113.50"] = 1
		}
		if len(out.Decisions) != len(want) || len(out.LiveLookups) != 0 {
			t.Fatalf("unexpected decisions or live reads: %+v", out.Decisions)
		}
		for _, d := range out.Decisions {
			if d.PolicyID != want[d.DestinationIP] || d.Confidence != "tentative" {
				t.Errorf("route borrowed or ingress assumed for %s: %+v", destination, d)
			}
		}
	}
}

func TestDownstreamRouteFailureStopsWalk(t *testing.T) {
	app := twoHopFixture(t)
	m := app.managers["fmg"].(*multiRouteManager)
	// Give both refreshes a stable identity so the old routes are retained.
	m.devices[forwardingADOM][1].Serial = "TEST-HUB"
	app.store.Refresh(t.Context())
	delete(m.routed, "hub")
	app.store.Refresh(t.Context())
	for _, ip := range []string{"198.51.100.42", "192.0.2.8"} {
		out, err := app.ResolveRoute(t.Context(), RouteLookupInput{Device: "branch", VDOM: "root", IP: ip, Follow: true})
		if err != nil || out.Path == nil || len(out.Path.Hops) != 2 || out.Path.Hops[0].Confidence != "configured" ||
			out.Path.Hops[1].Confidence != "tentative" || out.Path.End != "tentative_decision" || !strings.Contains(strings.Join(out.Path.Hops[1].Notes, " "), "retained routes") {
			t.Errorf("walk continued on missing routing evidence: %+v %v", out.Path, err)
		}
	}
}
