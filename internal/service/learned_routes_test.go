package service

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

const (
	testBGP    = "/api/v2/monitor/router/bgp/neighbors"
	testOSPF   = "/api/v2/monitor/router/ospf/neighbors"
	testPaths  = "/api/v2/monitor/router/bgp/paths"
	testRoutes = "/api/v2/monitor/router/ipv4?ip_mask=10.30.0.0%2F24"
)

func learnedQuery() RoutingNeighborQuery {
	return RoutingNeighborQuery{DeviceScope: DeviceScope{Device: "fgt"}, Peer: "192.0.2.1", Prefix: "10.30.0.0/24", VRF: new(0)}
}

func learnedResult(t *testing.T, app *Service, q RoutingNeighborQuery) map[string]any {
	t.Helper()
	v, err := app.RoutingNeighbors(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	checkProjection(t, v)
	return v.(map[string]any)
}

func TestLearnedRouteStagesAndPeerIsolation(t *testing.T) {
	app, m := monitorFixture(t)
	type row = map[string]any
	m.proxyOverride = func(resource string) (any, error) {
		switch resource {
		case testBGP:
			return []any{
				row{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0, "remote_as": 64512, "comment": "omit-me"},
				row{"neighbor_ip": "192.0.2.1", "state": "omit-me", "vrf": 1},
				row{"neighbor_ip": "192.0.2.2", "state": "Active", "vrf": 0},
			}, nil
		case testOSPF:
			return []any{row{"neighbor_ip": "192.0.2.9", "router_id": "192.0.2.1", "state": "Full", "vrf": 0}}, nil
		case testPaths + "?vrf=0":
			return []any{
				row{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 24, "learned_from": "192.0.2.1", "next_hop": "192.0.2.2", "vrf": "0", "origin": "igp", "is_best": false, "received": true, "local_pref": 90, "med": 0, "as_path": "64512 64514", "description": "omit-me"},
				row{"prefix": "10.30.0.0/24", "learned_from": "192.0.2.2", "next_hop": "192.0.2.3", "vrf": 0, "is_best": true, "advertised": false},
				row{"prefix": "10.30.0.0/24", "learned_from": "192.0.2.1", "vrf": 1, "is_best": true, "origin": "omit-me"},
				row{"prefix": "10.30.0.0/25", "learned_from": "192.0.2.1", "vrf": 0, "is_best": true, "origin": "omit-me"},
			}, nil
		case testRoutes:
			return []any{
				row{"ip_mask": "0.0.0.0/0", "type": "static", "gateway": "192.0.2.1", "vrf": 0},
				row{"ip_mask": "10.30.0.0/24", "type": "bgp", "gateway": "192.0.2.3", "interface": "wan2", "vrf": 0, "distance": 20, "metric": 0},
				row{"ip_mask": "10.30.0.0/24", "type": "bgp", "gateway": "192.0.2.2", "interface": "omit-me", "vrf": 1},
			}, nil
		default:
			t.Errorf("unexpected resource %s", resource)
			return nil, errors.New("unexpected read")
		}
	}
	q := learnedQuery()
	out := learnedResult(t, app, q)
	paths := out["bgp_paths"].([]bgpPath)
	routes := out["installed_routes"].([]installedRoute)
	if out["partial"] != false || out["selection"] != "not_selected" || len(paths) != 1 || len(routes) != 1 || len(out["ospf_neighbors"].([]routingNeighbor)) != 0 || len(out["bgp_neighbors"].([]routingNeighbor)) != 1 {
		t.Fatal(out)
	}
	p := paths[0]
	if p.PeerState != "Established" || p.Received == nil || !*p.Received || p.Selected == nil || *p.Selected || p.Advertised != nil || p.Installed != nil || p.ActiveNextHopMatch == nil || *p.ActiveNextHopMatch || p.LocalPreference == nil || *p.LocalPreference != 90 || p.MED == nil || *p.MED != 0 || p.ASPath != "64512 64514" || p.NextHop != "192.0.2.2" || routes[0].Gateway != "192.0.2.3" {
		t.Fatalf("stage or next hop conflated: %+v %+v", p, routes)
	}
	q.Peer = ""
	all := learnedResult(t, app, q)
	paths = all["bgp_paths"].([]bgpPath)
	if all["selection"] != "selected" || len(paths) != 2 || paths[1].PeerState != "Active" || paths[1].Advertised == nil || *paths[1].Advertised || paths[1].Received != nil || paths[1].ActiveNextHopMatch == nil || !*paths[1].ActiveNextHopMatch {
		t.Fatal(all)
	}
	if m.proxyCalls.Load() != 4 || !out["read_at"].(map[string]time.Time)["bgp_paths"].Equal(all["read_at"].(map[string]time.Time)["bgp_paths"]) {
		t.Fatal("filtering mutated or bypassed cached scope")
	}
}

func TestLearnedRouteUnavailableVersusNoMatch(t *testing.T) {
	type row = map[string]any
	for _, tc := range []struct {
		name              string
		paths             any
		err               error
		status, selection string
	}{
		{"empty", []any{}, nil, "available", "no_matching_path"},
		{"denied", nil, errors.New("access denied omit-me"), "unavailable", "unknown"},
		{"mixed tables", []any{
			row{"response": row{"vrf": 1, "results": []any{row{"prefix": "10.30.0.0/24", "learned_from": "192.0.2.1", "vrf": 0, "is_best": true, "next_hop": "192.0.2.2"}}}},
			row{"response": row{"vrf": 0, "results": []any{row{"prefix": "10.31.0.0/24", "vrf": 0}}}},
		}, nil, "unavailable", "unknown"},
		{"wrong shape", row{"message": "omit-me"}, nil, "unavailable", "unknown"},
		{"missing peer", []any{row{"prefix": "10.30.0.0/24", "next_hop": "192.0.2.1", "vrf": 0, "is_best": true}}, nil, "partial", "unknown"},
		{"missing VRF", []any{row{"prefix": "10.30.0.0/24", "learned_from": "192.0.2.1", "is_best": true}}, nil, "partial", "unknown"},
		{"truncated", row{"results": []any{}, "limit_reached": true}, nil, "partial", "unknown"},
		{"continuation", row{"results": []any{}, "has_more": 1}, nil, "partial", "unknown"},
		{"bad prefix", []any{row{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 99, "vrf": 0}}, nil, "partial", "unknown"},
		{"malformed", []any{"omit-me"}, nil, "partial", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, m := monitorFixture(t)
			m.proxyOverride = func(path string) (any, error) {
				switch path {
				case testBGP:
					return []any{row{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0}}, nil
				case testPaths + "?vrf=0":
					return tc.paths, tc.err
				case testRoutes:
					return []any{row{"ip_mask": "10.30.0.0/24", "gateway": "192.0.2.1", "type": "static", "vrf": 0}}, nil
				default:
					return []any{}, nil
				}
			}
			out := learnedResult(t, app, learnedQuery())
			if out["partial"] != (tc.status != "available") || out["source_status"].(map[string]string)["bgp_paths"] != tc.status || out["selection"] != tc.selection || len(out["bgp_paths"].([]bgpPath)) != 0 || len(out["installed_routes"].([]installedRoute)) != 1 || !strings.Contains(fmt.Sprint(out), "Established") {
				t.Fatal(out)
			}
		})
	}
}

func TestLearnedRouteSelectorsAndOverview(t *testing.T) {
	app, m := monitorFixture(t)
	for _, q := range []RoutingNeighborQuery{
		{Peer: "branch.example"}, {Peer: "192.0.2.1/32"}, {Peer: "fe80::1%wan1"},
		{Peer: "::ffff:192.0.2.1"}, {Peer: "0.0.0.0"}, {Peer: "224.0.0.1"},
		{Prefix: "10.30.0.1"}, {Prefix: "10.30.0.1/24"}, {Prefix: "0.0.0.0/0&vdom=blue"}, {Prefix: "2001:db8::/129"},
		{Family: "ipv6", Prefix: "10.30.0.0/24"}, {Family: "ipv4", Peer: "2001:db8::1"},
		{Peer: "192.0.2.1", Prefix: "2001:db8::/32"}, {Family: "auto"}, {VRF: new(-1)}, {VRF: new(512)},
		{DeviceScope: DeviceScope{VDOM: "wrong"}, Peer: "192.0.2.1"},
		{DeviceScope: DeviceScope{ADOM: "test-adom-other"}, Family: "ipv4"},
	} {
		q.Device = "fgt"
		if _, err := app.RoutingNeighbors(t.Context(), q); err == nil || m.proxyCalls.Load() != 0 {
			t.Fatalf("invalid selector reached manager: %+v", q)
		}
	}
	q := RoutingNeighborQuery{DeviceScope: DeviceScope{Device: "fgt"}, Peer: "192.0.2.1"}
	out := learnedResult(t, app, q)
	// A neighbor record without a VRF is useful alone but cannot justify a join.
	if m.proxyCalls.Load() != 2 || out["sdwan_sla"] != nil || out["bgp_paths"] != nil || out["partial"] != true || out["bgp_neighbors"].([]routingNeighbor)[0].VRF != nil {
		t.Fatal(out)
	}
	q.VRF = new(0)
	if len(learnedResult(t, app, q)["bgp_neighbors"].([]routingNeighbor)) != 0 {
		t.Fatal("missing VRF treated as zero")
	}
	overview := learnedResult(t, app, RoutingNeighborQuery{DeviceScope: q.DeviceScope})
	if m.proxyCalls.Load() != 3 || overview["partial"] != false || overview["sdwan_sla"] == nil || overview["source_status"] != nil || overview["bgp_paths"] != nil {
		t.Fatal(overview)
	}
}

func TestLearnedRouteIPv6VRFAndCache(t *testing.T) {
	app, m := monitorFixture(t)
	type row = map[string]any
	m.proxyOverride = func(path string) (any, error) {
		switch path {
		case testBGP + "6":
			return []any{row{"neighbor_ip": "2001:db8::1", "state": "Established", "vrf": 511}, row{"neighbor_ip": "2001:db8::1", "state": "Idle", "vrf": 0}}, nil
		case testPaths + "6", testPaths + "6?vrf=511":
			return []any{
				row{"prefix": "2001:db8:30::/48", "learned_from": "2001:db8::1", "next_hop": "fe80::1", "vrf": 0, "is_best": false},
				row{"nlri_prefix": "2001:db8:30::", "nlri_prefix_len": "48", "learned_from": "2001:0db8::1", "next_hop": "fe80::2", "vrf": 511, "is_best": true, "is_installed": false, "is_advertised": true, "weight": 0},
			}, nil
		case "/api/v2/monitor/router/ipv6?ip_mask=2001%3Adb8%3A30%3A%3A%2F48":
			return []any{
				row{"ip_mask": "2001:db8:30::/48", "gateway": "fe80::2", "type": "bgp", "vrf": 0},
				row{"ip_mask": "2001:db8:30::/48", "gateway": "fe80::2", "type": "static", "vrf": 511},
				row{"ip_mask": "2001:db8:30::/48", "gateway": "fe80::1", "type": "BGP", "vrf": 511},
			}, nil
		default:
			t.Errorf("unexpected IPv6 GET %s", path)
			return nil, errors.New("omit-me")
		}
	}
	q := RoutingNeighborQuery{DeviceScope: DeviceScope{Device: "fgt"}, Peer: "2001:0db8::1", Prefix: "2001:0db8:30::/48"}
	out := learnedResult(t, app, q)
	paths := out["bgp_paths"].([]bgpPath)
	if out["family"] != "ipv6" || out["selection"] != "unknown" || out["ospf_neighbors"] != nil || out["partial"] != false || len(paths) != 2 || paths[0].PeerState != "Idle" || paths[1].PeerState != "Established" {
		t.Fatal(out)
	}
	q.VRF = new(511)
	out = learnedResult(t, app, q)
	paths = out["bgp_paths"].([]bgpPath)
	if m.proxyCalls.Load() != 4 || out["selection"] != "selected" || len(paths) != 1 || paths[0].Installed == nil || *paths[0].Installed || paths[0].Advertised == nil || !*paths[0].Advertised || paths[0].Weight == nil || paths[0].ActiveNextHopMatch == nil || *paths[0].ActiveNextHopMatch || len(out["installed_routes"].([]installedRoute)) != 2 {
		t.Fatal(out)
	}
}

func TestLearnedRoutePartialEvidence(t *testing.T) {
	type row = map[string]any
	for _, problem := range []string{"active-denied", "conflicting-protocol", "multicast-hop", "multicast-peer", "ambiguous-neighbor", "peer-alias", "best-flags", "source-missing", "invalid-hop", "family", "vrf-alias", "truncated"} {
		t.Run(problem, func(t *testing.T) {
			app, m := monitorFixture(t)
			q := learnedQuery()
			q.Peer = ""
			path := row{"prefix": q.Prefix, "learned_from": "192.0.2.1", "next_hop": "192.0.2.5", "is_best": true, "vrf": 0}
			m.proxyOverride = func(resource string) (any, error) {
				switch resource {
				case testBGP:
					peers := []any{row{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0}}
					if problem == "ambiguous-neighbor" {
						peers = append(peers, row{"neighbor_ip": "192.0.2.1", "state": "Idle", "vrf": 0})
					}
					return peers, nil
				case testPaths + "?vrf=0":
					switch problem {
					case "peer-alias":
						path["peer_ip"] = "192.0.2.9"
					case "best-flags":
						path["selected"] = false
					case "source-missing":
						delete(path, "learned_from")
					case "multicast-hop":
						path["next_hop"] = "224.0.0.1"
					case "multicast-peer":
						path["learned_from"] = "224.0.0.1"
					case "invalid-hop":
						path["next_hop"] = "omit-me"
					case "family":
						path["ip_version"] = 6
					case "vrf-alias":
						path["vrf_id"] = 1
					case "truncated":
						return row{"has_more": true, "results": []any{path}}, nil
					}
					return []any{path}, nil
				case testRoutes:
					if problem == "active-denied" {
						return nil, errors.New("omit-me")
					}
					if problem == "conflicting-protocol" {
						return []any{row{"prefix": q.Prefix, "gateway": "192.0.2.5", "type": "bgp", "protocol": "static", "vrf": 0}}, nil
					}
					return []any{row{"prefix": q.Prefix, "gateway": "192.0.2.5", "type": "bgp", "vrf": 0}}, nil
				default:
					return []any{}, nil
				}
			}
			out := learnedResult(t, app, q)
			paths := out["bgp_paths"].([]bgpPath)
			if out["partial"] != true {
				t.Fatal(out)
			}
			switch problem {
			case "conflicting-protocol":
				if len(paths) != 1 || paths[0].ActiveNextHopMatch != nil || len(out["installed_routes"].([]installedRoute)) > 0 {
					t.Fatal(out)
				}
			case "family", "vrf-alias":
				if len(paths) != 0 {
					t.Fatal(paths)
				}
			case "active-denied":
				if out["selection"] != "selected" || len(paths) != 1 || paths[0].ActiveNextHopMatch != nil || out["source_status"].(map[string]string)["installed_routes"] != "unavailable" {
					t.Fatal(out)
				}
			case "ambiguous-neighbor", "peer-alias", "source-missing":
				if len(paths) != 1 || paths[0].PeerState != "" {
					t.Fatal(paths)
				}
			case "best-flags":
				if len(paths) != 1 || paths[0].Selected != nil {
					t.Fatal(paths)
				}
			default:
				if out["selection"] != "unknown" {
					t.Fatal(out)
				}
			}
		})
	}
}

func TestLearnedRouteLimitsAfterFiltering(t *testing.T) {
	app, m := monitorFixture(t)
	type row = map[string]any
	m.proxyOverride = func(path string) (any, error) {
		rows := []any{}
		for i := 1; i <= routingRowLimit+1; i++ {
			peer := fmt.Sprintf("192.0.2.%d", i)
			switch path {
			case testBGP:
				rows = append(rows, row{"neighbor_ip": peer, "vrf": 0, "state": "Established"})
			case testPaths + "?vrf=0":
				rows = append(rows, row{"prefix": "10.30.0.0/24", "vrf": 0, "learned_from": peer, "next_hop": peer, "is_best": i == routingRowLimit+1})
			}
		}
		return rows, nil
	}
	q := learnedQuery()
	q.Peer = ""
	out := learnedResult(t, app, q)
	if len(out["bgp_paths"].([]bgpPath)) != routingRowLimit || out["selection"] != "unknown" || out["partial"] != true {
		t.Fatal("truncation lost")
	}
	q.Peer = fmt.Sprintf("192.0.2.%d", routingRowLimit+1)
	out = learnedResult(t, app, q)
	if out["selection"] != "selected" || out["partial"] != false || len(out["bgp_paths"].([]bgpPath)) != 1 || m.proxyCalls.Load() != 4 {
		t.Fatal(out)
	}
}

func TestLearnedRouteRejectsConflictingSourcesBeforeCaching(t *testing.T) {
	type row = map[string]any
	for key, bad := range map[string]string{"profile": "fmg-other", "target": "other", "device": "other", "vdom": "blue", "adom": "test-adom-other", "serial": "FGT456"} {
		t.Run(key, func(t *testing.T) {
			app, m, _ := adminFlowFixture(t)
			reads := 0
			m.proxyOverride = func(resource string) (any, error) {
				switch resource {
				case testBGP:
					return []any{row{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0}}, nil
				case testPaths + "?vrf=0":
					reads++
					rows := []any{row{"prefix": "10.30.0.0/24", "vrf": 0, "is_best": true, "next_hop": "192.0.2.3", "learned_from": "192.0.2.1"}}
					if reads == 1 {
						rows = append(rows, row{key: bad, "origin": "omit-me", "prefix": "10.30.0.0/24", "vrf": 0})
					}
					return []any{row{"response": row{"results": rows}}}, nil
				default:
					return []any{}, nil
				}
			}
			q := learnedQuery()
			first := learnedResult(t, app, q)
			if first["selection"] != "unknown" || first["source_status"].(map[string]string)["bgp_paths"] != "unavailable" || len(first["bgp_paths"].([]bgpPath)) != 0 || !first["read_at"].(map[string]time.Time)["bgp_paths"].IsZero() {
				t.Fatal(first)
			}
			second := learnedResult(t, app, q)
			third := learnedResult(t, app, q)
			if second["selection"] != "selected" || third["partial"] != false || reads != 2 || m.proxyCalls.Load() != 5 {
				t.Fatal(second, third)
			}
		})
	}
}

func TestLearnedRouteStopsAtDeviceReplacement(t *testing.T) {
	app, m, _ := adminFlowFixture(t)
	m.proxyOverride = func(resource string) (any, error) {
		if resource == testPaths+"?vrf=0" {
			m.devices[forwardingADOM][0].Serial = "FGT999"
			app.store.Refresh(t.Context())
		}
		return []any{}, nil
	}
	if v, err := app.RoutingNeighbors(t.Context(), learnedQuery()); err == nil || v != nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("joined across device replacement: %v %v", v, err)
	}
}

func TestLearnedRouteDuplicateManagerScopes(t *testing.T) {
	app, one, _ := adminFlowFixture(t)
	_, two, _ := adminFlowFixture(t)
	two.name = "other-fmg"
	two.devices[forwardingADOM][0].Profile = two.name
	two.devices[forwardingADOM][0].Serial = "FGT456"
	app.cfg.Profiles = append(app.cfg.Profiles, config.ProfileConfig{Name: two.name, Product: config.ProductFortiManager, ADOMs: []string{forwardingADOM}})
	app.managers[two.name] = two
	app.store = inventory.NewStore(map[string]fortinet.Manager{one.Name(): one.fakeManager, two.Name(): two.fakeManager}, 0, 1)
	app.store.Refresh(t.Context())
	for manager, state := range map[*deskManager]string{one: "Idle", two: "Established"} {
		manager.proxyOverride = func(resource string) (any, error) {
			if resource == testBGP {
				return []any{map[string]any{"neighbor_ip": "192.0.2.1", "state": state, "vrf": 0}}, nil
			}
			return []any{}, nil
		}
	}
	q := learnedQuery()
	if _, err := app.RoutingNeighbors(t.Context(), q); err == nil || one.proxyCalls.Load() != 0 || two.proxyCalls.Load() != 0 {
		t.Fatal("guessed a profile")
	}
	for _, profile := range []string{"fmg", "other-fmg", "fmg"} {
		q.Profile = profile
		out := learnedResult(t, app, q)
		if out["profile"] != profile || (out["bgp_neighbors"].([]routingNeighbor)[0].State == "Idle") != (profile == "fmg") {
			t.Fatal(out)
		}
	}
	if one.proxyCalls.Load() != 4 || two.proxyCalls.Load() != 4 {
		t.Fatal("cached reads crossed profiles")
	}
}

func TestLearnedRouteFindsPeerBeyondOverviewLimit(t *testing.T) {
	app, m := monitorFixture(t)
	type row = map[string]any
	q := learnedQuery()
	q.Peer = ""
	m.proxyOverride = func(resource string) (any, error) {
		switch resource {
		case testBGP:
			var peers []any
			for i := 1; i <= routingRowLimit+1; i++ {
				peers = append(peers, row{"neighbor_ip": fmt.Sprintf("192.0.2.%d", i), "state": "Idle", "vrf": 0})
			}
			return append(peers, row{"neighbor_ip": "192.0.2.254", "state": "Established", "vrf": 0}), nil
		case testPaths + "?vrf=0":
			return []any{row{"prefix": q.Prefix, "learned_from": "192.0.2.254", "is_best": true, "next_hop": "192.0.2.10", "vrf": 0}}, nil
		default:
			return []any{}, nil
		}
	}
	out := learnedResult(t, app, q)
	peers := out["bgp_neighbors"].([]routingNeighbor)
	if len(peers) != 1 || peers[0].IP != "192.0.2.254" || out["bgp_paths"].([]bgpPath)[0].PeerState != "Established" || out["partial"] != false {
		t.Fatalf("lost peer behind unrelated neighbors (%d returned)", len(peers))
	}
}

func TestLearnedRouteEnvelopeScope(t *testing.T) {
	type row = map[string]any
	for _, tc := range []struct {
		name   string
		vrf    any
		family string
		rowVRF any
		ok     bool
	}{
		{"inherited", 0, "IPv4", nil, true},
		{"same", "0", "4", 0, true},
		{"conflicting-vrf", 1, "ipv4", 0, false},
		{"conflicting-row", 0, "ipv4", 1, false},
		{"conflicting-family", 0, "ipv6", 0, false},
		{"malformed", "bad", "ipv4", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, m := monitorFixture(t)
			q := learnedQuery()
			m.proxyOverride = func(resource string) (any, error) {
				switch resource {
				case testBGP:
					return row{"vrf": 0, "results": row{"neighbor_ip": q.Peer, "state": "Established"}}, nil
				case testPaths + "?vrf=0":
					p := row{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 24, "learned_from": q.Peer, "next_hop": "192.0.2.10", "is_best": true}
					if tc.rowVRF != nil {
						p["VRF"] = tc.rowVRF
					}
					return []any{row{"response": row{"vrf": tc.vrf, "family": tc.family, "results": []any{p}}}}, nil
				default:
					return []any{}, nil
				}
			}
			out := learnedResult(t, app, q)
			paths := out["bgp_paths"].([]bgpPath)
			if tc.ok {
				if out["selection"] != "selected" || len(paths) != 1 || paths[0].PeerState != "Established" || out["partial"] != false {
					t.Fatal(out)
				}
			} else if out["selection"] != "unknown" || len(paths) > 0 || out["partial"] != true {
				t.Fatal(out)
			}
		})
	}
}
