package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type revisionManager struct {
	*deskManager
	device any
	rows   any
	err    error
	calls  int
}

func (m *revisionManager) Read(ctx context.Context, path string, params map[string]any) (any, error) {
	if strings.HasSuffix(path, "/revision") {
		m.calls++
		if path != "/dvmdb/adom/test-adom-primary/device/fgt/revision" || params["fields"] == nil || fmt.Sprint(params["range"]) != "[0 100]" {
			return nil, errors.New("unexpected revision resource")
		}
		return m.rows, m.err
	}
	if m.device != nil && strings.HasSuffix(path, "/device/fgt") {
		return m.device, nil
	}
	return m.deskManager.Read(ctx, path, params)
}

func checkProjection(t *testing.T, v any) {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil || strings.Contains(string(raw), "omit-me") {
		t.Fatalf("unredacted or invalid result: %v", e)
	}
}

func TestRevisionMetadataBoundary(t *testing.T) {
	app, base := monitorFixture(t)
	m := &revisionManager{deskManager: base}
	app.managers["fmg"] = m
	q := RevisionQuery{Device: "fgt", VDOM: "root", From: 7, To: 8, Package: "pkg", PolicyID: new(4)}
	first := map[string]any{"revision": 7, "time": "2026-01-01T04:05:06Z", "content": "omit-me", "comment": "omit-me"}
	second := map[string]any{"id": "8", "created": 1767225600, "config": map[string]any{"field": "omit-me"}}
	page := make([]map[string]any, 101)
	for i := range page {
		page[i] = map[string]any{"revision": i + 1}
	}
	for _, tc := range []struct {
		name string
		rows any
		err  error
		want string
	}{
		{"pair", map[string]any{"revinfo": []any{first, second}}, nil, "metadata_only"},
		{"duplicate", []any{first, first, second}, nil, "unavailable"},
		{"missing", []any{first}, nil, "unavailable"},
		{"conflict", []any{first, map[string]any{"id": 8, "adom": "test-adom-other"}}, nil, "unavailable"},
		{"vdom", map[string]any{"vd": "blue", "revinfo": []any{first, second}}, nil, "unavailable"},
		{"permission", nil, errors.New("permission denied omit-me"), "unavailable"},
		{"full", page[:100], nil, "metadata_only"},
		{"oversized", page, nil, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.rows, m.err = tc.rows, tc.err
			v, e := app.CompareConfigurationRevisions(t.Context(), q)
			if e != nil {
				t.Fatal(e)
			}
			checkProjection(t, v)
			result := v.(map[string]any)
			if result["comparison"] != tc.want || result["partial"] != true || result["changes"] != nil || result["currently_assigned"] != true || !strings.Contains(result["next_action"].(string), "Revision Diff") {
				t.Fatal(result)
			}
			if tc.name == "full" || tc.name == "oversized" {
				reason := "reached the 100 row limit"
				if tc.name == "oversized" {
					reason = "exceeded the metadata limit"
				}
				if !strings.Contains(fmt.Sprint(result["errors"]), reason) {
					t.Fatalf("missing %q in %v", reason, result["errors"])
				}
			}
			if tc.name == "pair" {
				if result["from"].(revisionMetadata).Created.IsZero() || result["to"].(revisionMetadata).Created.IsZero() {
					t.Fatal("missing timestamp")
				}
				h, e := app.GetPackageHistory(t.Context(), PackageHistoryQuery{DeviceScope: q.DeviceScope})
				if e != nil {
					t.Fatal(e)
				}
				checkProjection(t, h)
			}
		})
	}
	before := m.calls
	for _, bad := range []RevisionQuery{{Device: "fgt", VDOM: "root", From: 1, To: 1}, {Device: "fgt", VDOM: "blue", From: 1, To: 2}, {Device: "fgt", From: 1, To: 2}, {Device: "fgt", VDOM: "root", From: 0, To: 1}} {
		if _, err := app.CompareConfigurationRevisions(t.Context(), bad); err == nil || m.calls != before {
			t.Fatal("invalid scope reached manager")
		}
	}
}

func TestPackageHistoryRejectsUnrelatedDeviceRecord(t *testing.T) {
	app, base := monitorFixture(t)
	m := &revisionManager{deskManager: base, rows: []any{map[string]any{"revision": 7}}}
	app.managers["fmg"] = m
	good := map[string]any{"name": "fgt", "conf_status": "insync", "comments": "omit-me"}
	other := map[string]any{"name": "other", "conf_status": "omit-me"}
	for _, record := range []any{other, []any{good, other}, map[string]any{"name": "fgt", "profile": "other", "conf_status": "omit-me"}} {
		m.device = record
		v, err := app.GetPackageHistory(t.Context(), PackageHistoryQuery{Device: "fgt", VDOM: "root"})
		if err != nil {
			t.Fatal(err)
		}
		checkProjection(t, v)
		result := v.(map[string]any)
		if len(result["device_record"].(map[string]any)) != 0 || len(result["errors"].([]any)) == 0 || len(result["revisions"].([]revisionMetadata)) != 1 {
			t.Fatal("expected isolated device failure and readable revision metadata")
		}
	}
}

func TestDeviceHealthScopeAndCapacity(t *testing.T) {
	for _, scenario := range []string{"normal", "vdom", "nested vdom", "mixed vdom", "no limit", "peak only", "fractional", "conflict", "member", "missing member", "duplicate", "permission", "empty", "selective"} {
		t.Run(scenario, func(t *testing.T) {
			app, m := monitorFixture(t)
			q := HealthQuery{Device: "fgt"}
			if scenario == "member" || scenario == "missing member" || scenario == "duplicate" {
				q.Member = "MEMBER-B"
			}
			if scenario == "selective" {
				q.Checks = []string{"memory"}
			}
			m.proxyOverride = func(path string) (any, error) {
				switch path {
				case "/api/v2/monitor/system/resource/usage":
					if scenario == "permission" {
						return nil, errors.New("permission denied omit-me")
					}
					if scenario == "empty" {
						return []any{}, nil
					}
					sessions := map[string]any{"current": 50, "limit": 200, "max": 400}
					sample := map[string]any{"cpu": []any{map[string]any{"current": 0, "average": 80}}, "mem": 98.5, "sessions": []any{sessions}, "unrelated": "omit-me"}
					switch scenario {
					case "nested vdom":
						sample["cpu"] = map[string]any{"vdom": "blue", "current": 42}
						sessions["vdom"] = "blue"
					case "mixed vdom":
						sessions["vdom"] = "red"
						return map[string]any{"vdom": "blue", "results": sample}, nil
					case "no limit":
						delete(sessions, "limit")
						sample["session_limit"] = 999
					case "peak only":
						delete(sessions, "current")
					case "fractional":
						sessions["current"] = 0.3
					case "conflict":
						sample["device"] = "foreign"
					case "vdom":
						return map[string]any{"vdom": "blue", "results": sample}, nil
					}
					return sample, nil
				case "/api/v2/monitor/system/status":
					return map[string]any{"uptime_seconds": 123, "conserve_mode": false}, nil
				case "/api/v2/monitor/system/ha-peer":
					b := map[string]any{"serial_no": "MEMBER-B", "role": "secondary", "cpu": 19, "session_count": 2}
					peers := []any{map[string]any{"serial_no": "MEMBER-A", "role": "primary", "cpu": 88, "hostname": "omit-me"}}
					if scenario != "missing member" {
						peers = append(peers, b)
					}
					if scenario == "duplicate" {
						peers = append(peers, b)
					}
					return peers, nil
				}
				return nil, fmt.Errorf("unexpected read")
			}
			v, err := app.GetDeviceHealth(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			checkProjection(t, v)
			result := v.(map[string]any)
			if q.Member != "" {
				if m.proxyCalls.Load() != 1 || result["partial"] != true {
					t.Fatal("member used global fallback")
				}
				if scenario == "member" {
					if result["cpu_percent"] != float64(19) || len(result["ha"].([]map[string]any)) != 1 || result["memory_percent"] != nil {
						t.Fatal(result)
					}
				} else if result["cpu_percent"] != nil || result["ha"] != nil {
					t.Fatal("ambiguous member selected")
				}
				return
			}
			if scenario == "selective" {
				if m.proxyCalls.Load() != 1 || result["memory_percent"] != 98.5 || result["sessions"] != nil || result["ha"] != nil {
					t.Fatal(result)
				}
				return
			}
			if result["conserve_mode"].(*bool) == nil || *result["conserve_mode"].(*bool) {
				t.Fatal(result)
			}
			ses := result["sessions"].(map[string]any)
			if scenario == "nested vdom" {
				if result["cpu_percent"] != nil || result["partial"] != true || ses["vdom"] != "blue" || ses["scope"] != "vdom" || *ses["utilization_percent"].(*float64) != 25 {
					t.Fatal("mixed device and VDOM samples", result)
				}
			} else if scenario == "normal" || scenario == "vdom" {
				if result["cpu_percent"] != float64(0) || result["partial"] != false || *ses["utilization_percent"].(*float64) != 25 {
					t.Fatal(result)
				}
				if scenario == "vdom" && (ses["scope"] != "vdom" || ses["vdom"] != "blue") {
					t.Fatal(result)
				}
			} else if result["partial"] != true || ses["utilization_percent"].(*float64) != nil {
				t.Fatal("invented utilization", result)
			}
		})
	}
	app, m := monitorFixture(t)
	for _, checks := range [][]string{{}, {"unknown"}, {"cpu", "cpu"}} {
		if _, e := app.GetDeviceHealth(t.Context(), HealthQuery{Device: "fgt", Checks: checks}); e == nil || m.proxyCalls.Load() != 0 {
			t.Fatal("invalid checks dispatched")
		}
	}
}

// The proxy decoder can remove the outer VDOM in Data. Preserve it
// from Raw and reject conflicting or truncated nested samples.
func TestHealthProxyScope(t *testing.T) {
	m := monitorReads{DeviceScope: DeviceScope{Profile: "fmg", ADOM: forwardingADOM, Device: "fgt"}, serial: "FGT-A"}
	sample := map[string]any{"cpu": 22}
	response := map[string]any{"vdom": "blue", "serial": "FGT-A", "results": sample}
	raw := []any{map[string]any{"data": []any{map[string]any{"target": "adom/test-adom-primary/device/fgt", "response": response}}}}
	var vd string
	if record, ok := m.healthObject(raw, &vd); !ok || vd != "blue" || record["cpu"] != 22 {
		t.Fatal("lost proxy scope", vd, record)
	}
	for key, bad := range map[string]any{"vdom": "green", "serial": "FGT-B", "has_more": true, "profile": "another"} {
		sample[key] = bad
		if _, ok := m.healthObject(raw, &vd); ok {
			t.Fatalf("accepted conflicting %s", key)
		}
		delete(sample, key)
	}
}

func TestNamedVPNFlow(t *testing.T) {
	for _, scenario := range []string{"partial tunnel", "mismatch", "unknown", "inbound", "duplicate", "foreign", "wrong serial", "no state", "denied", "name only", "no tunnel", "sa missing"} {
		t.Run(scenario, func(t *testing.T) {
			rule := lanToWAN(4, "accept", "ALL")
			rule.DestinationInterfaces = []string{"hub"}
			app, m := monitorFixture(t, rule)
			m.devices[forwardingADOM][0].Serial = "FGT-A"
			d := m.devices[forwardingADOM][0]
			d.Routes = []fortinet.Route{{Family: "ipv4", VDOM: "root", Interface: "hub", Destination: "10.30.0.0/24", Status: "enable"}}
			m.interfaces[forwardingADOM+"/fgt"] = append(m.interfaces[forwardingADOM+"/fgt"], fortinet.Interface{Name: "hub", VDOM: "root", Status: "up"})
			app.store = inventory.NewStore(map[string]fortinet.Manager{"fmg": &multiRouteManager{fakeManager: m.fakeManager, routed: map[string]fortinet.Device{d.Name: d}}}, 0, 1)
			app.store.Refresh(t.Context())
			q := VPNQuery{Device: "fgt", Tunnel: "hub", SourceIP: "10.0.0.42", DestinationIP: "10.30.0.20", SourcePort: 54321, DestinationPort: 443, Protocol: "tcp"}
			if scenario == "name only" {
				q = VPNQuery{Device: "fgt", Tunnel: "hub"}
			}
			if scenario == "inbound" {
				q.Direction = "inbound"
				q.SourceIP, q.DestinationIP = q.DestinationIP, q.SourceIP
				q.SourcePort, q.DestinationPort = q.DestinationPort, q.SourcePort
			}
			m.proxyOverride = func(path string) (any, error) {
				switch {
				case strings.HasSuffix(path, "/vpn/ipsec"):
					sa := map[string]any{"p2name": "app", "status": "up", "incoming_bytes": 0, "outgoing_bytes": 400, "key": "omit-me"}
					row := map[string]any{"name": "hub", "status": "up", "incoming_bytes": 0, "outgoing_bytes": 400, "proxyid": []any{sa, map[string]any{"p2name": "voice", "status": "down", "incoming_bytes": 0, "outgoing_bytes": 0}}}
					if scenario == "duplicate" {
						return []any{row, row}, nil
					}
					if scenario == "no tunnel" {
						return []any{}, nil
					}
					if scenario == "sa missing" {
						delete(row, "proxyid")
					}
					if scenario == "wrong serial" {
						sa["serial"] = "FGT-B"
					}
					if scenario == "no state" {
						delete(row, "status")
					}
					if scenario == "foreign" {
						row["vd"] = "blue"
					}
					return []any{row, map[string]any{"name": "omit-me", "user": "omit-me"}}, nil
				case path == phase2Resource:
					if scenario == "denied" {
						return nil, errors.New("permission denied omit-me")
					}
					sel := map[string]any{"name": "app", "phase1name": "hub", "src-subnet": "10.0.0.0 255.255.255.0", "dst-subnet": "10.30.0.0/24", "src-port": 0, "dst-port": 443, "protocol": 6, "comments": "omit-me"}
					voice := maps.Clone(sel)
					voice["name"] = "voice"
					voice["protocol"] = 17
					if scenario == "unknown" {
						sel["src-addr-type"] = "name"
					}
					if scenario == "mismatch" {
						sel["dst-port"] = 444
					}
					return []any{sel, voice, map[string]any{"name": "omit-me", "phase1name": "other"}}, nil
				}
				t.Errorf("unexpected read %s", path)
				return nil, errors.New("unexpected")
			}
			v, e := app.VPNStatus(t.Context(), q)
			if e != nil {
				t.Fatal(e)
			}
			checkProjection(t, v)
			out := v.(map[string]any)
			sels := out["selectors"].([]vpnSelector)
			if scenario == "denied" {
				if len(sels) != 0 || out["partial"] != true || out["tunnel_state"] != "up" {
					t.Fatal(out)
				}
				return
			}
			if len(sels) != 2 {
				t.Fatal(out)
			}
			if scenario == "name only" {
				if sels[0].Match != "" || out["inner_flow"] != nil || m.policyLookupCalls != 0 {
					t.Fatal(out)
				}
				return
			}
			if scenario == "no state" && (out["tunnel_state"] != "unknown" || out["partial"] != true) {
				t.Fatal("missing parent tunnel state", out)
			}
			if scenario == "duplicate" || scenario == "wrong serial" || scenario == "foreign" || scenario == "no tunnel" || scenario == "sa missing" {
				if sels[0].Association != "unknown" || out["partial"] != true {
					t.Fatal(out)
				}
				return
			}
			if sels[0].Association != "up" || sels[1].Association != "down" || out["counters"].(vpnCounters).Direction != "outgoing_only" || sels[1].Match != "mismatch" {
				t.Fatal(out)
			}
			want := "match"
			if scenario == "unknown" || scenario == "mismatch" {
				want = scenario
			}
			if sels[0].Match != want {
				t.Fatalf("%v", sels)
			}
			if scenario == "partial tunnel" {
				rules := out["configured_policies"].([]PolicyDecision)
				if len(rules) != 1 || rules[0].PolicyID != 4 || out["configured_egress_matches_tunnel"] != true {
					t.Fatalf("wrong policy/route %v", out)
				}
			}
		})
	}
	app, m := monitorFixture(t)
	for _, q := range []VPNQuery{{Device: "fgt", Tunnel: " "}, {Device: "fgt", Tunnel: "hub", SourceIP: "192.0.2.1"}, {Device: "fgt", SourceIP: "192.0.2.1"}, {Device: "fgt", Tunnel: "hub", Direction: "invalid"}} {
		if _, err := app.VPNStatus(t.Context(), q); err == nil || m.proxyCalls.Load() != 0 {
			t.Fatal("invalid flow dispatched")
		}
	}
}
