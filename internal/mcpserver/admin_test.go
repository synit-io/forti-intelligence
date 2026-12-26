package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

type pilotManager struct{ *fleetManager }

func (*pilotManager) ListDevices(context.Context, string) ([]fortinet.Device, error) {
	return []fortinet.Device{{Name: "edge-0000", ConfigStatus: "outofsync", Serial: "FGT001", VDOMs: []string{"root"}}, {Name: "edge-0001", Serial: "FGT002", VDOMs: []string{"root"}}}, nil
}
func (*pilotManager) ListInterfaces(context.Context, string, string) ([]fortinet.Interface, error) {
	return []fortinet.Interface{{Name: "lan", VDOM: "root", IP: "10.1.0.1", Networks: []string{"10.1.0.0/24"}, Status: "up"}, {Name: "hub", VDOM: "root", Status: "up"}, {Name: "wan1", VDOM: "root", Status: "up"}, {Name: "wan2", VDOM: "root", Status: "up"}}, nil
}
func (*pilotManager) ListRoutesBatch(_ context.Context, _ string, targets []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	out := map[string]fortinet.RouteBatchResult{}
	for _, target := range targets {
		out[target.Device] = fortinet.RouteBatchResult{Routes: []fortinet.Route{{Family: "ipv4", VDOM: "root", Interface: "hub", Destination: "10.40.0.0/24", Status: "enable"}, {Family: "ipv4", VDOM: "root", Destination: "0.0.0.0/0", SDWANZone: "uplinks", Status: "enable"}}, SDWAN: []fortinet.SDWANConfig{{VDOM: "root", Status: "enable", Members: []fortinet.SDWANMember{{SeqNum: 1, Interface: "wan1", Zone: "uplinks"}, {SeqNum: 2, Interface: "wan2", Zone: "uplinks"}}, Rules: []fortinet.SDWANRule{{ID: 7, Name: "prefer-first", Dst: []string{"all"}, PriorityMembers: []int{1, 2}}}}}}
	}
	return out, nil
}
func (*pilotManager) ListPolicies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return []fortinet.FirewallPolicy{{PolicyID: 44, Status: "enable", Action: "accept", UTMStatus: "enable", ProfileGroup: "branch-security", ProfileType: "group", UUID: "branch-44", NAT: "enable", LogTraffic: "all", SourceInterfaces: []string{"lan"}, DestinationInterfaces: []string{"hub"}, SourceAddresses: []string{"all"}, DestinationAddresses: []string{"all"}, Services: []string{"ALL"}}, {PolicyID: 4, Name: "pilot-rule", SourceAddresses: []string{"outer"}, Status: "enable"}}, nil
}
func (*pilotManager) ListIPv6Policies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return nil, nil
}
func (*pilotManager) ListAddresses(context.Context, string) ([]fortinet.AddressObject, error) {
	return nil, nil
}
func (*pilotManager) ListServices(context.Context, string) ([]fortinet.ServiceObject, error) {
	return nil, nil
}
func (*pilotManager) PolicyLookup(context.Context, string, string, string, fortinet.PolicyLookupRequest) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{Data: map[string]any{"policyid": 44}}, nil
}
func (*pilotManager) Read(_ context.Context, path string, _ map[string]any) (any, error) {
	switch {
	case strings.HasSuffix(path, "/firewall/profile-group/branch-security"):
		return map[string]any{"name": "branch-security", "ips-sensor": "server-protection"}, nil
	case strings.HasSuffix(path, "/ips/sensor/server-protection"):
		return map[string]any{"name": "server-protection", "entries": []any{map[string]any{"id": 7, "rule": []any{101}, "action": "block"}}}, nil
	case strings.HasSuffix(path, "/revision"):
		return []any{map[string]any{"revision": 7, "time": "2026-01-01T04:05:06Z"}, map[string]any{"revision": 8, "time": "2026-01-03T04:05:06Z"}}, nil
	case strings.HasSuffix(path, "/device/edge-0000"):
		return map[string]any{"name": "edge-0000", "conf_status": "insync"}, nil
	case strings.HasSuffix(path, "/addrgrp"):
		return []any{map[string]any{"name": "inner", "member": "leaf"}, map[string]any{"name": "outer", "member": "inner"}}, nil
	case strings.HasSuffix(path, "/address"):
		return []any{map[string]any{"name": "leaf"}}, nil
	case strings.HasSuffix(path, "/address6"):
		return []any{map[string]any{"name": "mapped", "dynamic_mapping": []any{map[string]any{"subnet": "2001:db8::/64"}}}}, nil
	case strings.HasSuffix(path, "/vip"):
		return []any{}, nil
	}
	return nil, fmt.Errorf("unexpected read")
}
func (*pilotManager) ProxyGet(_ context.Context, adom, device, vdom, path string) (fortinet.ProxyResult, error) {
	v := fortinet.ProxyResult{ADOM: adom, Device: device, VDOM: vdom}
	var rows []any
	switch {
	case strings.Contains(path, "/cmdb/system/interface/lan"):
		rows = []any{map[string]any{"name": "lan", "ip": "10.1.0.1 255.255.255.0", "vdom": "root", "allowaccess": "ping https"}}
	case strings.Contains(path, "/cmdb/firewall/local-in-policy"):
		rows = []any{map[string]any{"policyid": 9, "status": "enable", "intf": "lan", "action": "deny", "srcaddr": "all", "dstaddr": "all", "service": "HTTPS", "schedule": "always"}}
	case strings.Contains(path, "/license/status"):
		v.Data = map[string]any{"forticare": map[string]any{"support": map[string]any{"enhanced": map[string]any{"expires": time.Now().Add(10 * 24 * time.Hour).Unix()}}}}
		return v, nil
	case strings.Contains(path, "/available-certificates"):
		rows = []any{map[string]any{"name": "example-public", "valid_to": time.Now().Add(-time.Hour).Unix()}}
	case strings.Contains(path, "/phase2-interface"):
		rows = []any{map[string]any{"name": "apps", "phase1name": "hub", "src-subnet": "10.1.0.0/24", "dst-subnet": "10.40.0.0/24", "protocol": 6, "src-port": 0, "dst-port": 443}}
	case strings.Contains(path, "/vpn/ipsec"):
		rows = []any{map[string]any{"name": "hub", "status": "up", "incoming_bytes": 0, "outgoing_bytes": 900, "proxyid": []any{map[string]any{"p2name": "apps", "status": "down", "outgoing_bytes": 0, "incoming_bytes": 0}}}}
	case strings.Contains(path, "/system/status"):
		v.Data = map[string]any{"uptime_seconds": 12345, "conserve_mode": false}
		return v, nil
	case path == "/api/v2/monitor/router/bgp/neighbors":
		rows = []any{
			map[string]any{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0, "remote_as": 64512},
			map[string]any{"neighbor_ip": "192.0.2.2", "state": "Established", "vrf": 0, "remote_as": 64513},
		}
	case path == "/api/v2/monitor/router/ospf/neighbors":
		rows = []any{}
	case path == "/api/v2/monitor/router/bgp/paths?vrf=0":
		rows = []any{
			map[string]any{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 24, "vrf": 0, "learned_from": "192.0.2.1", "next_hop": "192.0.2.10", "local_pref": 90, "is_best": false},
			map[string]any{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 24, "vrf": 0, "learned_from": "192.0.2.2", "next_hop": "192.0.2.20", "local_pref": 110, "is_best": true},
		}
	case path == "/api/v2/monitor/router/ipv4?ip_mask=10.30.0.0%2F24":
		rows = []any{map[string]any{"ip_mask": "10.30.0.0/24", "gateway": "192.0.2.20", "type": "bgp", "interface": "wan2", "distance": 20, "vrf": 0}}
	case strings.Contains(path, "/system/resource/usage"):
		v.Data = map[string]any{"cpu": []any{map[string]any{"current": 92}}, "mem": 57, "sessions": map[string]any{"current": 20, "limit": 100}}
		return v, nil
	case strings.Contains(path, "/system/ha-peer"):
		rows = []any{map[string]any{"serial_no": "FGT001", "role": "primary"}, map[string]any{"serial_no": "FGT002", "role": "secondary"}}
	case strings.Contains(path, "/firewall/policy"):
		rows = []any{map[string]any{"policyid": 4, "hit_count": 12}}
	case strings.Contains(path, "/firewall/session"):
		rows = []any{map[string]any{"src": "10.1.0.10", "dst": "10.30.0.20", "sport": 54321, "dport": 443, "proto": 6, "dstintf": "wan2"}}
	case strings.Contains(path, "/system/interface"):
		for _, name := range []string{"wan1", "wan2"} {
			rows = append(rows, map[string]any{"name": name, "link": true, "admin": "up", "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0})
		}
	case strings.Contains(path, "virtual-wan/"):
		for _, name := range []string{"wan1", "wan2"} {
			rows = append(rows, map[string]any{"interface": name, "health_check": "site", "server": "192.0.2.1", "state": "alive", "latency": 30, "jitter": 1, "packetloss": 0, "sla_targets_met": name == "wan2", "timestamp": 1790000000})
		}
	default:
		return v, fmt.Errorf("unexpected monitor")
	}
	v.Data = rows
	return v, nil
}

type pilotAnalyzer struct{ *recoveryAnalyzer }

func (*pilotAnalyzer) Read(_ context.Context, path string, _ map[string]any) (any, error) {
	if strings.HasSuffix(path, "/logstats") {
		return []any{map[string]any{"devname": "branch-log", "serial": "FGT001", "lastlog": time.Now().Add(-3 * time.Hour).Unix()}}, nil
	}
	return []any{map[string]any{"sn": "FGT001", "devname": "branch-log"}, map[string]any{"sn": "FGT002", "devname": "core-log"}}, nil
}
func (*pilotAnalyzer) SearchLogs(_ context.Context, q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
	row := map[string]any{"devname": q.Device, "vd": "root", "logid": "10001", "time": "2026-09-22T14:01:00Z", "sessionid": 7, "policyid": 44, "action": "accept", "srcip": "10.1.0.10", "dstip": "10.30.0.20", "srcport": 54321, "dstport": 443, "proto": 6}
	if strings.Contains(q.Filter, `subtype="local"`) {
		row["dstip"], row["policytype"], row["subtype"], row["action"], row["policyid"], row["srcintf"] = "10.1.0.1", "local-in-policy", "local", "deny", 9, "lan"
	} else if q.Device == "core-log" {
		row["sessionid"], row["policyid"], row["srcip"], row["srcport"], row["action"] = 11, 9, "172.16.0.1", 45000, "deny"
	} else if q.LogType == "traffic" {
		row["trandisp"], row["transip"], row["transport"] = "snat", "172.16.0.1", 45000
	}
	if q.LogType == "attack" {
		row["action"], row["subtype"], row["profile"], row["poluuid"] = "blocked", "ips", "server-protection", "branch-44"
	} else if q.LogType == "traffic" && row["policyid"] == 44 {
		row["poluuid"] = "branch-44"
	}
	if q.LogType == "webfilter" {
		row["action"] = "monitor"
	}
	return fortinet.LogSearchResult{Profile: "faz", ADOM: q.ADOM, Device: q.Device, LogType: q.LogType, Filter: q.Filter, StartTime: q.StartTime, EndTime: q.EndTime, Count: 1, TotalCount: 1, Records: []any{row}, Complete: true, TaskComplete: true, PageReadable: true}, nil
}

func pilotClient(t *testing.T) *mcp.ClientSession {
	cfg := config.Default()
	cfg.Profiles = []config.ProfileConfig{{Name: "fmg", Product: config.ProductFortiManager, ADOMs: []string{"test-adom-fleet"}}, {Name: "faz", Product: config.ProductFortiAnalyzer, ADOMs: []string{"test-adom-logs"}}}
	managers := map[string]fortinet.Manager{"fmg": &pilotManager{&fleetManager{size: 2}}}
	store := inventory.NewStore(managers, 0, 1)
	store.Refresh(t.Context())
	app := service.New(cfg, store, managers, map[string]fortinet.Analyzer{"faz": &pilotAnalyzer{&recoveryAnalyzer{}}})
	return memorySession(t, New(app, cfg.Server, nil))
}

func TestObjectMappingOptInAfterCachedRead(t *testing.T) {
	client := pilotClient(t)
	args := map[string]any{"adom": "test-adom-fleet", "object_type": "firewall/address6"}
	for _, include := range []bool{false, true, false} {
		if include {
			args["include_dynamic_mapping"] = true
		} else {
			delete(args, "include_dynamic_mapping")
		}
		call, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_policy_objects", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		raw := call.Content[0].(*mcp.TextContent).Text
		if call.IsError || strings.Contains(raw, "2001:db8::/64") != include || strings.Contains(raw, "dynamic_mapping_omitted") == include {
			t.Fatalf("include_dynamic_mapping=%t: %s", include, raw)
		}
	}
}

// Compare client-visible text under the same synthetic evidence, using a
// separate cold session for each workflow. Elapsed time is descriptive only.
func TestAdministratorPilots(t *testing.T) {
	t.Parallel()
	type args = map[string]any
	scope := args{"profile": "fmg", "adom": "test-adom-fleet", "device": "edge-0000", "vdom": "root"}
	scoped := func(a args) args { maps.Copy(a, scope); return a }
	flow := func() args {
		return args{"source_ip": "10.1.0.10", "source_port": 54321, "destination_ip": "10.30.0.20", "destination_port": 443, "protocol": "tcp"}
	}
	const start, end = "2026-09-22T14:00:00Z", "2026-09-22T14:02:00Z"
	for _, scenario := range []string{"history", "usage", "sdwan", "revision", "vpn", "health", "inspection", "local", "maintenance", "learned-route"} {
		for _, manual := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/manual=%t", scenario, manual), func(t *testing.T) {
				// Keep the recorded evaluation timings free of competing pilots.
				if os.Getenv("FORTI_EVAL_DIR") == "" {
					t.Parallel()
				}
				cs := pilotClient(t)
				var calls, size int
				var elapsed time.Duration
				call := func(tool string, a args, want ...string) {
					t.Helper()
					began := time.Now()
					v, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: a})
					elapsed += time.Since(began)
					if err != nil {
						t.Fatal(tool, err)
					}
					raw := v.Content[0].(*mcp.TextContent).Text
					if v.IsError || !json.Valid([]byte(raw)) {
						t.Fatal(tool, raw)
					}
					for _, part := range want {
						if !strings.Contains(raw, part) {
							t.Fatalf("%s missing %s in %s", tool, part, raw)
						}
					}
					size += len(raw)
					calls++
				}
				switch scenario {
				case "learned-route":
					if !manual {
						call("get_routing_neighbors", scoped(args{"prefix": "10.30.0.0/24", "vrf": 0}), `"peer_state":"Established"`, `"learned_from":"192.0.2.1"`, `"selected":false`, `"learned_from":"192.0.2.2"`, `"selected":true`, `"gateway":"192.0.2.20"`, `"active_next_hop_match":true`, `"advertised":null`, `"partial":false`)
						break
					}
					call("get_fortigate_settings", scoped(args{"resource": "bgp-neighbors"}), "192.0.2.1", "192.0.2.2", "Established")
					call("get_fortigate_settings", scoped(args{"resource": "ospf-neighbors"}), `"data":[]`)
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/router/bgp/paths?vrf=0"}), `"is_best":false`, `"is_best":true`, "192.0.2.10", "192.0.2.20")
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/router/ipv4?ip_mask=10.30.0.0%2F24"}), `"gateway":"192.0.2.20"`, "wan2")
				case "inspection", "local":
					incident := flow()
					if scenario == "local" {
						incident["destination_ip"] = "10.1.0.1"
					}
					if !manual {
						maps.Copy(incident, args{"log_profile": "faz", "log_adom": "test-adom-logs", "log_start": start, "log_end": end})
						if scenario == "inspection" {
							incident["inspection_type"] = "attack"
							call("get_policy_inspection", scoped(args{"package": "shared", "table": "policy", "policy_id": 44, "incident": incident}), "server-protection", `"action":"block"`, `"action":"blocked"`, `"link":"matching_uuid"`, `"partial":false`)
						} else {
							maps.Copy(incident, args{"mode": "local", "source_interface": "lan", "include_logs": true})
							call("investigate_traffic", scoped(incident), `"classification":"local_in"`, `"allowaccess":["ping","https"]`, `"vip_overlap":"none_found"`, `"local_in_candidates"`, `"observed_local"`, `"policy_id":9`, `"partial":false`)
						}
						break
					}
					if scenario == "inspection" {
						call("list_firewall_policies", args{"profile": "fmg", "adom": scope["adom"], "device": scope["device"], "package": "shared", "policy_id": 44}, "branch-security", "branch-44", `"nat":"enable"`, `"logtraffic":"all"`)
						call("list_policy_objects", args{"profile": "fmg", "adom": scope["adom"], "object_type": "firewall/profile-group", "name": "branch-security"}, "server-protection")
						call("get_fortimanager_status", args{"profile": "fmg", "resource": "/pm/config/adom/test-adom-fleet/obj/ips/sensor/server-protection", "data": args{"loadsub": 1}}, "block")
					} else {
						call("get_fortigate_interfaces", scope, "10.1.0.1")
						call("get_fortigate_settings", scoped(args{"resource": "/api/v2/cmdb/system/interface/lan?format=name%7Cip%7Callowaccess"}), "ping https")
						call("list_policy_objects", args{"profile": "fmg", "adom": scope["adom"], "object_type": "firewall/vip"}, "objects")
						call("get_fortigate_settings", scoped(args{"resource": "/api/v2/cmdb/firewall/local-in-policy"}), "HTTPS", "deny")
					}
					call("map_analyzer_device", args{"profile": "fmg", "adom": scope["adom"], "device": scope["device"], "analyzer_profile": "faz", "analyzer_adom": "test-adom-logs"}, "branch-log")
					logs := args{"profile": "faz", "adom": "test-adom-logs", "device": "branch-log", "start": start, "end": end, "log_type": "traffic", "filter": fmt.Sprintf(`srcip="10.1.0.10" AND dstip="%s" AND dstport=443 AND srcport=54321 AND proto=6 AND vd="root"`, incident["destination_ip"])}
					if scenario == "local" {
						logs["filter"] = logs["filter"].(string) + ` AND subtype="local"`
						call("search_fortianalyzer_logs", logs, "local-in-policy", "deny")
					} else {
						call("search_fortianalyzer_logs", logs, "branch-44", "accept")
						logs["filter"] = logs["filter"].(string) + " AND sessionid=7 AND policyid=44"
						logs["log_type"] = "attack"
						call("search_fortianalyzer_logs", logs, "blocked", "server-protection")
					}
				case "maintenance":
					a := args{"profile": "fmg", "adom": scope["adom"], "device": scope["device"]}
					if !manual {
						maps.Copy(a, args{"view": "exceptions", "checks": []string{"logging", "support", "certificates", "monitor"}, "log_profile": "faz", "log_adom": "test-adom-logs"})
						call("inventory_status", a, "out_of_sync", "logging_gap", "support_expiring", "certificate_expired", `"monitor":"readable"`, `"partial":false`)
						break
					}
					call("inventory_status", a, "outofsync")
					call("map_analyzer_device", args{"profile": "fmg", "adom": scope["adom"], "device": scope["device"], "analyzer_profile": "faz", "analyzer_adom": "test-adom-logs"}, "branch-log")
					call("get_log_receipt", args{"profile": "faz", "adom": "test-adom-logs", "device": "branch-log"}, "lastlog")
					call("get_fortigate_settings", scoped(args{"resource": "license"}), "expires")
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/system/available-certificates"}), "valid_to")
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/system/status"}), "uptime_seconds")
				case "revision":
					if !manual {
						call("compare_configuration_revisions", scoped(args{"from_revision": 7, "to_revision": 8, "package": "shared", "policy_id": 44}), "metadata_only", "Revision Diff", `"currently_assigned":true`, `"changes":null`)
						break
					}
					call("get_package_history", scope, `"revision":7`, `"revision":8`, "shared")
				case "vpn":
					a := scoped(flow())
					a["destination_ip"] = "10.40.0.20"
					if !manual {
						a["tunnel"] = "hub"
						call("get_vpn_status", a, `"flow_match":"match"`, `"association":"down"`, "outgoing_only", `"policy_id":44`, `"configured_egress_matches_tunnel":true`)
						break
					}
					call("get_fortigate_settings", scoped(args{"resource": "ipsec"}), "apps", "down", "outgoing_bytes")
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/cmdb/vpn.ipsec/phase2-interface?format=name%7Cphase1name%7Csrc-subnet%7Cdst-subnet%7Cprotocol%7Csrc-port%7Cdst-port"}), "apps", "10.40.0.0/24")
					call("lookup_firewall_policy", a, `"policy_id":44`)
					a["ip"] = a["destination_ip"]
					delete(a, "destination_ip")
					call("resolve_route", a, "hub")
				case "health":
					if !manual {
						call("get_device_health", args{"profile": "fmg", "adom": scope["adom"], "device": scope["device"]}, `"utilization_percent":20`, `"cpu_percent":92`, "secondary", `"conserve_mode":false`)
						break
					}
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/system/status"}), "uptime_seconds")
					call("get_fortigate_settings", scoped(args{"resource": "/api/v2/monitor/system/resource/usage"}), "sessions", "cpu")
					call("get_fortigate_settings", scoped(args{"resource": "ha-peer"}), "primary", "secondary")
				case "history":
					core := maps.Clone(scope)
					core["device"] = "edge-0001"
					if !manual {
						a := flow()
						maps.Copy(a, args{"mode": "historical", "historical_hops": []args{scope, core}, "log_profile": "faz", "log_adom": "test-adom-logs", "log_start": start, "log_end": end})
						call("investigate_traffic", a, "observed_deny", "45000", `"policy_id":9`, `"inspection":[`, "monitor")
						break
					}
					for i, hop := range []args{scope, core} {
						name, ip, port, sid, pid, action := "branch-log", "10.1.0.10", 54321, 7, 44, "accept"
						if i == 1 {
							name, ip, port, sid, pid, action = "core-log", "172.16.0.1", 45000, 11, 9, "deny"
						}
						call("map_analyzer_device", args{"profile": "fmg", "adom": scope["adom"], "device": hop["device"], "analyzer_profile": "faz", "analyzer_adom": "test-adom-logs"}, `"verified":true`, name)
						a := args{"profile": "faz", "adom": "test-adom-logs", "start": start, "end": end, "device": name, "log_type": "traffic", "filter": fmt.Sprintf(`srcip=%q AND dstip="10.30.0.20" AND dstport=443 AND srcport=%d AND proto=6 AND vd="root"`, ip, port)}
						call("search_fortianalyzer_logs", a, action, "45000")
						a["log_type"] = "webfilter"
						a["filter"] = fmt.Sprintf("%s AND sessionid=%d AND policyid=%d", a["filter"], sid, pid)
						call("search_fortianalyzer_logs", a, "monitor")
					}
				case "usage":
					if !manual {
						call("get_policy_usage", scoped(args{"recursive": true, "name": "leaf", "object_type": "firewall/address"}), "pilot-rule", "inner", "outer", "install_targets", `"indirect_complete":true`)
						break
					}
					for _, table := range []string{"firewall/address", "firewall/vip", "firewall/addrgrp"} {
						call("list_policy_objects", args{"profile": "fmg", "adom": scope["adom"], "object_type": table}, table)
					}
					call("get_policy_usage", scoped(args{"object_type": "firewall/addrgrp", "name": "outer"}), "pilot-rule", "hit_count")
				case "sdwan":
					if !manual {
						call("get_sdwan_status", scoped(flow()), `"sla_targets_met":false`, "prefer-first", `"observed_selection":{`, `"interface":"wan2"`)
						break
					}
					a := scoped(flow())
					a["ip"] = a["destination_ip"]
					delete(a, "destination_ip")
					call("resolve_route", a, "prefer-first")
					for _, resource := range []string{"interfaces", "sdwan-health", "sdwan-sla"} {
						call("get_fortigate_settings", scoped(args{"resource": resource}), "wan1", "wan2")
					}
					call("get_firewall_sessions", scoped(flow()), "wan2")
				}
				t.Logf("scenario=admin-%s manual=%t calls=%d bytes=%d elapsed=%s", scenario, manual, calls, size, elapsed)
			})
		}
	}
}

func TestAdministratorInputValidation(t *testing.T) {
	client := pilotClient(t)
	type args = map[string]any
	for _, tc := range []struct {
		name  string
		input args
	}{
		{"get_policy_inspection", args{"device": "edge-0000", "package": "shared", "table": "policy", "policy_id": 44}},
		{"get_policy_inspection", args{"device": "edge-0000", "vdom": "root", "package": "shared", "table": "policy", "policy_id": 0}},
		{"get_policy_inspection", args{"device": "edge-0000", "vdom": "root", "package": "shared", "table": "policy", "policy_id": 44, "incident": args{"log_profile": "faz"}}},
		{"investigate_traffic", args{"mode": "local", "source_ip": "10.1.0.10", "destination_ip": "10.1.0.1", "protocol": "icmp", "device": "edge-0000", "vdom": "root", "per_hop_logs": true}},
		{"investigate_traffic", args{"mode": "local", "source_ip": "10.1.0.10", "destination_ip": "10.1.0.1", "protocol": "icmp", "device": "edge-0000", "vdom": "root", "log_profile": "faz"}},
		{"get_routing_neighbors", args{"device": "edge-0000", "vrf": -1}},
		{"get_routing_neighbors", args{"device": "edge-0000", "vrf": 512}},
		{"get_routing_neighbors", args{"device": "edge-0000", "family": "both"}},
		{"get_routing_neighbors", args{"device": "edge-0000", "prefix": ""}},
		{"get_routing_neighbors", args{"device": "edge-0000", "peer": ""}},
		{"get_routing_neighbors", args{"device": "edge-0000", "prefix": "10.30.0.1/24"}},
		{"get_routing_neighbors", args{"device": "edge-0000", "peer": "192.0.2.1", "family": "ipv6"}},
		{"inventory_status", args{"view": "exceptions", "include_raw": true}},
		{"inventory_status", args{"checks": []string{"monitor"}}},
		{"inventory_status", args{"view": "exceptions", "profile": "fmg", "adom": "test-adom-fleet", "checks": []string{"monitor", "monitor"}}},
		{"inventory_status", args{"view": "exceptions", "profile": "fmg", "adom": "test-adom-fleet", "checks": []string{"support"}, "expiry_days": 0}},
	} {
		result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.name, Arguments: tc.input})
		if err == nil && (result == nil || !result.IsError) {
			t.Fatalf("invalid call accepted %s %v", tc.name, tc.input)
		}
	}
}

// Keep the operator's two-step example executable, including the distinction
// between an unselected path from one peer and an active route via another.
func TestLearnedRouteExamples(t *testing.T) {
	page, err := os.ReadFile("../../docs/tools/get_routing_neighbors.md")
	if err != nil {
		t.Fatal(err)
	}
	examples := strings.Split(string(page), "```json\n")[1:]
	if len(examples) != 2 {
		t.Fatalf("want prefix comparison and peer follow-up, got %d examples", len(examples))
	}
	cs := pilotClient(t)
	for i, example := range examples {
		body, _, _ := strings.Cut(example, "```")
		var args map[string]any
		if err := json.Unmarshal([]byte(body), &args); err != nil {
			t.Fatal(err)
		}
		v, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_routing_neighbors", Arguments: args})
		if err != nil || v.IsError {
			t.Fatalf("example %d: %v %v", i+1, err, v)
		}
		var out struct {
			Selection string
			Partial   bool
			Paths     []struct {
				Peer                            string `json:"learned_from"`
				Selected                        *bool
				Received, Installed, Advertised *bool
			} `json:"bgp_paths"`
			Routes []struct{ Gateway string } `json:"installed_routes"`
		}
		if err := json.Unmarshal([]byte(v.Content[0].(*mcp.TextContent).Text), &out); err != nil {
			t.Fatal(err)
		}
		if out.Partial || len(out.Paths) != 2-i || len(out.Routes) != 1 || out.Routes[0].Gateway != "192.0.2.20" || out.Selection != []string{"selected", "not_selected"}[i] {
			t.Fatalf("example %d: %+v", i+1, out)
		}
		for j, p := range out.Paths {
			if p.Peer != []string{"192.0.2.1", "192.0.2.2"}[j] || p.Selected == nil || *p.Selected != (j == 1) || p.Received != nil || p.Advertised != nil || p.Installed != nil {
				t.Fatalf("unexpected path attribution: %+v", p)
			}
		}
	}
}
