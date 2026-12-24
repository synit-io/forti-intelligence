package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// Exercise the actual JSON-RPC projections, targets and nested proxy envelopes.
// The manager inventory still comes from the same synthetic snapshot.
func TestAdministratorApplianceEvidence(t *testing.T) {
	app, _, _ := adminFlowFixture(t)
	type row = map[string]any
	const objects = "/pm/config/adom/test-adom-primary/obj/"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string
			Params []struct {
				URL     string
				Fields  []string
				Loadsub int
				Data    struct {
					Resource, Action string
					Target           []string
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var results []row
		for _, p := range request.Params {
			var data any = []any{}
			if p.URL == "/sys/proxy/json" {
				if request.Method != "exec" || p.Data.Action != "get" || !slices.Equal(p.Data.Target, []string{"adom/test-adom-primary/device/fgt"}) {
					t.Error("wrong proxy action or target")
				}
				u, err := url.Parse(p.Data.Resource)
				if err != nil || u.Query().Get("vdom") != "root" {
					t.Error("missing VDOM")
					return
				}
				switch u.Path {
				case "/api/v2/cmdb/system/interface/lan":
					if !strings.Contains(u.Query().Get("format"), "allowaccess") {
						t.Error("missing permission projection")
					}
					data = []any{row{"name": "lan", "ip": "10.0.0.1 255.255.255.0", "allowaccess": "ping https", "vdom": "root", "description": "omit-me"}}
				case "/api/v2/cmdb/firewall/local-in-policy":
					if u.Query().Get("count") != "100" {
						t.Error("unbounded rule scan")
					}
					data = []any{row{"policyid": 9, "intf": []any{row{"name": "lan"}}, "srcaddr": "all", "dstaddr": "all", "service": "PING", "status": "enable", "schedule": "always", "action": "deny"}}
				case testBGP:
					data = []any{row{"neighbor_ip": "192.0.2.1", "state": "Established", "vrf": 0}}
				case testOSPF:
				case testPaths:
					if u.Query().Get("vrf") != "0" || len(u.Query()) != 2 {
						t.Error("expected only the selected VRF and VDOM on the BGP path monitor")
					}
					data = []any{row{"nlri_prefix": "10.30.0.0", "nlri_prefix_len": 24, "learned_from": "192.0.2.1", "next_hop": "192.0.2.9", "is_best": true, "vrf": 0, "comment": "omit-me"}}
				case "/api/v2/monitor/router/ipv4":
					if u.Query().Get("ip_mask") != "10.30.0.0/24" || len(u.Query()) != 2 {
						t.Error("expected the exact prefix and VDOM on the active route monitor")
					}
					data = []any{row{"ip_mask": "10.30.0.0/24", "type": "bgp", "gateway": "192.0.2.9", "vrf": 0}}
				case "/api/v2/monitor/system/available-certificates":
					data = []any{row{"name": "omit-me", "subject": "omit-me", "valid_to": time.Now().Add(-time.Hour).Unix()}}
				default:
					t.Errorf("unrequested proxy path %s", u.Path)
				}
				data = []any{row{"target": p.Data.Target[0], "response": row{"http_status": 200, "vdom": "root", "serial": "FGT123", "results": data}}}
			} else {
				if request.Method != "get" {
					t.Error("expected manager GET")
				}
				switch {
				case strings.HasSuffix(p.URL, "/pm/config/adom/test-adom-primary/pkg/pkg/firewall/policy"):
					if !slices.Contains(p.Fields, "ips-sensor") || !slices.Contains(p.Fields, "uuid") {
						t.Error("missing policy projection")
					}
					data = []any{row{"policyid": 4, "status": "enable", "action": "accept", "utm-status": "enable", "ips-sensor": []any{"servers"}, "uuid": "four"}}
				case p.URL == objects+"ips/sensor/servers":
					if p.Loadsub != 1 {
						t.Error("missing profile subobjects")
					}
					data = row{"name": "servers", "entries": []any{row{"id": 7, "action": "block", "rule": []any{101}}}}
				case strings.HasPrefix(p.URL, objects+"firewall/"):
				default:
					t.Errorf("unexpected manager path %s", p.URL)
				}
			}
			result := row{"url": p.URL, "status": row{"code": 0}, "data": data}
			if strings.HasPrefix(p.Data.Resource, testPaths+"?") {
				// This flag is outside the data kept by the proxy decoder.
				result["has_more"] = true
			}
			results = append(results, result)
		}
		json.NewEncoder(w).Encode(row{"result": results})
	}))
	defer server.Close()
	c, err := fortinet.NewFortiManager(config.ProfileConfig{Name: "fmg", Product: config.ProductFortiManager, URL: server.URL, AllowInsecureHTTP: true, APIKey: "test", ADOMs: []string{forwardingADOM}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	app.managers["fmg"] = c
	policy, err := app.GetPolicyInspection(t.Context(), PolicyInspectionQuery{Device: "fgt", VDOM: "root", Package: "pkg", Table: "policy", PolicyID: 4})
	if err != nil || policy.(row)["partial"] != false || policy.(row)["configured_engines"].(map[string]inspectionEngine)["ips/sensor"].Actions[0].Action != "block" {
		t.Fatal(policy, err)
	}
	local, err := app.InvestigateLocal(t.Context(), InvestigateInput{Device: "fgt", VDOM: "root", SourceIP: "10.0.0.42", DestinationIP: "10.0.0.1", SourceInterface: "lan", Protocol: "icmp", ICMPType: new(8), ICMPCode: new(0)})
	if err != nil || local.(row)["partial"] != false || len(local.(row)["local_in_candidates"].([]localRule)) != 1 || !slices.Equal(local.(row)["allowaccess"].([]string), []string{"ping", "https"}) {
		t.Fatal(local, err)
	}
	page, err := app.InventoryExceptions(t.Context(), InventoryQuery{Profile: "fmg", ADOM: forwardingADOM, View: "exceptions", Checks: []string{"certificates"}}, 0)
	if err != nil || page.PageCounts["certificate_expired"] != 1 {
		t.Fatal(page, err)
	}
	routes := learnedResult(t, app, learnedQuery())
	paths := routes["bgp_paths"].([]bgpPath)
	if len(paths) != 1 || paths[0].PeerState != "Established" || paths[0].ActiveNextHopMatch == nil || !*paths[0].ActiveNextHopMatch || routes["selection"] != "unknown" || routes["source_status"].(map[string]string)["bgp_paths"] != "partial" || routes["partial"] != true {
		t.Fatalf("lost path or outer continuation: %v", routes)
	}
	checkProjection(t, []any{policy, local, page})
}

func TestAdministratorIncompleteAnalyzerEnvelope(t *testing.T) {
	for _, partial := range []string{"device", "logstats"} {
		t.Run(partial, func(t *testing.T) {
			app, _, _ := adminFlowFixture(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Method string
					Params []struct{ URL string }
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Method != "get" || len(request.Params) != 1 {
					t.Error("expected one GET")
					return
				}
				path := request.Params[0].URL
				data := map[string]any{"devname": "branch-log", "sn": "FGT123"}
				switch path {
				case "/dvmdb/adom/test-adom-analyzer/device":
				case "/logview/adom/test-adom-analyzer/logstats":
					data["lastlog"] = time.Now().Add(-4 * time.Hour).Unix()
				default:
					t.Errorf("unexpected analyzer read %s", path)
				}
				json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"url": path, "status": map[string]any{"code": 0}, "has_more": strings.HasSuffix(path, partial), "data": []any{data}}}})
			}))
			defer server.Close()
			c, err := fortinet.NewFortiAnalyzer(config.ProfileConfig{Name: "faz", Product: config.ProductFortiAnalyzer, URL: server.URL, AllowInsecureHTTP: true, APIKey: "test", ADOMs: []string{"test-adom-analyzer"}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			app.analyzers["faz"] = c
			page, err := app.InventoryExceptions(t.Context(), InventoryQuery{Profile: "fmg", ADOM: forwardingADOM, View: "exceptions", Checks: []string{"logging"}, LogProfile: "faz", LogADOM: "test-adom-analyzer"}, 0)
			if err != nil || !page.Partial || page.PageCounts["logging_gap"] > 0 || !slices.Contains(page.Exceptions[0].Unavailable, "logging") {
				t.Fatal(page, err)
			}
		})
	}
}
