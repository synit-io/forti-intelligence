package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Exercise the packaged CLI path with synthetic FortiManager batch results,
// a FortiGate proxy envelope and a synchronous FortiAnalyzer Log View page.
func TestDeploymentApplianceFormats(t *testing.T) {
	t.Parallel()
	appliance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any
			Params []struct {
				URL   string
				Limit int
				Data  struct {
					Action, Resource string
					Target           []string
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var results []any
		for _, p := range request.Params {
			data := `[]`
			switch {
			case p.URL == "/dvmdb/adom/test-adom-manager/device":
				data = `[{"name":"test-edge","sn":"TEST001","platform_str":"FortiGate","conn_status":"up","vdom":[{"name":"root"}]}]`
			case p.URL == "/pm/pkg/adom/test-adom-manager":
				data = `[{"name":"test-package","oid":11,"scope member":[{"name":"test-edge","vdom":"root"}]}]`
			case strings.HasSuffix(p.URL, "/global/system/interface"):
				data = `[{"name":"wan","vdom":"root","ip":["192.0.2.1","255.255.255.0"]}]`
			case strings.HasSuffix(p.URL, "/router/static"):
				data = `[{"seq-num":1,"dst":["203.0.113.0","255.255.255.0"],"gateway":"192.0.2.2","device":["wan"]}]`
			case strings.HasSuffix(p.URL, "/firewall/policy"):
				data = `[{"policyid":42,"name":"test-allow","srcaddr":["all"],"dstaddr":["all"],"action":"accept","service":["HTTPS"]}]`
			case p.URL == "/sys/proxy/json":
				if p.Data.Action != "get" || len(p.Data.Target) != 1 || p.Data.Target[0] != "adom/test-adom-manager/device/test-edge" {
					t.Error("expected a single-device proxy GET")
				}
				if p.Data.Resource == "/api/v2/monitor/system/interface" {
					data = `[{"target":"test-edge","response":{"results":[{"name":"test-live-interface"}]}}]`
					break
				}
				var rows string
				switch p.Data.Resource {
				case "/api/v2/monitor/router/bgp/neighbors6?vdom=root":
					rows = `[{"neighbor_ip":"2001:db8::1","state":"Established"}]`
				case "/api/v2/monitor/router/bgp/paths6?vdom=root&vrf=7":
					rows = `[{"nlri_prefix":"2001:db8:30::","nlri_prefix_len":48,"learned_from":"2001:db8::1","next_hop":"fe80::2","is_best":true}]`
				case "/api/v2/monitor/router/ipv6?ip_mask=2001%3Adb8%3A30%3A%3A%2F48&vdom=root":
					rows = `[{"ip_mask":"2001:db8:30::/48","gateway":"fe80::2","type":"bgp","interface":"wan"}]`
				default:
					t.Errorf("unexpected proxy resource %q", p.Data.Resource)
					rows = "[]"
				}
				data = fmt.Sprintf(`[{"target":"test-edge","response":{"vdom":"root","vrf":7,"results":%s}}]`, rows)
			case p.URL == "/dvmdb/adom/test-adom-logs/device":
				data = `[{"devname":"test-logged","sn":"TEST001"}]`
			case p.URL == "/logview/adom/test-adom-logs/logsearch":
				if p.Limit != 2 {
					t.Errorf("unexpected log limit %d", p.Limit)
				}
				data = `[{"id":7,"devname":"test-logged","srcip":"198.51.100.10","action":"accept"}]`
			}
			results = append(results, map[string]any{"url": p.URL, "status": map[string]any{"code": 0}, "data": json.RawMessage(data)})
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"id": request.ID, "result": results}); err != nil {
			t.Error(err)
		}
	}))
	defer appliance.Close()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	contents := fmt.Sprintf(`profiles:
 - {name: fmg, product: fortimanager, url: '%[1]s', allow_insecure_http: true, api_key: test, adoms: [test-adom-manager]}
 - {name: faz, product: fortianalyzer, url: '%[1]s', allow_insecure_http: true, api_key: test, adoms: [test-adom-logs]}
 - {name: multi, product: fortianalyzer, url: '%[1]s', allow_insecure_http: true, api_key: test, adoms: [test-adom-one, test-adom-two]}
`, appliance.URL)
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "acceptance", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cliCommand("--config", configPath)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	call := func(name string, args map[string]any) string {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if res.IsError {
			t.Fatalf("%s: %s", name, text)
		}
		return text
	}
	for !strings.Contains(call("inventory_status", map[string]any{}), "test-edge") {
		select {
		case <-ctx.Done():
			t.Fatal("inventory not ready")
		case <-time.After(25 * time.Millisecond):
		}
	}
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"resolve_route", map[string]any{"device": "test-edge", "ip": "203.0.113.1"}, "192.0.2.2"},
		{"list_firewall_policies", map[string]any{"device": "test-edge", "policy_id": 42}, "test-allow"},
		{"get_fortigate_settings", map[string]any{"device": "test-edge", "resource": "interfaces"}, "test-live-interface"},
		{"map_analyzer_device", map[string]any{"device": "test-edge"}, "test-logged"},
		{"search_fortianalyzer_logs", map[string]any{"device": "test-logged", "limit": 2}, "198.51.100.10"},
	} {
		if result := call(tc.name, tc.args); !strings.Contains(result, tc.want) {
			t.Errorf("%s missing %s: %.650s", tc.name, tc.want, result)
		}
	}

	// Only the surrounding table reports VRF 7. The CLI must preserve that
	// scope through JSON-RPC decoding and match the link-local gateway.
	route := call("get_routing_neighbors", map[string]any{
		"device": "test-edge", "prefix": "2001:db8:30::/48", "peer": "2001:db8::1", "vrf": 7,
	})
	for _, want := range []string{`"family":"ipv6"`, `"selection":"selected"`, `"peer_state":"Established"`, `"active_next_hop_match":true`, `"advertised":null`, `"partial":false`} {
		if !strings.Contains(route, want) {
			t.Errorf("missing %s from %s", want, route)
		}
	}

	for _, name := range []string{"count_fortianalyzer_logs", "search_fortianalyzer_logs", "get_log_receipt"} {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"profile": "multi"}})
		if err != nil || !result.IsError {
			t.Fatalf("%s: expected ADOM error, got %v %v", name, result, err)
		}
		message := result.Content[0].(*mcp.TextContent).Text
		if !strings.Contains(message, "adom") || strings.Contains(message, "analyzer_adom") {
			t.Errorf("%s: incorrect hint %s", name, message)
		}
	}
	denied, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_fortianalyzer_data", Arguments: map[string]any{"profile": "faz", "resource": "/dvmdb/adom/test-adom-outside/device"}})
	if err != nil || !denied.IsError {
		t.Errorf("out-of-scope read: %v %v", denied, err)
	}
}
