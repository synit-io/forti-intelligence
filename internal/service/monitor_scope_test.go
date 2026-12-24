package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestMonitorValidatesProxyScopeBeforeCache(t *testing.T) {
	for _, problem := range []string{"target", "envelope", "row", "serial", "adom", "device"} {
		t.Run(problem, func(t *testing.T) {
			var ipsec, ssl atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Params []struct{ Data struct{ Resource string } }
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					return
				}
				resource, err := url.Parse(request.Params[0].Data.Resource)
				if err != nil || resource.Query().Get("vdom") != "root" {
					t.Error("missing root VDOM")
				}
				rows := []any{map[string]any{"name": "verified", "user": "test-user", "vdom": "root"}}
				answer := map[string]any{"vdom": "root", "results": rows}
				wrapper := map[string]any{"response": answer, "target": "adom/test-adom-branch/device/fgt"}
				if strings.HasSuffix(resource.Path, "/ipsec") {
					if ipsec.Add(1) == 1 {
						switch problem {
						case "target":
							wrapper["target"] = "adom/test-adom-branch/device/other"
						case "envelope":
							answer["vdom"] = "orange"
						case "row":
							answer["results"] = append(rows, map[string]any{"name": "wrong", "vdom": "orange"})
						case "serial":
							answer["serial"] = "wrong"
						case "adom":
							wrapper["adom"] = "test-adom-other"
						case "device":
							answer["device"] = "other"
						}
					}
				} else {
					ssl.Add(1)
				}
				json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"data": []any{wrapper}}}})
			}))
			defer server.Close()
			app, base := toolFixture(t)
			base.devices["test-adom-branch"][0].Serial = "FGT123"
			app.store.Refresh(t.Context())
			client, err := fortinet.NewFortiManager(config.ProfileConfig{Name: "fmg", Product: config.ProductFortiManager, URL: server.URL, AllowInsecureHTTP: true, APIKey: "test"})
			if err != nil {
				t.Fatal(err)
			}
			app.managers["fmg"] = client
			var first time.Time
			for i := range 3 {
				result, err := app.GetVPNStatus(t.Context(), DeviceScope{Device: "fgt"})
				if err != nil {
					t.Fatal(err)
				}
				out := result.(map[string]any)
				if out["profile"] != "fmg" || out["adom"] != "test-adom-branch" || out["device"] != "fgt" || out["vdom"] != "root" || out["partial"] != (i == 0) {
					t.Fatalf("bad scope/partial %v", out)
				}
				reads := out["read_at"].(map[string]time.Time)
				if i == 0 {
					first = reads["ssl_vpn"]
				}
				if first.IsZero() || !first.Equal(reads["ssl_vpn"]) {
					t.Error("cached source age changed")
				}
				if i == 0 && (len(out["errors"].([]any)) != 1 || len(out["ipsec_tunnels"].([]map[string]any)) != 0) {
					t.Fatal("unverified rows surfaced")
				}
				if i > 0 && len(out["ipsec_tunnels"].([]map[string]any)) != 1 {
					t.Fatal("missing verified tunnel")
				}
			}
			if ipsec.Load() != 2 || ssl.Load() != 1 {
				t.Errorf("unexpected cache hits %d %d", ipsec.Load(), ssl.Load())
			}
		})
	}
}

func TestFocusedMonitorsIsolateConflictingRows(t *testing.T) {
	app, m, _ := deskFixture(t)
	m.proxyOverride = func(string) (any, error) {
		return []any{map[string]any{"vdom": "orange", "ip": "192.0.2.1", "policyid": 45, "neighbor_ip": "hidden-row", "name": "hidden-row"}}, nil
	}
	scope := DeviceScope{Device: "fgt"}
	check := func(value any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		result := value.(map[string]any)
		if result["partial"] != true || result["vdom"] != "root" || result["profile"] != "fmg" || strings.Contains(fmt.Sprint(value), "hidden-row") {
			t.Errorf("scope leaked %v", value)
		}
	}
	check(app.GetRoutingNeighbors(t.Context(), scope))
	check(app.GetPolicyUsage(t.Context(), PolicyUsageQuery{DeviceScope: scope}))
	check(app.ResolveAddressIdentity(t.Context(), AddressIdentityQuery{DeviceScope: scope, IP: "192.0.2.1"}))
	ha, err := app.GetHAStatus(t.Context(), scope)
	if err != nil || ha.(map[string]any)["scope"] != "device" {
		t.Errorf("missing global scope: %v %v", ha, err)
	}
}
