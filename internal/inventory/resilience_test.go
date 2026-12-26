package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestInterfaceRetryBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		zones  bool
	}{
		{"unavailable", 503, false}, {"rate limited", 429, false}, {"zone envelope", 503, true}, {"partial zone", 0, true},
		{"mixed failures", 429, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var interfaces, root, blue atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct{ Params []struct{ URL string } }
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					return
				}
				var results []any
				for _, p := range request.Params {
					item := map[string]any{"url": p.URL, "status": map[string]any{"code": 0}, "data": []any{}}
					switch {
					case strings.HasSuffix(p.URL, "/device"):
						item["data"] = []any{map[string]any{"name": "edge", "sn": "unit-a"}}
					case strings.HasSuffix(p.URL, "/system/interface"):
						interfaces.Add(1)
						if !tc.zones {
							w.WriteHeader(tc.status)
							return
						}
						item["data"] = []any{map[string]any{"name": "lan", "vdom": "root"}, map[string]any{"name": "wan", "vdom": "blue"}}
					case strings.HasSuffix(p.URL, "/root/system/zone"):
						root.Add(1)
					case strings.HasSuffix(p.URL, "/blue/system/zone"):
						attempt := blue.Add(1)
						if tc.name == "mixed failures" && attempt == 1 {
							item["status"] = map[string]any{"code": -1, "message": "temporarily busy"}
							break
						}
						if tc.status != 0 {
							w.WriteHeader(tc.status)
							return
						}
						item["status"] = map[string]any{"code": -1, "message": "temporarily busy"}
					default:
						t.Errorf("unexpected path %s", p.URL)
					}
					results = append(results, item)
				}
				json.NewEncoder(w).Encode(map[string]any{"result": results})
			}))
			defer server.Close()
			client, err := fortinet.NewFortiManager(config.ProfileConfig{Name: "fmg", URL: server.URL, Product: config.ProductFortiManager, APIKey: "test", AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			results, _ := refreshInterfaceBatch(t.Context(), make(chan struct{}, 1), make(chan struct{}, 1), client, "test-adom-one", []string{"edge"})
			row := results["edge"]
			failure := row.InterfaceError
			if tc.zones {
				failure = row.ZoneError
			}
			if got := refreshErrorFrom("fmg", "test-adom-one", "edge", "", "read", failure, 1); got.Attempts != 3 {
				t.Errorf("reported attempts=%d", got.Attempts)
			}
			if !tc.zones {
				if interfaces.Load() != 3 || fortinet.DescribeError(row.InterfaceError).HTTPStatus != tc.status {
					t.Errorf("interfaces=%d error=%v", interfaces.Load(), row.InterfaceError)
				}
			} else if interfaces.Load() != 1 || blue.Load() != 3 || tc.status != 503 && root.Load() != 1 || row.ZoneError == nil || len(row.Interfaces) != 2 || tc.status != 503 && len(row.FailedZoneVDOMs) != 1 {
				t.Errorf("interfaces=%d root=%d blue=%d failed=%v err=%v", interfaces.Load(), root.Load(), blue.Load(), row.FailedZoneVDOMs, row.ZoneError)
			}
		})
	}
}

type outageManager struct {
	batchRefreshManager
	deviceErr, routeErr error
}

func (m *outageManager) ListDevices(ctx context.Context, adom string) ([]fortinet.Device, error) {
	if m.deviceErr != nil {
		return nil, m.deviceErr
	}
	return m.batchRefreshManager.ListDevices(ctx, adom)
}
func (m *outageManager) ListRoutesBatch(_ context.Context, _ string, _ []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	if m.routeErr != nil {
		return map[string]fortinet.RouteBatchResult{"edge": {Err: m.routeErr, PolicyOK: true, SDWANOK: true}}, nil
	}
	return map[string]fortinet.RouteBatchResult{"edge": {Routes: []fortinet.Route{{Destination: "192.0.2.0/24"}}}}, nil
}

func TestOfflineStateSurvivesDiscoveryFailure(t *testing.T) {
	m := &outageManager{devices: []fortinet.Device{{Name: "edge", Serial: "unit-a", ConnectionStatus: "down"}}}
	store := NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
	first := store.Refresh(t.Context())
	if len(first.UnavailableDevices) != 1 {
		t.Fatal("missing initial outage")
	}
	for _, failure := range []*error{&m.adomErr, &m.deviceErr} {
		*failure = errors.New("discovery failed")
		next := store.Refresh(t.Context())
		*failure = nil
		if len(next.UnavailableDevices) != 1 || next.Profiles[0].UnavailableDevices != 1 || !next.Profiles[0].Stale {
			t.Errorf("lost previous outage: %+v", next.Profiles)
			continue
		}
		got, old := next.UnavailableDevices[0], first.UnavailableDevices[0]
		if !got.Stale || got.DataAsOf != old.DataAsOf || old.StatusAsOf.IsZero() || got.StatusAsOf != old.StatusAsOf {
			t.Error("retained notice appears current")
		}
	}
	m.devices[0].ConnectionStatus = "up"
	m.routeErr = errors.New("static routes missing")
	recovered := store.Refresh(t.Context())
	if len(recovered.UnavailableDevices) != 0 || recovered.Profiles[0].UnavailableDevices != 0 {
		t.Error("confirmed reconnect did not clear notice")
	}
	d, old := recovered.Devices[0], first.Devices[0]
	if !d.DataAsOf.After(old.DataAsOf) || d.RoutesAsOf.IsZero() || d.RoutesAsOf != old.RoutesAsOf || len(d.Routes) != 1 || !d.PolicyRoutesAsOf.After(old.PolicyRoutesAsOf) || !d.SDWANAsOf.After(old.SDWANAsOf) || !strings.Contains(d.DataError, "list_routes") {
		t.Error("refresh relabeled the retained table or lost fresh evidence")
	}
}

func TestRefreshHookPriority(t *testing.T) {
	store := NewStore(nil, 0, 1)
	called := false
	store.SetAfterRefresh(func(ctx context.Context, _ Snapshot) {
		called = true
		if !fortinet.IsBackground(ctx) {
			t.Error("prefetch got interactive priority")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("hook lost refresh deadline")
		}
	})
	store.backgroundRefresh(t.Context())
	if !called {
		t.Fatal("missing prefetch hook")
	}
}
