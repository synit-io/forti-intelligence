package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type identityManager struct {
	offlineReadManager
	failed bool
}

func (m *identityManager) ListRoutesBatch(context.Context, string, []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	return map[string]fortinet.RouteBatchResult{"edge": {Routes: []fortinet.Route{{Destination: "0.0.0.0/0"}}, PolicyRoutes: []fortinet.PolicyRoute{{}}, SDWAN: []fortinet.SDWANConfig{{}}}}, nil
}
func (m *identityManager) ListDeviceGroups(context.Context, string) ([]fortinet.DeviceGroup, error) {
	if m.failed {
		return nil, errors.New("group read failed")
	}
	return []fortinet.DeviceGroup{{Name: "branches", Members: []fortinet.PackageMember{{Device: "edge"}}}}, nil
}
func (m *identityManager) ListPolicyPackages(context.Context, string) ([]fortinet.PolicyPackage, error) {
	if m.failed {
		return nil, errors.New("package read failed")
	}
	return []fortinet.PolicyPackage{{Name: "policy", Members: []fortinet.PackageMember{{Device: "edge", VDOM: "root"}}}}, nil
}

func TestRetentionRequiresVerifiedIdentity(t *testing.T) {
	for _, tc := range []struct {
		before, after string
		keep          bool
	}{{"unit-a", "unit-b", false}, {"unit-a", "", false}, {"", "unit-b", false}, {"", "", false}, {"unit-a", "unit-a", true}} {
		t.Run(tc.before+"-to-"+tc.after, func(t *testing.T) {
			m := &identityManager{}
			m.devices = []fortinet.Device{{Name: "edge", Serial: tc.before}}
			store := NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
			first := store.Refresh(t.Context()).Devices[0]
			m.devices[0].Serial = tc.after
			m.failed = true
			m.failDevices = map[string]error{"edge": errors.New("read denied")}
			got := store.Refresh(t.Context()).Devices[0]
			for name, n := range map[string]int{"interfaces": len(got.Interfaces), "static": len(got.Routes), "policy routes": len(got.PolicyRoutes), "sdwan": len(got.SDWAN), "groups": len(got.Groups), "group scope": len(got.GroupScopes), "packages": len(got.Packages), "targets": len(got.PackageTargets)} {
				if (n > 0) != tc.keep {
					t.Errorf("%s count=%d, retain=%v", name, n, tc.keep)
				}
			}
			for _, pair := range [][2]time.Time{{first.DataAsOf, got.DataAsOf}, {first.RoutesAsOf, got.RoutesAsOf}, {first.PolicyRoutesAsOf, got.PolicyRoutesAsOf}, {first.SDWANAsOf, got.SDWANAsOf}} {
				if pair[0].IsZero() || pair[1].Equal(pair[0]) != tc.keep || pair[1].IsZero() == tc.keep {
					t.Error("wrong age for fallback data")
				}
			}
		})
	}
}

func TestMalformedDevicePageRetainsInventoryUntilValidEmpty(t *testing.T) {
	var phase atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Params []struct{ URL string } }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var results []any
		for _, p := range request.Params {
			item := map[string]any{"url": p.URL, "status": map[string]any{"code": 0}, "data": []any{}}
			switch p.URL {
			case "/dvmdb/adom/test-adom-one/device":
				switch phase.Load() {
				case 0:
					item["data"] = []any{map[string]any{"name": "edge", "sn": "unit-a"}}
				case 1:
					delete(item, "data")
				}
			case "/pm/config/device/edge/global/system/interface":
				item["data"] = []any{map[string]any{"name": "lan", "vdom": "root"}}
			}
			results = append(results, item)
		}
		json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer server.Close()
	client, err := fortinet.NewFortiManager(config.ProfileConfig{Name: "fmg", URL: server.URL, Product: config.ProductFortiManager, APIKey: "test", AllowInsecureHTTP: true, ADOMs: []string{"test-adom-one"}})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": client}, 0, 1)
	first := store.Refresh(t.Context())
	if len(first.Errors) != 0 || first.Profiles[0].LastSuccess.IsZero() || len(first.Devices) != 1 || first.Devices[0].DataAsOf.IsZero() {
		t.Fatal("missing initial inventory")
	}
	phase.Store(1)
	stale := store.Refresh(t.Context())
	if !stale.Profiles[0].Stale || len(stale.Devices) != 1 || !stale.Devices[0].DataAsOf.Equal(first.Devices[0].DataAsOf) || !stale.Profiles[0].LastSuccess.Equal(first.Profiles[0].LastSuccess) || len(stale.Errors) != 1 || stale.Errors[0].Kind != fortinet.ErrorKindResponse {
		t.Fatal("malformed response replaced last good device data")
	}
	phase.Store(2)
	empty := store.Refresh(t.Context())
	if len(empty.Devices) != 0 || empty.Profiles[0].Stale || len(empty.Errors) != 0 {
		t.Fatal("valid empty response did not remove prior device")
	}
}
