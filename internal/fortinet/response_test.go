package fortinet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/config"
)

func TestApplianceDiagnosticBoundary(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{400, "body-marker"},
		{200, `{"result":[{"data":[{"target":"test-device","response":{"http_status":400,"detail":"body-marker"},"status":{"code":0}}]}]}`},
		{200, `{"error":{"code":-10,"message":"invalid parameter body-marker"}}`},
		{200, `{"result":[{"url":"/body-marker","status":{"code":-10,"message":"body-marker"}}]}`},
		{200, `{"result":[{"data":[{"target":"test-device","response":{"http_status":400,"detail":"body-marker"},"status":{"code":-6,"message":"Invalid url body-marker"}}]}]}`},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); fmt.Fprint(w, tc.body) }))
		client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ProxyGet(context.Background(), "test-adom-one", "test-device", "root", "/api/v2/monitor/firewall/session?source=query-marker")
		server.Close()
		info := DescribeError(err)
		raw, _ := json.Marshal(info)
		if err == nil || strings.Contains(fmt.Sprint(err)+string(raw), "marker") || info.Operation != "exec" || info.Resource != "/sys/proxy/json" || info.Hint == "" || (info.HTTPStatus == 0 && info.Code == 0 && info.FortiGateStatus == 0) {
			t.Errorf("unsafe or incomplete diagnostic: %v %s", err, raw)
		}
	}
}

func TestProxyStatusIgnoresMonitorRecords(t *testing.T) {
	result := map[string]any{"target": "edge", "response": map[string]any{
		"http_status": 200, "results": []any{map[string]any{"http_status": 503}},
	}}
	if err := statusError(result, true); err != nil {
		t.Fatalf("treated an observed status as a failed proxy request: %v", err)
	}
}

func TestRepeatedHTTPForbiddenDoesNotInventManagerCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err = client.ListDevices(t.Context(), "test-adom-one")
	info := DescribeError(err)
	if info.Kind != ErrorKindPermission || info.HTTPStatus != http.StatusForbidden || info.Code != 0 || strings.Contains(err.Error(), "-11") {
		t.Fatalf("unexpected permission diagnostic: %v", err)
	}
}

func TestDeviceDatabaseHTTPForbiddenKeepsCauseOpen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, param := decodeRPC(t, r)
		switch param["url"] {
		case "/dvmdb/adom/test-adom-one/device":
			fmt.Fprint(w, `{"result":[{"data":[{"name":"edge"},{"name":"branch"}]}]}`)
		case "/pm/config/device/branch/global/system/interface":
			fmt.Fprint(w, `{"result":[{"data":[{"name":"lan","vdom":"root"}]}]}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, interfaceErr := client.ListInterfaces(t.Context(), "test-adom-one", "edge")
	_, zoneErr := client.ListInterfaces(t.Context(), "test-adom-one", "branch")
	routes, err := client.ListRoutesBatch(t.Context(), "test-adom-one", []RouteTarget{{Device: "edge", VDOM: "root"}})
	if err != nil {
		t.Fatal(err)
	}
	for path, readErr := range map[string]error{"/system/interface": interfaceErr, "/system/zone": zoneErr, "/router/static": routes["edge"].Err} {
		info := DescribeError(readErr)
		if info.Kind != ErrorKindPermission || info.HTTPStatus != http.StatusForbidden || info.Code != 0 || !strings.HasSuffix(info.Resource, path) ||
			!strings.Contains(info.Hint, "Device Manager") || strings.Contains(info.Hint, "-11") || strings.Contains(info.Hint, "lacks read permission") {
			t.Errorf("%s unexpected permission diagnostic: %+v", path, info)
		}
	}
}

func TestMissingGroupMemberDataIsUnknown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Params []struct{ URL string } }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var results []any
		for _, p := range request.Params {
			item := map[string]any{"url": p.URL, "status": map[string]any{"code": 0}}
			switch {
			case strings.HasSuffix(p.URL, "/group"):
				item["data"] = []any{map[string]any{"name": "unknown"}, map[string]any{"name": "empty"}, map[string]any{"name": "branches"}}
			case strings.Contains(p.URL, "/empty/"):
				item["data"] = []any{}
			case strings.Contains(p.URL, "/branches/"):
				item["data"] = []any{"edge", map[string]any{"name": "core", "vdom": "root"}}
			}
			results = append(results, item)
		}
		json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	groups, err := client.ListDeviceGroups(t.Context(), "test-adom-one")
	if err != nil || len(groups) != 3 || groups[0].MemberError == "" || groups[1].MemberError != "" || len(groups[2].Members) != 2 {
		t.Fatalf("missing and empty member tables were not distinguished: %+v, %v", groups, err)
	}
}

func TestManagerInventoryRequiresReadableCollection(t *testing.T) {
	for _, body := range []string{`{}`, `{"result":null}`, `{"result":[{"url":"/dvmdb/adom/test-adom-other/device","data":[{"name":"edge"}]}]}`, `{"result":{}}`, `{"result":[{"status":{"code":0}}]}`, `{"result":[{"data":null}]}`, `{"result":[{"data":[{}]}]}`, `{"result":[{"data":[12]}]}`, `{"result":[{"data":[{"name":"test-device"},null]}]}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
		if err != nil {
			t.Fatal(err)
		}
		_, devicesErr := client.ListDevices(t.Context(), "test-adom-one")
		_, adomsErr := client.ListADOMs(t.Context())
		server.Close()
		for _, err := range []error{devicesErr, adomsErr} {
			if DescribeError(err).Kind != ErrorKindResponse {
				t.Errorf("accepted %s: %v", body, err)
			}
		}
	}
}

func TestTableResponseShapes(t *testing.T) {
	const resource = "/pm/config/device/edge/vdom/root/router/static"
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`null`, false}, {`{"status":{"code":0}}`, false}, {`{"data":null}`, false}, {`{"data":[null]}`, false},
		{`{"data":[]}`, true}, {`[]`, true}, {`[{"data":[{"seq-num":1}]}]`, true},
	} {
		var item any
		if err := json.Unmarshal([]byte(tc.body), &item); err != nil {
			t.Fatal(err)
		}
		if err := validateTableData(item, resource); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}

func TestScopedInterfaceSelectionIsAtomic(t *testing.T) {
	var mu sync.Mutex
	current := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, param := decodeRPC(t, r)
		resource := param["url"].(string)
		mu.Lock()
		defer mu.Unlock()
		var rows []any
		switch {
		case strings.HasPrefix(resource, "/dvmdb/adom/"):
			current = strings.Split(resource, "/")[3]
			rows = []any{map[string]any{"name": "edge"}}
		case strings.HasSuffix(resource, "/interface"):
			rows = []any{map[string]any{"name": current, "vdom": "root"}}
		case strings.HasSuffix(resource, "/zone"):
			rows = []any{map[string]any{"name": current + "-zone", "interface": []string{current}}}
		default:
			t.Error("unexpected resource")
		}
		json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"url": resource, "data": rows}}})
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			adom := fmt.Sprintf("test-adom-%d", i%2)
			interfaces, err := ReadScopedInterfaces(t.Context(), client, adom, "edge")
			if err != nil || len(interfaces) != 1 || interfaces[0].Name != adom || interfaces[0].Zone != adom+"-zone" {
				t.Errorf("interleaved scope: %s %v %v", adom, interfaces, err)
			}
		})
	}
	wg.Wait()
}

func TestUnpagedCollectionsRejectIncompleteResults(t *testing.T) {
	const policy = "/pm/config/adom/test-adom-one/pkg/branch/firewall/policy"
	for _, body := range []string{
		`{"has_more":true,"data":[]}`,
		`{"data":{"limit_reached":1,"results":[{"policyid":2}]}}`,
		`{"truncated":"true","data":[{"policyid":3}]}`,
		`{"data":[{"policyid":4},{"action":"accept"}]}`,
		`{"data":[{"policyid":-5}]}`,
		`{"data":[{"policyid":1.5}]}`,
		`{"data":[{"policyid":1},{"policyid":1}]}`,
	} {
		var item any
		if err := json.Unmarshal([]byte(body), &item); err != nil {
			t.Fatal(err)
		}
		if err := validateTableData(item, policy); err == nil || DescribeError(err).Kind != ErrorKindResponse {
			t.Errorf("accepted incomplete policy collection %s: %v", body, err)
		}
	}
	for _, rows := range []any{[]any{}, []any{map[string]any{"policyid": 7}, map[string]any{"policyid": "9"}}} {
		if err := validateTableData(map[string]any{"data": rows, "has_more": false}, policy); err != nil {
			t.Fatal(err)
		}
	}
	partial := map[string]any{"truncated": true, "data": []any{}}
	for _, err := range []error{
		validateNamedCollection(partial, "/dvmdb/adom", "name"),
		validateTableData(partial, "/pm/config/device/edge/vdom/root/router/static"),
		validateTableData(map[string]any{"data": []any{map[string]any{"subnet": "10.0.0.0/8"}}}, "/pm/config/adom/test-adom-one/obj/firewall/address"),
	} {
		if err == nil {
			t.Error("unreadable inventory, route or object collection appeared complete")
		}
	}
}

func TestScopedRouteSelectionIsAtomic(t *testing.T) {
	var mu sync.Mutex
	current := "wrong"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Params []struct{ URL string } }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var result []any
		for _, p := range req.Params {
			data := []any{}
			switch {
			case strings.HasPrefix(p.URL, "/dvmdb/adom/"):
				current = strings.Split(p.URL, "/")[3]
				data = []any{map[string]any{"name": "edge"}}
			case strings.Contains(p.URL, "/missing/"):
				t.Error("requested a route from a nonmember")
			case strings.HasSuffix(p.URL, "/router/static"):
				data = []any{map[string]any{"seq-num": 1, "dst": "0.0.0.0 0.0.0.0", "device": current}}
			}
			result = append(result, map[string]any{"url": p.URL, "data": data})
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("manager", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			adom := fmt.Sprintf("test-adom-%d", i%2)
			results, err := client.ListRoutesBatch(t.Context(), adom, []RouteTarget{{Device: "edge", VDOM: "root"}, {Device: "missing", VDOM: "root"}})
			edge := results["edge"]
			if err != nil || edge.Err != nil || len(edge.Routes) != 1 || edge.Routes[0].Interface != adom || results["missing"].Err == nil {
				t.Errorf("unverified routing table for %s: %+v %v", adom, results, err)
			}
		})
	}
	wg.Wait()
}

func TestPackageStatusRejectsUnreadableAndConflictingReplies(t *testing.T) {
	for _, raw := range []any{
		map[string]any{"url": "unused", "status": map[string]any{"code": 0}},
		[]any{map[string]any{"dev": "edge", "status": map[string]any{"code": 0}}},
		[]any{map[string]any{"dev": "edge", "device": "other", "pkg": "shared", "status": "installed"}},
		[]any{map[string]any{"dev": "edge", "vdom": "root", "pkg": "shared", "status": "installed"}, map[string]any{"dev": "edge", "vdom": "root", "pkg": "other", "status": "modified"}},
	} {
		if status, ok := parsePackageStatus(raw, "edge", "root"); ok {
			t.Errorf("unverified installation state: %+v", status)
		}
	}
	server, _ := multiplexServer(t, func(param map[string]any) map[string]any {
		return map[string]any{"status": map[string]any{"code": 0}, "url": param["url"]}
	})
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("fmg", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.PackageStatusBatchWithErrors(t.Context(), "test-adom-primary", []PackageMember{{Device: "edge", VDOM: "root"}})
	if err != nil || result.Errors["edge/root"] == nil || len(result.Statuses) != 0 {
		t.Fatalf("missing status must be retriable: %+v %v", result, err)
	}
}
