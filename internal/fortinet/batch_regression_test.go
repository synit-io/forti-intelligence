package fortinet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/config"
)

func TestReadBatchesBoundMultiVDOMFanout(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params []map[string]any `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		calls++
		if len(req.Params) > 8 {
			t.Errorf("unbounded batch: %d", len(req.Params))
		}
		var result []any
		for _, param := range req.Params {
			result = append(result, map[string]any{"url": param["url"], "status": map[string]any{"code": 0}})
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	defer server.Close()
	client, err := NewFortiManager(config.ProfileConfig{Name: "test", Product: config.ProductFortiManager, URL: server.URL, APIKey: "test", AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	var params []map[string]any
	for i := range 17 {
		params = append(params, map[string]any{"url": fmt.Sprintf("/vdom/%d/system/zone", i)})
	}
	items, err := client.callBatchWithSingleFallback(context.Background(), "", params)
	if err != nil || len(items) != 17 || calls != 3 {
		t.Fatalf("items=%d calls=%d err=%v", len(items), calls, err)
	}
}

func TestBatchMatchesResources(t *testing.T) {
	for _, mode := range []string{"reordered", "missing", "unexpected", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				urls := []string{"/b", "/a"}
				switch mode {
				case "missing":
					urls = []string{"/b"}
				case "unexpected":
					urls = []string{"/b", "/unknown"}
				case "duplicate":
					urls = []string{"/b", "/b"}
				}
				var result []any
				for _, url := range urls {
					result = append(result, map[string]any{"url": url, "status": map[string]any{"code": 0}})
				}
				json.NewEncoder(w).Encode(map[string]any{"result": result})
			}))
			defer server.Close()
			client, err := newRPCClient(config.ProfileConfig{Name: "test", URL: server.URL, APIKey: "test", AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			items, err := client.callBatch(context.Background(), "get", []map[string]any{{"url": "/a"}, {"url": "/b"}})
			if mode == "unexpected" || mode == "duplicate" {
				if err == nil {
					t.Fatal("ambiguous response accepted")
				}
				return
			}
			if err != nil || len(items) != 2 {
				t.Fatalf("items=%v err=%v", items, err)
			}
			if mode == "missing" {
				if info := DescribeError(items[0].Err); info.Kind != ErrorKindResponse || info.Resource != "/a" {
					t.Fatalf("missing item should retain its resource: %+v", info)
				}
			} else if items[0].Value.(map[string]any)["url"] != "/a" {
				t.Fatal("wrong resource assigned")
			}
			if items[1].Value.(map[string]any)["url"] != "/b" {
				t.Fatal("wrong resource assigned")
			}
		})
	}
}

func TestBatchRenewsExpiredItemSession(t *testing.T) {
	logins, reads := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "exec" {
			logins++
			json.NewEncoder(w).Encode(map[string]any{"session": "fresh", "result": []any{map[string]any{"status": map[string]any{"code": 0}}}})
			return
		}
		reads++
		code, message := 0, "OK"
		if reads == 1 {
			code, message = -11, "Invalid session"
		}
		json.NewEncoder(w).Encode(map[string]any{"result": []any{map[string]any{"url": "/a", "status": map[string]any{"code": code, "message": message}}}})
	}))
	defer server.Close()
	client, err := newRPCClient(config.ProfileConfig{Name: "test", URL: server.URL, Username: "test", Password: "test", AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	client.session = "expired"
	items, err := client.callBatch(context.Background(), "get", []map[string]any{{"url": "/a"}})
	if err != nil || len(items) != 1 || items[0].Err != nil || logins != 1 || reads != 2 {
		t.Fatalf("items=%v err=%v logins=%d reads=%d", items, err, logins, reads)
	}
}

func TestBatchSessionRenewalPreservesCompletedReads(t *testing.T) {
	for _, mode := range []string{"renewed", "login failed", "retry failed"} {
		t.Run(mode, func(t *testing.T) {
			var completed, expired, logins atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req, param := decodeRPC(t, r)
				if param["url"] == "/sys/login/user" {
					logins.Add(1)
					if mode == "login failed" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					fmt.Fprint(w, `{"session":"fresh"}`)
					return
				}
				var result []any
				for _, item := range req["params"].([]any) {
					resource := item.(map[string]any)["url"]
					row := map[string]any{"url": resource, "data": resource}
					switch resource {
					case "/sys/status":
						completed.Add(1)
					case "/dvmdb/adom":
						expired.Add(1)
						if req["session"] != "fresh" {
							row["status"] = map[string]any{"code": -11, "message": "Invalid session"}
						} else if mode == "retry failed" {
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
					}
					result = append(result, row)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
			}))
			defer server.Close()
			client, err := newRPCClient(config.ProfileConfig{Name: "test", URL: server.URL, Username: "test", Password: "test", AllowInsecureHTTP: true})
			if err != nil {
				t.Fatal(err)
			}
			client.setSession("expired")
			params := []map[string]any{{"url": "/sys/status"}, {"url": "/dvmdb/adom"}}
			items, err := client.callBatch(t.Context(), "get", params)
			if err != nil || len(items) != 2 || items[0].Err != nil || dataFromResult(items[0].Value) != "/sys/status" {
				t.Fatalf("completed read lost: items=%v err=%v", items, err)
			}
			wantReads := int32(2)
			if mode == "login failed" {
				wantReads = 1
			}
			if completed.Load() != 1 || logins.Load() != 1 || expired.Load() != wantReads {
				t.Errorf("completed reads=%d logins=%d expired reads=%d", completed.Load(), logins.Load(), expired.Load())
			}
			if mode == "renewed" {
				if items[1].Err != nil || dataFromResult(items[1].Value) != "/dvmdb/adom" {
					t.Errorf("renewed read: %+v", items[1])
				}
			} else if DescribeError(items[1].Err).HTTPStatus != http.StatusUnauthorized {
				t.Errorf("missing renewal error: %+v", items[1])
			}
		})
	}
}
