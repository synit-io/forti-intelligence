package fortinet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
)

// Test the production client, including username/password login and session
// credentials in JSON bodies. Dropping Authorization alone cannot protect them
// when a 307/308 redirect replays a POST to another origin.
func TestRPCRejectsCredentialRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, sameOrigin := range []bool{false, true} {
			for _, authentication := range []string{"login", "session", "api_key"} {
				name := fmt.Sprintf("status_%d/same_origin_%t/%s", status, sameOrigin, authentication)
				t.Run(name, func(t *testing.T) {
					var sourceRequests, targetRequests atomic.Int64
					var bodyReplayed atomic.Bool
					const credential = "synthetic-test-credential"
					acceptRedirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						targetRequests.Add(1)
						body, _ := io.ReadAll(r.Body)
						bodyReplayed.Store(strings.Contains(string(body), credential))
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"session":"synthetic-returned-session","result":[{"status":{"code":0},"data":{"ok":true}}]}`)
					})
					target := httptest.NewTLSServer(acceptRedirect)
					defer target.Close()
					source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/redirect-target" {
							acceptRedirect.ServeHTTP(w, r)
							return
						}
						sourceRequests.Add(1)
						if r.Method != http.MethodPost || r.URL.Path != "/jsonrpc" {
							t.Errorf("original request = %s %s, want POST /jsonrpc", r.Method, r.URL.Path)
						}
						var request struct {
							Session string `json:"session"`
							Params  []struct {
								URL  string `json:"url"`
								Data struct {
									Password string `json:"passwd"`
								} `json:"data"`
							} `json:"params"`
						}
						if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
							t.Errorf("decode original request: %v", err)
						}
						switch authentication {
						case "login":
							if len(request.Params) != 1 || request.Params[0].URL != "/sys/login/user" || request.Params[0].Data.Password != credential {
								t.Error("original login does not carry the expected dummy password")
							}
						case "session":
							if request.Session != credential {
								t.Error("original request does not carry the expected dummy session")
							}
						case "api_key":
							if r.Header.Get("Authorization") != "Bearer "+credential {
								t.Error("original request does not carry the expected dummy API key")
							}
						}
						location := target.URL + "/redirect-target"
						if sameOrigin {
							location = "/redirect-target"
						}
						w.Header().Set("Location", location)
						w.WriteHeader(status)
					}))
					defer source.Close()
					profile := config.ProfileConfig{
						Name: "redirect-test", Product: config.ProductFortiManager,
						URL: source.URL, Username: "synthetic-user", Password: credential,
						InsecureSkipVerify: true, // local httptest TLS endpoints only
					}
					if authentication == "api_key" {
						profile.APIKey = credential
					}
					client, err := NewFortiManager(profile)
					if err != nil {
						t.Fatal(err)
					}
					defer client.rpc.httpClient.CloseIdleConnections()
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()
					if authentication == "login" {
						err = client.rpc.ensureSession(ctx)
					} else {
						session := ""
						if authentication == "session" {
							session = credential
						}
						_, err = client.rpc.post(ctx, "get", []map[string]any{{"url": "/sys/status"}}, session)
					}
					if got := targetRequests.Load(); got != 0 {
						t.Fatalf("redirect target received %d request(s); credential body replayed=%t", got, bodyReplayed.Load())
					}
					if got := sourceRequests.Load(); got != 1 {
						t.Fatalf("original endpoint received %d requests, want one", got)
					}
					if err == nil {
						t.Fatal("redirect accepted, want an HTTP error")
					}
					if info := DescribeError(err); info.HTTPStatus != status || info.Retryable {
						t.Fatalf("redirect error = %#v, want non-retryable HTTP %d", info, status)
					}
				})
			}
		}
	}
}
