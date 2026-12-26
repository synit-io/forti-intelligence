package mcpserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func httpSession(t *testing.T, logger *slog.Logger) *mcp.ClientSession {
	t.Helper()
	cfg := config.Default()
	server := New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, logger)
	httpServer := httptest.NewServer(server.StreamableHTTPHandler())
	t.Cleanup(httpServer.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestStreamableHTTPNegotiatesMCP20260728AndListsTools(t *testing.T) {
	t.Parallel()
	session := httpSession(t, nil)
	if got := session.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("NegotiatedProtocolVersion = %q, want 2026-07-28", got)
	}
	instructions := session.InitializeResult().Instructions
	for _, guidance := range []string{"numbered path", "path.end", "every traced hop and destination", "return-path", "icmp_type and icmp_code"} {
		if !strings.Contains(instructions, guidance) {
			t.Errorf("advertised instructions omit %q", guidance)
		}
	}
	if strings.Contains(instructions, "internet-facing FortiGate in one call") {
		t.Fatal("advertised instructions assume the last managed device is the Internet edge")
	}
	tools, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]*mcp.Tool, len(tools.Tools))
	for _, tool := range tools.Tools {
		byName[tool.Name] = tool
	}
	if byName["lookup_web_filter"] != nil || byName["rate_url"] == nil || byName["check_web_filter"] == nil {
		t.Fatal("rate_url and check_web_filter must replace lookup_web_filter")
	}
	for name, fields := range map[string][]string{
		"resolve_route":          {"source_port", "vdom", "live"},
		"investigate_traffic":    {"source_port", "vdom", "icmp_type", "icmp_code"},
		"lookup_firewall_policy": {"destination_port", "icmp_type", "icmp_code"},
	} {
		tool := byName[name]
		if tool == nil {
			t.Fatalf("%s was not advertised", name)
		}
		if name != "lookup_firewall_policy" {
			for _, guidance := range []string{"path.end", "every supported hop", "return-path"} {
				if !strings.Contains(tool.Description, guidance) {
					t.Errorf("%s description omits %q", name, guidance)
				}
			}
		}
		encoded, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Required   []string
			Properties map[string]any
		}
		if err := json.Unmarshal(encoded, &schema); err != nil {
			t.Fatal(err)
		}
		for _, field := range fields {
			if _, exists := schema.Properties[field]; !exists {
				t.Errorf("%s schema omits %s", name, field)
			}
		}
		if name == "lookup_firewall_policy" {
			if !slices.Contains(schema.Required, "source_ip") || !slices.Contains(schema.Required, "destination_ip") || slices.Contains(schema.Required, "destination_port") {
				t.Errorf("lookup must require both addresses and allow ICMP without a port, got %v", schema.Required)
			}
		}
	}
}

func TestToolErrorsAreLoggedWithToolName(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError}))
	session := httpSession(t, logger)
	call, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "get_fortimanager_status",
		Arguments: map[string]any{"resource": "/sys/status"},
	})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if !call.IsError {
		t.Fatalf("CallTool() result = %#v, want tool error", call)
	}
	output := logs.String()
	if !strings.Contains(output, "MCP tool failed") || !strings.Contains(output, "tool=get_fortimanager_status") || !strings.Contains(output, "no FortiManager profile configured") {
		t.Fatalf("logs = %q, want tool and underlying error", output)
	}
}

func TestParseTimeRequiresExplicitTimezone(t *testing.T) {
	if _, err := service.ParseLogTime("2026-09-22T14:05:00"); err == nil {
		t.Fatal("service.ParseLogTime() accepted an unzoned timestamp")
	}
	parsed, err := service.ParseLogTime("2026-09-22T14:05:00+02:00")
	if err != nil || !parsed.Equal(time.Date(2026, 9, 22, 12, 5, 0, 0, time.UTC)) {
		t.Fatalf("service.ParseLogTime() = %v, %v; want RFC3339 timestamp", parsed, err)
	}
}

func TestStreamableHTTPOrigin(t *testing.T) {
	t.Parallel()
	handlers := make(map[bool]http.Handler)
	for _, proxy := range []bool{false, true} {
		cfg := config.Default()
		cfg.Server.HTTPBearerToken = "synthetic"
		cfg.Server.HTTPTrustedProxy = proxy
		handlers[proxy] = New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, nil).StreamableHTTPHandler()
	}
	for _, tc := range []struct {
		name             string
		origins          []string
		proxy, forwarded bool
		want             int
	}{
		{"native", nil, false, false, 401},
		{"same", []string{"http://localhost:8080"}, false, false, 401},
		{"foreign", []string{"http://other.invalid"}, false, false, 403},
		{"empty", []string{""}, false, false, 403},
		{"null", []string{"null"}, false, false, 403},
		{"scheme", []string{"https://localhost:8080"}, false, false, 403},
		{"path", []string{"http://localhost:8080/path"}, false, false, 403},
		{"duplicate", []string{"http://localhost:8080", "http://other.invalid"}, false, false, 403},
		{"proxy", []string{"https://mcp.invalid"}, true, true, 401},
		{"untrusted forwarding", []string{"https://mcp.invalid"}, false, true, 403},
		{"proxy mismatch", []string{"https://other.invalid"}, true, true, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := handlers[tc.proxy]
			for _, method := range []string{"GET", "POST"} {
				req := httptest.NewRequest(method, "http://localhost:8080/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				for _, origin := range tc.origins {
					req.Header.Add("Origin", origin)
				}
				if tc.forwarded {
					req.Header.Set("X-Forwarded-Proto", "https")
					req.Header.Set("X-Forwarded-Host", "mcp.invalid")
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if w.Code != tc.want {
					t.Errorf("%s status=%d want %d", method, w.Code, tc.want)
				}
				if method == "POST" || tc.name == "native" {
					scheme := "Bearer"
					if tc.name == "native" {
						scheme = "bearer"
					}
					req.Header.Set("Authorization", scheme+" synthetic")
					w = httptest.NewRecorder()
					handler.ServeHTTP(w, req)
					want := tc.want
					if want == http.StatusUnauthorized {
						want = http.StatusOK
						if method == "GET" {
							want = http.StatusMethodNotAllowed
						}
					}
					if w.Code != want {
						t.Errorf("authenticated %s status=%d want %d", method, w.Code, want)
					}
				}
			}
		})
	}
}
