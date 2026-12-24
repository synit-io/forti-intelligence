package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func TestAuditRecordsDispatchedMCPActions(t *testing.T) {
	var local, diagnostics bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&diagnostics, nil))
	cfg := config.Default()
	cfg.Server.HTTPBearerToken = "test-private-token"
	cfg.Server.Tools = map[string]bool{"rate_url": false}
	audit, err := NewAuditLog(&local, cfg.Server.Audit.Syslog, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	server := NewWithAudit(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, logger, audit)
	addReadTool(server, "audit_probe", "Audit probe", "Tests tool outcomes", func(_ context.Context, in panicInput) (any, error) {
		switch in.Value {
		case "fail":
			return nil, errors.New("test-private-error")
		case "panic":
			panic("test-private-panic")
		}
		return "test-private-result", nil
	})
	handler := server.StreamableHTTPHandler()
	seen := make(map[string]bool)
	for _, tc := range []struct {
		name, method, params, tool, outcome string
		handled, unregistered               bool
	}{
		{"list", "tools/list", "{}", "", "ok", false, false},
		{"refresh", "tools/call", `{"name":"refresh_inventory","arguments":{}}`, "refresh_inventory", "ok", true, false},
		{"success", "tools/call", `{"name":"audit_probe","arguments":{"value":"test-private-argument"}}`, "audit_probe", "ok", true, false},
		{"unknown", "tools/call", `{"name":"unknown-tool","arguments":{}}`, "unknown-tool", "error", false, true},
		{"disabled", "tools/call", `{"name":"rate_url","arguments":{}}`, "rate_url", "error", false, true},
		{"invalid arguments", "tools/call", `{"name":"audit_probe","arguments":{"value":123}}`, "audit_probe", "error", false, false},
		{"handler error", "tools/call", `{"name":"audit_probe","arguments":{"value":"fail"}}`, "audit_probe", "error", true, false},
		{"recovered panic", "tools/call", `{"name":"audit_probe","arguments":{"value":"panic"}}`, "audit_probe", "error", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local.Reset()
			diagnostics.Reset()
			body := `{"jsonrpc":"2.0","id":1,"method":"` + tc.method + `","params":` + tc.params + `}`
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+cfg.Server.HTTPBearerToken)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", response.Code, response.Body)
			}
			var reply struct {
				Error  json.RawMessage
				Result struct{ IsError bool }
			}
			if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			if (reply.Error != nil || reply.Result.IsError) != (tc.outcome == "error") {
				t.Fatalf("unexpected MCP response: %s", response.Body)
			}
			var event struct {
				Timestamp        time.Time
				ID               string `json:"audit_id"`
				Transport        string
				Method           string
				Tool             string
				ToolUnregistered bool `json:"tool_unregistered"`
				Outcome          string
				DurationMS       *int64 `json:"duration_ms"`
			}
			decoder := json.NewDecoder(bytes.NewReader(local.Bytes()))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&event); err != nil {
				t.Fatal(err)
			}
			if bytes.Count(local.Bytes(), []byte("\n")) != 1 || !strings.HasSuffix(local.String(), "\n") || strings.Contains(local.String(), "test-private") {
				t.Fatalf("expected one safe JSON line, got %q", &local)
			}
			if event.ID == "" || seen[event.ID] || event.Timestamp.IsZero() || event.Timestamp.Location() != time.UTC ||
				event.Transport != "http" || event.Method != tc.method || event.Tool != tc.tool || event.ToolUnregistered != tc.unregistered || event.Outcome != tc.outcome ||
				event.DurationMS == nil || *event.DurationMS < 0 {
				t.Fatalf("unexpected audit record %s", &local)
			}
			seen[event.ID] = true
			if tc.handled && !strings.Contains(diagnostics.String(), `"audit_id":"`+event.ID+`"`) {
				t.Fatalf("missing audit ID in tool diagnostics: %s", &diagnostics)
			}
		})
	}
	local.Reset()
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if resp.Code != http.StatusUnauthorized || local.Len() != 0 {
		t.Fatalf("authentication rejection reached audit: status=%d log=%q", resp.Code, &local)
	}
}

func TestHTTPAuditSyslogIdentity(t *testing.T) {
	collector, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	if err := collector.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var local bytes.Buffer
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Server.HTTPBearerToken = "test-private-token"
	audit, err := NewAuditLog(&local, config.AuditSyslogConfig{
		Target: "tcp://" + collector.Addr().String(), UserHeader: "x-audit-user", SystemID: "mcp-1",
	}, logger, WithTrustedAuditUser(true))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	server := NewWithAudit(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, logger, audit)
	handler := server.StreamableHTTPHandler()

	const listenIP = "fe80::a"
	var connection net.Conn
	defer func() {
		if connection != nil {
			connection.Close()
		}
	}()
	var reader *bufio.Reader
	atLimit := strings.Repeat("é", 128)
	for _, tc := range []struct {
		name, wantUser string
		values         []string
		noSocketIP     bool
	}{
		{name: "one value", values: []string{"  Alice Müller  "}, wantUser: "Alice Müller"},
		{name: "missing on next request", noSocketIP: true},
		{name: "at length limit", values: []string{atLimit}, wantUser: atLimit},
		{name: "multiple values", values: []string{"alice", "alice"}},
		{name: "comma joined", values: []string{"alice,bob"}},
		{name: "blank", values: []string{"  "}},
		{name: "too long", values: []string{atLimit + "a"}},
		{name: "invalid UTF-8", values: []string{"alice\xff"}},
		{name: "control character", values: []string{"alice\tbob"}},
		{name: "invisible format character", values: []string{"alice\u200bbob"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local.Reset()
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
			req.Host = "example.org"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+cfg.Server.HTTPBearerToken)
			req.Header.Set("Forwarded", "for=192.0.2.1;host=192.0.2.2")
			req.Header.Set("X-Forwarded-For", "192.0.2.3")
			req.Header.Set("X-Forwarded-Host", "192.0.2.4")
			req.Header.Set("X-Other-User", "someone else")
			for _, value := range tc.values {
				req.Header.Add("X-Audit-USER", value)
			}
			wantHostname := "127.0.0.1"
			if !tc.noSocketIP {
				req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey,
					&net.TCPAddr{IP: net.ParseIP(listenIP), Port: 8443, Zone: "en0"}))
				wantHostname = listenIP
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", response.Code, response.Body)
			}
			if reader == nil {
				connection, err = collector.Accept()
				if err != nil {
					t.Fatal(err)
				}
				reader = bufio.NewReader(connection)
			}
			if err := connection.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			hostname, payload, err := readAuditMessage(reader)
			if err != nil || hostname != wantHostname {
				t.Fatalf("HOSTNAME = %q, want %q, read error = %v", hostname, wantHostname, err)
			}
			var forwarded, localRecord map[string]any
			if err := json.Unmarshal([]byte(payload), &forwarded); err != nil {
				t.Fatal(err)
			}
			user, userPresent := forwarded["user"]
			if forwarded["system_id"] != "mcp-1" || userPresent != (tc.wantUser != "") ||
				(userPresent && user != tc.wantUser) || strings.Contains(payload, cfg.Server.HTTPBearerToken) {
				t.Fatalf("unexpected forwarded audit: %s", payload)
			}
			if err := json.Unmarshal(local.Bytes(), &localRecord); err != nil {
				t.Fatal(err)
			}
			delete(forwarded, "user")
			delete(forwarded, "system_id")
			if !reflect.DeepEqual(forwarded, localRecord) {
				t.Fatalf("local audit differs from base record: %s", &local)
			}
		})
	}
}

func TestAuditUserRequiresTrustedProxy(t *testing.T) {
	settings := config.AuditSyslogConfig{Target: "tcp://127.0.0.1:514", UserHeader: "X-Audit-User"}
	untrusted, err := NewAuditLog(io.Discard, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := NewAuditLog(io.Discard, settings, nil, WithTrustedAuditUser(true))
	if err != nil {
		t.Fatal(err)
	}
	if got := untrusted.auditUser([]string{"alice"}); got != "" {
		t.Fatalf("untrusted listener recorded user %q", got)
	}
	if got := trusted.auditUser([]string{"alice"}); got != "alice" {
		t.Fatalf("trusted listener recorded user %q, want alice", got)
	}
}

func TestApplianceFailureStaysOutOfDiagnosticsAndAudit(t *testing.T) {
	appliance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "synthetic-body-marker", http.StatusBadRequest)
	}))
	defer appliance.Close()
	profile := config.ProfileConfig{Name: "manager", URL: appliance.URL, Product: config.ProductFortiManager, APIKey: "test", AllowInsecureHTTP: true, ADOMs: []string{"test-adom-one"}}
	manager, err := fortinet.NewFortiManager(profile)
	if err != nil {
		t.Fatal(err)
	}
	managers := map[string]fortinet.Manager{"manager": manager}
	cfg := config.Default()
	cfg.Profiles = []config.ProfileConfig{profile}
	var local, diagnostics bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&diagnostics, nil))
	store := inventory.NewStore(managers, 0, 1)
	store.SetLogger(logger)
	current := store.Refresh(t.Context())
	snapshot, err := json.Marshal(current)
	if err != nil || len(current.Errors) != 1 || current.Errors[0].HTTPStatus != 400 {
		t.Fatalf("missing inventory HTTP error: %v", err)
	}
	collector, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	if err = collector.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	audit, err := NewAuditLog(&local, config.AuditSyslogConfig{Target: "tcp://" + collector.Addr().String()}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	handler := NewWithAudit(service.New(cfg, store, managers, nil), cfg.Server, logger, audit).StreamableHTTPHandler()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_fortigate_settings","arguments":{"profile":"manager","adom":"test-adom-one","device":"edge","resource":"/api/v2/monitor/firewall/session?source=synthetic-query-marker"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "HTTP 400") || !strings.Contains(diagnostics.String(), "http_status") {
		t.Errorf("missing sanitized HTTP failure, status=%d", response.Code)
	}
	conn, err := collector.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, forwarded, err := readAuditMessage(bufio.NewReader(conn))
	if err != nil {
		t.Fatal(err)
	}
	for label, value := range map[string]string{"MCP": response.Body.String(), "inventory": string(snapshot), "stderr": diagnostics.String(), "local audit": local.String(), "forwarded audit": forwarded} {
		if value == "" || strings.Contains(value, "-marker") {
			t.Errorf("%s was empty or leaked an untrusted marker", label)
		}
	}
}
