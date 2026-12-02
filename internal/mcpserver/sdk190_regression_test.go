package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

const sdk190Protocol = "2026-07-28"

// Exercise the real application handler with independently constructed wire
// requests: a client from the same SDK can otherwise mask compatibility gaps.
func sdk190Server(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	audit := &AuditLog{output: io.Discard, logger: logger}
	return NewWithAudit(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, logger, audit)
}

func sdk190Meta() map[string]any {
	return map[string]any{
		mcp.MetaKeyProtocolVersion:    sdk190Protocol,
		mcp.MetaKeyClientCapabilities: map[string]any{},
	}
}

func sdk190Request(t *testing.T, ctx context.Context, endpoint, method string, params map[string]any, id json.Number) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", sdk190Protocol)
	req.Header.Set("Mcp-Method", method)
	if name, ok := params["name"].(string); ok {
		req.Header.Set("Mcp-Name", name)
	}
	return req
}

func sdk190AssertListWorks(t *testing.T, handler http.Handler) {
	t.Helper()
	req := sdk190Request(t, t.Context(), "http://example.test/mcp", "tools/list", map[string]any{"_meta": sdk190Meta()}, "71")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	var reply struct {
		ID     json.RawMessage `json:"id"`
		Error  json.RawMessage `json:"error"`
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &reply) != nil || len(reply.Error) != 0 || len(reply.Result.Tools) == 0 || string(reply.ID) != "71" {
		t.Fatalf("valid request failed: HTTP %d: %s", rr.Code, rr.Body)
	}
}

type sdk190NumberInput struct {
	Value int64 `json:"value"`
}

func TestSDK190JSONResponsePreservesLargeIDsAndCompactNumbers(t *testing.T) {
	server := sdk190Server(t)
	addReadTool(server, "sdk190_number", "Number", "Test exact number transport", func(_ context.Context, in sdk190NumberInput) (any, error) {
		return in, nil
	})
	const exact = "9007199254740993" // 2^53 + 1 must not pass through float64.
	req := sdk190Request(t, t.Context(), "http://example.test/mcp", "tools/call", map[string]any{
		"_meta": sdk190Meta(), "name": "sdk190_number", "arguments": map[string]any{"value": json.Number(exact)},
	}, json.Number(exact))
	rr := httptest.NewRecorder()
	server.StreamableHTTPHandler().ServeHTTP(rr, req)
	mediaType, _, err := mime.ParseMediaType(rr.Header().Get("Content-Type"))
	if err != nil || rr.Code != http.StatusOK || mediaType != "application/json" || rr.Header().Get("Mcp-Session-Id") != "" {
		t.Fatalf("changed stateless JSON response: HTTP %d, headers=%v: %s", rr.Code, rr.Header(), rr.Body)
	}
	var reply struct {
		ID     json.RawMessage `json:"id"`
		Error  json.RawMessage `json:"error"`
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if string(reply.ID) != exact || len(reply.Error) != 0 || reply.Result.IsError || len(reply.Result.StructuredContent) != 0 || len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
		t.Fatalf("changed RPC/compact-result contract: %s", rr.Body)
	}
	var payload struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal([]byte(reply.Result.Content[0].Text), &payload); err != nil || string(payload.Value) != exact {
		t.Fatalf("integer changed on wire: %s, error=%v", reply.Result.Content[0].Text, err)
	}
}

func TestSDK190ModernHTTPDisconnectCancelsTool(t *testing.T) {
	server := sdk190Server(t)
	entered, stopped := make(chan struct{}), make(chan error, 1)
	release := make(chan struct{})
	addReadTool(server, "sdk190_cancel", "Cancel", "Test request cancellation", func(ctx context.Context, _ sdk190NumberInput) (any, error) {
		close(entered)
		select {
		case <-ctx.Done():
			stopped <- ctx.Err()
			return nil, ctx.Err()
		case <-release:
			return nil, errors.New("test cleanup released canceled request")
		}
	})
	endpoint := httptest.NewServer(server.StreamableHTTPHandler())
	defer endpoint.Close()
	defer close(release) // Also bounds cleanup if cancellation propagation regresses.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := sdk190Request(t, ctx, endpoint.URL, "tools/call", map[string]any{
		"_meta": sdk190Meta(), "name": "sdk190_cancel", "arguments": map[string]any{"value": 1},
	}, "91")
	finished := make(chan error, 1)
	go func() {
		response, err := endpoint.Client().Do(req)
		if response != nil {
			response.Body.Close()
		}
		finished <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("tool did not start")
	}
	cancel()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("tool cancellation = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP cancellation did not reach tool context")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client cancellation = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP client did not stop")
	}
	sdk190AssertListWorks(t, server.StreamableHTTPHandler())
}
