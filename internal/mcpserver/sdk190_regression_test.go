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
	"strconv"
	"strings"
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
		t.Fatalf("valid request failed after rejection: HTTP %d: %s", rr.Code, rr.Body)
	}
}

func TestSDK190ModernHTTPValidation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     string
		editParams func(map[string]any)
		editHeader func(http.Header)
		status     int
		code       int
		toolError  bool
	}{
		{
			name: "missing protocol header", method: "tools/list", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Del("Mcp-Protocol-Version") },
		},
		{
			name: "missing protocol metadata", method: "tools/list", status: http.StatusBadRequest, code: -32602,
			editParams: func(p map[string]any) { delete(p, "_meta") },
		},
		{
			name: "missing client capabilities", method: "tools/list", status: http.StatusBadRequest, code: -32602,
			editParams: func(p map[string]any) { delete(p["_meta"].(map[string]any), mcp.MetaKeyClientCapabilities) },
		},
		{
			name: "protocol metadata mismatch", method: "tools/list", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editParams: func(p map[string]any) { p["_meta"].(map[string]any)[mcp.MetaKeyProtocolVersion] = "2025-11-25" },
		},
		{
			name: "missing method header", method: "tools/list", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Del("Mcp-Method") },
		},
		{
			name: "mismatched method header", method: "tools/list", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Set("Mcp-Method", "tools/call") },
		},
		{
			name: "repeated method header", method: "tools/list", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Add("Mcp-Method", "tools/list") },
		},
		{
			name: "missing tool name header", method: "tools/call", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Del("Mcp-Name") },
		},
		{
			name: "mismatched tool name header", method: "tools/call", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Set("Mcp-Name", "inventory_status") },
		},
		{
			name: "repeated tool name header", method: "tools/call", status: http.StatusBadRequest, code: mcp.CodeHeaderMismatch,
			editHeader: func(h http.Header) { h.Add("Mcp-Name", "sdk190_probe") },
		},
		{
			name: "invalid protocol parameter", method: "tools/list", status: http.StatusBadRequest, code: -32602,
			editParams: func(p map[string]any) { p["cursor"] = 123 },
		},
		{
			name: "invalid typed tool argument", method: "tools/call", status: http.StatusOK, toolError: true,
			editParams: func(p map[string]any) { p["arguments"] = map[string]any{"value": "not an integer"} },
		},
		{name: "unknown method", method: "sdk190/does-not-exist", status: http.StatusNotFound, code: -32601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := sdk190Server(t)
			calls := 0
			addReadTool(server, "sdk190_probe", "Probe", "Test dispatch boundary", func(_ context.Context, in sdk190NumberInput) (any, error) {
				calls++
				return in, nil
			})
			handler := server.StreamableHTTPHandler()
			params := map[string]any{"_meta": sdk190Meta()}
			if tc.method == "tools/call" {
				params["name"] = "sdk190_probe"
				params["arguments"] = map[string]any{"value": 1}
			}
			if tc.editParams != nil {
				tc.editParams(params)
			}
			req := sdk190Request(t, t.Context(), "http://example.test/mcp", tc.method, params, "7")
			if tc.editHeader != nil {
				tc.editHeader(req.Header)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			var reply struct {
				ID    json.RawMessage `json:"id"`
				Error *struct {
					Code int `json:"code"`
				} `json:"error"`
				Result *struct {
					IsError bool `json:"isError"`
				} `json:"result"`
			}
			if rr.Code != tc.status || json.Unmarshal(rr.Body.Bytes(), &reply) != nil || string(reply.ID) != "7" {
				t.Fatalf("got HTTP %d: %s; want HTTP %d, id=7", rr.Code, rr.Body, tc.status)
			}
			if tc.toolError {
				if reply.Error != nil || reply.Result == nil || !reply.Result.IsError {
					t.Fatalf("invalid tool argument must remain a tool error: %s", rr.Body)
				}
			} else if reply.Error == nil || reply.Error.Code != tc.code {
				t.Fatalf("got %s; want JSON-RPC code %d", rr.Body, tc.code)
			}
			if calls != 0 {
				t.Fatalf("rejected request ran tool %d times", calls)
			}
			sdk190AssertListWorks(t, handler)
		})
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

// IOTransport and the application's StdioTransport share the SDK's bounded
// JSON-RPC reader. Check the security boundary through the public transport API.
func TestSDK190IOFrameLimitSurvivesReadAheadAndFragmentation(t *testing.T) {
	const limit = 256
	const first = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	const secondPrefix = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"padding":"`
	const secondSuffix = `"}}`
	for _, oversized := range []bool{false, true} {
		name := "at limit"
		size := limit
		if oversized {
			name, size = "over limit", limit+1
		}
		for _, chunk := range []int{1, 7, 4096} {
			t.Run(name+"/chunk="+strconv.Itoa(chunk), func(t *testing.T) {
				// The separator belongs to the next frame's byte budget.
				second := secondPrefix + strings.Repeat("x", size-1-len(secondPrefix)-len(secondSuffix)) + secondSuffix
				reader := &sdk190ChunkReader{Reader: strings.NewReader(first + "\n" + second + "\n"), maximum: chunk}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				transport := &mcp.IOTransport{Reader: io.NopCloser(reader), Writer: sdk190DiscardWriter{}, MaxLineLength: limit}
				conn, err := transport.Connect(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if message, err := conn.Read(ctx); err != nil || message == nil {
					t.Fatalf("valid first frame rejected: %v", err)
				}
				message, err := conn.Read(ctx)
				if oversized {
					if err == nil || !strings.Contains(err.Error(), "maximum line length") {
						t.Fatalf("oversized second frame was not rejected by cap: message=%v error=%v", message, err)
					}
				} else {
					if err != nil || message == nil {
						t.Fatalf("frame at the limit rejected: %v", err)
					}
					if _, err := conn.Read(ctx); !errors.Is(err, io.EOF) {
						t.Fatalf("end of valid stream: %v", err)
					}
				}
			})
		}
	}
}

type sdk190ChunkReader struct {
	io.Reader
	maximum int
}

func (r *sdk190ChunkReader) Read(p []byte) (int, error) {
	if len(p) > r.maximum {
		p = p[:r.maximum]
	}
	return r.Reader.Read(p)
}

type sdk190DiscardWriter struct{}

func (sdk190DiscardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (sdk190DiscardWriter) Close() error                { return nil }
