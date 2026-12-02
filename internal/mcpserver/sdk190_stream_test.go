package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Optional contract test for a future SSE integration. Production deliberately
// keeps JSONResponse=true; changing StreamKeepAlive alone cannot keep ordinary
// JSON tool responses alive. This fixture opts into SSE without changing it.
func TestSDK190OptionalSSEKeepAliveContract(t *testing.T) {
	for _, cancelStream := range []bool{false, true} {
		name := "result after heartbeat"
		if cancelStream {
			name = "disconnect after heartbeat"
		}
		t.Run(name, func(t *testing.T) {
			server := sdk190Server(t)
			entered := make(chan struct{})
			stopped := make(chan error, 1)
			release := make(chan struct{})
			releaseTool := sync.OnceFunc(func() { close(release) })
			addReadTool(server, "stream190_slow", "Slow", "Test SSE keep-alive contract", func(ctx context.Context, _ sdk190NumberInput) (any, error) {
				close(entered)
				select {
				case <-release:
					stopped <- nil
					return map[string]bool{"ok": true}, nil
				case <-ctx.Done():
					stopped <- ctx.Err()
					return nil, ctx.Err()
				}
			})
			handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
				return server.MCPServer()
			}, &mcp.StreamableHTTPOptions{
				Stateless:                    true,
				JSONResponse:                 false,
				PropagateRequestCancellation: true,
				StreamKeepAlive:              10 * time.Millisecond,
				Logger:                       sdkLogger(server.logger),
			})
			endpoint := httptest.NewServer(handler)
			defer endpoint.Close()
			// Release before Close if a regression prevents cancellation delivery.
			defer releaseTool()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req := sdk190Request(t, ctx, endpoint.URL, "tools/call", map[string]any{
				"_meta": sdk190Meta(), "name": "stream190_slow", "arguments": map[string]any{"value": 1},
			}, "92")
			// The tool cannot produce a result before releaseTool. Do can return
			// response headers here only if the keep-alive flushes the SSE stream.
			response, err := endpoint.Client().Do(req)
			if err != nil {
				t.Fatalf("no flushed heartbeat while tool is blocked: %v", err)
			}
			defer response.Body.Close()
			mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
			if err != nil || response.StatusCode != http.StatusOK || mediaType != "text/event-stream" || response.Header.Get("Mcp-Session-Id") != "" {
				t.Fatalf("unexpected stateless SSE response: HTTP %d, headers=%v", response.StatusCode, response.Header)
			}
			if got := response.Header.Get("X-Accel-Buffering"); got != "no" {
				t.Errorf("X-Accel-Buffering = %q, want no", got)
			}
			scanner := bufio.NewScanner(response.Body)
			if !scanner.Scan() || scanner.Text() != ":" {
				t.Fatalf("first SSE line = %q, error=%v; want flushed comment before result", scanner.Text(), scanner.Err())
			}
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("tool did not enter before request deadline")
			}
			select {
			case err := <-stopped:
				t.Fatalf("tool stopped before release or disconnect: %v", err)
			default:
			}

			if cancelStream {
				cancel()
				response.Body.Close()
				select {
				case err := <-stopped:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("SSE disconnect did not cancel tool: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("SSE disconnect did not stop tool within deadline")
				}
				return
			}

			releaseTool()
			results := 0
			for scanner.Scan() {
				line := scanner.Text()
				if line == "" || strings.HasPrefix(line, ":") || line == "event: message" {
					continue
				}
				data, ok := strings.CutPrefix(line, "data: ")
				if !ok {
					t.Fatalf("unexpected SSE field: %q", line)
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
				if err := json.Unmarshal([]byte(data), &reply); err != nil || string(reply.ID) != "92" || len(reply.Error) != 0 || reply.Result.IsError || len(reply.Result.StructuredContent) != 0 || len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" || reply.Result.Content[0].Text != `{"ok":true}` {
					t.Fatalf("invalid SSE tool result: %s, error=%v", data, err)
				}
				results++
			}
			if err := scanner.Err(); err != nil {
				t.Fatalf("stream failed or did not finish within deadline: %v", err)
			}
			if results != 1 {
				t.Fatalf("got %d final results, want exactly one", results)
			}
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatalf("released tool failed: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("tool did not finish within deadline")
			}
		})
	}
}
