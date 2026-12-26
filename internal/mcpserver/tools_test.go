package mcpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func TestWebAddressSchemas(t *testing.T) {
	cfg := config.Default()
	session := memorySession(t, New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, nil))
	inputs := map[string]map[string]any{
		"rate_url":            {},
		"check_web_filter":    {"category": "52"},
		"investigate_traffic": {"source_ip": "192.0.2.1", "destination_ip": "192.0.2.2"},
	}
	for tool, err := range session.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		args, ok := inputs[tool.Name]
		if !ok {
			continue
		}
		delete(inputs, tool.Name)
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema jsonschema.Schema
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		resolved, err := schema.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		check := func(want bool) {
			t.Helper()
			if err := resolved.Validate(args); (err == nil) != want {
				t.Errorf("%s url=%v: want valid=%t, got %v", tool.Name, args["url"], want, err)
			}
		}
		optional := tool.Name != "rate_url"
		check(optional)
		args["url"] = ""
		check(optional)
		if optional {
			args["url"] = " \t"
			check(true)
		}
		for _, address := range []string{
			"intranet", "internal_app.test.:8443/a b?q=x y#part", "10.0.0.1",
			"[2001:db8::1]:443/a%2Fb", "HTTPS://[2001:db8::1]/docs",
			"\u00a0https://example.test/über?q=a&b=c\u2003", "ftp://example.test/path",
			"https://example.test/?next=https://other.test/", "internal_app\u2003",
			"https://\u212A.example.test/news", "\u0130.example.test",
			" https://example.test/" + strings.Repeat("x", 4096-len("https://example.test/")) + " ",
		} {
			args["url"] = address
			check(true)
		}
	}
	if len(inputs) != 0 {
		t.Fatalf("missing tools: %v", inputs)
	}
}

func TestRejectedWebAddresses(t *testing.T) {
	cfg := config.Default()
	session := memorySession(t, New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, nil))
	for _, tc := range []struct{ name, address, reason string }{
		{"path", "/docs?label=query-marker#part", "invalid url"},
		{"query", "?label=query-marker", "invalid url"},
		{"fragment", "#query-marker", "invalid url"},
		{"missing_host", "https:///docs?label=query-marker", "invalid url"},
		{"space", "https://bad host/path?label=query-marker", "invalid url"},
		{"invalid_label", "https://bad..example.test/path?label=query-marker", "invalid url"},
		{"byte_limit", "example.test/" + strings.Repeat("ü", 2048) + "?label=query-marker", "url is longer than 4096 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := func(tool string, args map[string]any, wantError bool) string {
				t.Helper()
				args["url"] = tc.address
				response, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
				if err != nil || response.IsError != wantError {
					t.Fatalf("%s: expected isError=%t, call error=%v", tool, wantError, err)
				}
				text := response.Content[0].(*mcp.TextContent).Text
				if strings.Contains(text, "query-marker") || strings.Contains(text, "bad..example.test") {
					t.Errorf("%s returned rejected address data", tool)
				}
				return text
			}
			for _, name := range []string{"rate_url", "check_web_filter"} {
				if !strings.Contains(call(name, map[string]any{}, true), tc.reason) {
					t.Errorf("%s omitted the validation reason %q", name, tc.reason)
				}
			}
			for _, detail := range []string{"full", "compact"} {
				text := call("investigate_traffic", map[string]any{
					"source_ip": "192.0.2.1", "destination_ip": "192.0.2.2", "detail": detail,
				}, false)
				var got service.CompactInvestigation
				if err := json.Unmarshal([]byte(text), &got); err != nil {
					t.Fatal(err)
				}
				if got.Ownership.IP != "192.0.2.1" || got.Route.IP != "192.0.2.2" || got.Route.Path == nil || got.Route.Path.End != "not_resolved" {
					t.Errorf("%s lost ownership or route evidence", detail)
				}
				if !strings.Contains(strings.Join(got.Errors, "\n"), "rating: "+tc.reason) || got.Flow.URL != "" {
					t.Errorf("%s should report the rating failure and omit the rejected URL", detail)
				}
				if detail == "compact" && (got.Detail != "compact" || got.Coverage.WebFilter != "skipped: invalid URL") {
					t.Error("compact response did not explain why web filtering was skipped")
				}
			}
		})
	}
}

func TestToolSchemasCarryFieldDescriptionsAndResultsAreCompact(t *testing.T) {
	cfg := config.Default()
	server := New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, nil)
	httpServer := httptest.NewServer(server.StreamableHTTPHandler())
	defer httpServer.Close()
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	byName := make(map[string]*mcp.Tool, len(tools.Tools))
	for _, tool := range tools.Tools {
		byName[tool.Name] = tool
		checkToolDocumentation(t, tool)
	}
	if byName["rate_url"] == nil || byName["check_web_filter"] == nil || byName["lookup_web_filter"] != nil {
		t.Fatal("rate_url and check_web_filter must replace lookup_web_filter")
	}
	for name, property := range map[string]string{
		"search_fortianalyzer_logs": "task_id",
		"inventory_status":          "include_raw",
		"get_fortianalyzer_data":    "resource",
		"get_firewall_sessions":     "profile",
		"rate_url":                  "url",
		"check_web_filter":          "category",
		"lookup_firewall_policy":    "destination_ip",
		"resolve_ip_ownership":      "ip",
		"resolve_route":             "ip",
	} {
		tool := byName[name]
		if tool == nil {
			t.Fatalf("tool %s missing", name)
		}
		encoded, _ := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(encoded, &schema); err != nil {
			t.Fatalf("decode %s schema: %v", name, err)
		}
		switch name {
		case "rate_url", "check_web_filter", "get_firewall_sessions":
			if !strings.Contains(schema.Properties["profile"].Description, "one manager") {
				t.Errorf("%s must explain how a scoped request selects one manager", name)
			}
		}
		if schema.Properties[property].Description == "" {
			t.Errorf("%s.%s has no description: %s", name, property, encoded)
		}
	}

	call, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "resolve_ip_ownership", Arguments: map[string]any{"ip": "10.0.0.1"}})
	if err != nil || call.IsError {
		t.Fatalf("call = %#v err = %v", call, err)
	}
	if len(call.Content) != 1 {
		t.Fatalf("content blocks = %d, want 1", len(call.Content))
	}
	text := call.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, "\n  ") {
		t.Fatal("result text is indented; expected compact JSON")
	}
	if call.StructuredContent != nil {
		t.Fatalf("structuredContent = %v, want none (payload sent once)", call.StructuredContent)
	}

	rejected, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_fortianalyzer_data", Arguments: map[string]any{"resource": "cli/global/system"}})
	if err != nil || !rejected.IsError {
		t.Fatalf("rejected call = %#v err = %v", rejected, err)
	}
	if message := rejected.Content[0].(*mcp.TextContent).Text; !strings.Contains(message, "/logview") || !strings.Contains(message, "/dvmdb") {
		t.Fatalf("rejection = %q, want accepted prefixes listed", message)
	}
}

// Compare the published catalog with the input tables users read. Most prose
// can differ, but the VDOM default must be identical in both places.
func checkToolDocumentation(t *testing.T, tool *mcp.Tool) {
	t.Helper()
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "tools", tool.Name+".md"))
	if err != nil {
		t.Fatal(err)
	}
	_, inputs, ok := strings.Cut(string(page), "## Inputs")
	if !ok {
		t.Fatalf("%s: missing Inputs section", tool.Name)
	}
	inputs, _, _ = strings.Cut(inputs, "\n## ")
	var schema struct {
		Properties map[string]struct {
			Type        any
			Minimum     *float64
			Description string
		}
		Required []string
	}
	raw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(inputs, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cols := strings.SplitN(line, "|", 6)
		if len(cols) != 6 {
			t.Fatalf("%s: invalid input row %s", tool.Name, line)
		}
		name := strings.Trim(cols[1], " `")
		field, exists := schema.Properties[name]
		if name == "vrf" && (field.Minimum == nil || *field.Minimum != 0) {
			t.Errorf("%s: missing vrf lower bound", tool.Name)
		}
		required := "No"
		if slices.Contains(schema.Required, name) {
			required = "Yes"
		}
		wantType := field.Type
		// Optional pointer fields can also be null.
		if types, ok := field.Type.([]any); ok && len(types) == 2 {
			if types[0] == "null" {
				wantType = types[1]
			} else if types[1] == "null" {
				wantType = types[0]
			}
		}
		documented := strings.TrimSpace(cols[3])
		// Conditional inputs are checked by the handler after schema validation.
		if documented == "Conditional" {
			documented = "No"
		}
		if !exists || strings.TrimSpace(cols[2]) != wantType || documented != required {
			t.Errorf("%s.%s: expected type %q required %s, got %s", tool.Name, name, field.Type, required, line)
		}
		if name == "vdom" && strings.TrimSpace(cols[4]) != field.Description {
			t.Errorf("%s.vdom schema %q differs from docs %q", tool.Name, field.Description, cols[4])
		}
		delete(schema.Properties, name)
	}
	for name := range schema.Properties {
		t.Errorf("%s.%s missing in docs", tool.Name, name)
	}
}
