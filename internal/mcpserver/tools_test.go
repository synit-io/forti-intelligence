package mcpserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestToolSchemasCarryFieldDescriptionsAndResultsAreCompact(t *testing.T) {
	t.Parallel()
	session := httpSession(t, nil)
	ctx := t.Context()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	byName := make(map[string]*mcp.Tool, len(tools.Tools))
	for _, tool := range tools.Tools {
		byName[tool.Name] = tool
		checkToolDocumentation(t, tool)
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

// Check the published catalog against the input tables users read.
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
		if name == "device" && tool.Name == "get_ssl_ssh_profile" {
			if !strings.Contains(field.Description, "manager") || strings.TrimSpace(cols[4]) != field.Description {
				t.Error("get_ssl_ssh_profile.device must explain how the device helps select the manager")
			}
		}
		if name == "profile" {
			switch tool.Name {
			case "rate_url", "check_web_filter", "get_firewall_sessions", "get_fortigate_interfaces", "get_fortigate_settings",
				"get_nat_for_flow", "get_package_history", "get_package_install_status", "get_ssl_ssh_profile", "list_firewall_policies", "list_policy_objects":
				if !strings.Contains(field.Description, "one manager") || strings.TrimSpace(cols[4]) != field.Description {
					t.Errorf("%s.profile must explain the same single-manager selection in the schema and docs", tool.Name)
				}
			}
		}
		delete(schema.Properties, name)
	}
	for name := range schema.Properties {
		t.Errorf("%s.%s missing in docs", tool.Name, name)
	}
}
