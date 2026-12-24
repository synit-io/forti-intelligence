// Command demo runs the production MCP tools against one in-memory network.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/mcpserver"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func main() {
	ctx := context.Background()
	cfg, app := demoService(ctx, manager{sessions: connections()}, demoAnalyzer())
	tools := demoTools()
	cfg.Server.Tools = make(map[string]bool)
	for _, name := range config.ToolNames() {
		cfg.Server.Tools[name] = tools[name] != nil
	}
	server := mcpserver.New(app, cfg.Server, nil)
	server.MCPServer().AddReceivingMiddleware(tools.restrict)
	if err := server.RunStdio(ctx); err != nil {
		log.Fatal(err)
	}
}

func demoService(ctx context.Context, m manager, a analyzer) (config.Config, *service.Service) {
	cfg := config.Default()
	cfg.Profiles = []config.ProfileConfig{
		{Name: m.Name(), Product: config.ProductFortiManager, ADOMs: []string{adom}},
		{Name: a.Name(), Product: config.ProductFortiAnalyzer, ADOMs: []string{logADOM}},
	}
	managers := map[string]fortinet.Manager{m.Name(): m}
	store := inventory.NewStore(managers, 0, 1)
	store.Refresh(ctx)
	return cfg, service.New(cfg, store, managers, map[string]fortinet.Analyzer{a.Name(): a})
}

const demoInstructions = "Synthetic demo only. All devices, current lookups, sessions and logs are simulated. Investigate HTTPS from 10.1.0.10 or 10.1.0.11 to 10.30.0.20. Find the source port with get_firewall_sessions on Branch-FW, then use investigate_traffic with trace_nat and per_hop_logs. Separate predictions from logged events."

type toolSchemas map[string]*jsonschema.Resolved

func demoTools() toolSchemas {
	type fields = map[string]*jsonschema.Schema
	str := func(values ...any) *jsonschema.Schema { return &jsonschema.Schema{Type: "string", Enum: values} }
	num := func(values ...any) *jsonschema.Schema { return &jsonschema.Schema{Type: "integer", Enum: values} }
	flag := func() *jsonschema.Schema { return &jsonschema.Schema{Type: "boolean"} }
	tcp := func() *jsonschema.Schema { return &jsonschema.Schema{Type: "string", Pattern: "^[tT][cC][pP]$"} }
	// Keep address/port pairs together even when a client supplies both.
	var clients []*jsonschema.Schema
	for _, c := range connections() {
		clients = append(clients, &jsonschema.Schema{Properties: fields{"source_ip": str(c.client), "source_port": num(c.port)}})
	}
	scope := &jsonschema.Schema{AnyOf: []*jsonschema.Schema{{Required: []string{"device"}}, {Required: []string{"adom"}}}}
	schemas := map[string]*jsonschema.Schema{
		"inventory_status": {
			Description: "Inspect the synthetic inventory, package assignments and optional interface and route lists.",
			Properties:  fields{"include_interfaces": flag(), "include_routes": flag()},
		},
		"get_firewall_sessions": {
			Description: "Find the client's current synthetic source port on Branch-FW. Omit source_ip to compare both clients.",
			Required:    []string{"device"}, AnyOf: clients,
			Properties: fields{
				"device": str(branch), "vdom": str("root"), "policy_id": num(44),
				"source_ip": str(clientA, clientB), "source_port": num(54321, 54322),
				"destination_ip": str(serverIP), "destination_port": num(443), "protocol": tcp(),
			},
		},
		"investigate_traffic": {
			Description: "Trace synthetic HTTPS. Use trace_nat with the discovered source port and per_hop_logs for incident evidence. Without tracing, downstream checks use the original source.",
			Required:    []string{"source_ip", "destination_ip", "destination_port", "protocol"}, AnyOf: clients,
			Properties: fields{
				"device": str(branch), "vdom": str("root"), "detail": str("compact", "full"),
				"source_ip": str(clientA, clientB), "source_port": num(54321, 54322),
				"destination_ip": str(serverIP), "destination_port": num(443), "protocol": tcp(),
				"trace_nat": flag(), "per_hop_logs": flag(),
			},
			If:   &jsonschema.Schema{Required: []string{"trace_nat"}, Properties: fields{"trace_nat": {Enum: []any{true}}}},
			Then: &jsonschema.Schema{Required: []string{"source_port"}},
			Else: &jsonschema.Schema{Properties: fields{"per_hop_logs": {Enum: []any{false}}}},
		},
		"lookup_firewall_policy": {
			Description: "Compare a hypothetical original source with a translated source at Core-FW on transit. A simulated lookup predicts policy selection, not delivery.",
			Required:    []string{"device", "source_interface", "source_ip", "destination_ip", "destination_port", "protocol"},
			Properties: fields{
				"device": str(core), "vdom": str("root"), "source_interface": str("transit"),
				"source_ip": str(clientA, clientB, branchIP), "source_port": num(54321, 54322, 45000, 45001),
				"destination_ip": str(serverIP), "destination_port": num(443), "protocol": tcp(),
			},
			AnyOf: append(clients, &jsonschema.Schema{Properties: fields{"source_ip": str(branchIP), "source_port": num(45000, 45001)}}),
		},
		"list_firewall_policies": {
			Description: "List synthetic rules in package order. Supply device or adom. Set include_raw for interface NAT settings.",
			Properties:  fields{"device": str(branch, core), "policy_id": num(44, 45, 8, 9), "include_raw": flag()},
			AllOf:       []*jsonschema.Schema{scope},
			AnyOf: []*jsonschema.Schema{
				{Properties: fields{"device": str(branch), "policy_id": num(44, 45)}},
				{Properties: fields{"device": str(core), "policy_id": num(8, 9)}},
			},
		},
		"list_policy_objects": {
			Description: "Read synthetic firewall address objects by device or adom, optionally filtered by name.",
			Required:    []string{"object_type"}, AllOf: []*jsonschema.Schema{scope},
			Properties: fields{"device": str(branch, core), "object_type": str("firewall/address"), "name": str("branch-clients", "client-a", "app-server")},
		},
		"resolve_route": {
			Description: "Check the branch route to the server or the core route to a client. Set live to compare simulated installed and configured routes.",
			Required:    []string{"device", "vdom", "ip"},
			Properties:  fields{"device": str(branch, core), "vdom": str("root"), "ip": str(clientA, clientB, serverIP), "live": flag()},
			AnyOf: []*jsonschema.Schema{
				{Properties: fields{"device": str(branch), "ip": str(serverIP)}},
				{Properties: fields{"device": str(core), "ip": str(clientA, clientB)}},
			},
		},
		"get_package_install_status": {
			Description: "Read simulated FortiManager installation status. This does not verify a running checksum.",
			Required:    []string{"device"}, Properties: fields{"device": str(branch, core), "vdom": str("root")},
		},
	}
	tools := make(toolSchemas)
	for name, schema := range schemas {
		schema.Type = "object"
		schema.Properties["profile"] = str("fmg")
		schema.Properties["adom"] = str(adom)
		schema.AdditionalProperties = &jsonschema.Schema{Not: &jsonschema.Schema{}}
		resolved, err := schema.Resolve(nil)
		if err != nil {
			panic(err)
		}
		tools[name] = resolved
	}
	return tools
}

// Advertise and enforce the same limits before any DNS or URL lookup.
func (tools toolSchemas) restrict(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil {
			schema := tools[call.Params.Name]
			args := map[string]any{}
			raw := call.Params.Arguments
			if schema == nil || (len(raw) > 0 && json.Unmarshal(raw, &args) != nil) || args == nil || schema.Validate(args) != nil {
				result := &mcp.CallToolResult{}
				result.SetError(errors.New("Unsupported demo request. Check the advertised tool inputs. " + demoInstructions))
				return result, nil
			}
		}
		result, err := next(ctx, method, req)
		if err != nil {
			return nil, err
		}
		switch r := result.(type) {
		case *mcp.InitializeResult:
			r.Instructions = demoInstructions
		case *mcp.DiscoverResult:
			r.Instructions = demoInstructions
		case *mcp.ListToolsResult:
			for i, tool := range r.Tools {
				// The SDK shares registered tool definitions across requests.
				demo := *tool
				schema := tools[tool.Name].Schema()
				demo.Description = schema.Description
				demo.InputSchema = schema
				r.Tools[i] = &demo
			}
		}
		return result, nil
	}
}
