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
	cfg := config.Default()
	cfg.Profiles = []config.ProfileConfig{{Name: "fmg", Product: config.ProductFortiManager, ADOMs: []string{adom}}}
	cfg.Server.Tools = make(map[string]bool)
	for _, name := range config.ToolNames() {
		cfg.Server.Tools[name] = name == "investigate_traffic" || name == "inventory_status"
	}
	managers := map[string]fortinet.Manager{"fmg": manager{}}
	store := inventory.NewStore(managers, 0, 1)
	store.Refresh(ctx)
	app := service.New(cfg, store, managers, nil)
	server := mcpserver.New(app, cfg.Server, nil)
	server.MCPServer().AddReceivingMiddleware(onlyDemoFlow)
	if err := server.RunStdio(ctx); err != nil {
		log.Fatal(err)
	}
}

const demoInstructions = "Synthetic demo only. Call investigate_traffic with source_ip 10.0.0.42, destination_ip 203.0.113.50, protocol tcp and destination_port 443. Use inventory_status for scope. No live lookup or logs are available."

// Advertise and enforce the same limits before any DNS or URL lookup.
func onlyDemoFlow(next mcp.MethodHandler) mcp.MethodHandler {
	schema := &jsonschema.Schema{
		Type: "object", Required: []string{"source_ip", "destination_ip", "destination_port", "protocol"},
		Properties: map[string]*jsonschema.Schema{
			"source_ip":        {Type: "string", Enum: []any{"10.0.0.42"}},
			"destination_ip":   {Type: "string", Enum: []any{"203.0.113.50"}},
			"destination_port": {Type: "integer", Enum: []any{443}},
			"protocol":         {Type: "string", Pattern: "^[tT][cC][pP]$"},
			"source_port":      {Type: "integer", Enum: []any{54321}},
			"detail":           {Type: "string", Enum: []any{"compact", "full"}},
		},
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}},
	}
	validator, err := schema.Resolve(nil)
	if err != nil {
		panic(err)
	}
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if call, ok := req.(*mcp.CallToolRequest); ok && call.Params != nil && call.Params.Name == "investigate_traffic" {
			var args map[string]any
			if json.Unmarshal(call.Params.Arguments, &args) != nil || validator.Validate(args) != nil {
				result := &mcp.CallToolResult{}
				result.SetError(errors.New(demoInstructions))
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
				if tool.Name == "investigate_traffic" {
					// The SDK shares registered tool definitions across requests.
					demo := *tool
					demo.Description = demoInstructions
					demo.InputSchema = schema
					r.Tools[i] = &demo
				}
			}
		}
		return result, nil
	}
}

const adom = "test-adom-primary"

type manager struct{}

func (manager) Name() string { return "fmg" }
func (manager) ListADOMs(context.Context) ([]fortinet.ADOM, error) {
	return []fortinet.ADOM{{Name: adom}}, nil
}
func (manager) ListDevices(context.Context, string) ([]fortinet.Device, error) {
	return []fortinet.Device{{Name: "fgt", ADOM: adom, Profile: "fmg", VDOMs: []string{"root"}}}, nil
}
func (manager) ListInterfaces(context.Context, string, string) ([]fortinet.Interface, error) {
	return []fortinet.Interface{
		{Name: "lan", IP: "10.0.0.1/24", Networks: []string{"10.0.0.0/24"}, VDOM: "root"},
		{Name: "wan", IP: "203.0.113.1/24", Networks: []string{"203.0.113.0/24"}, VDOM: "root"},
	}, nil
}
func (manager) ListPolicyPackages(context.Context, string) ([]fortinet.PolicyPackage, error) {
	return []fortinet.PolicyPackage{{Name: "pkg", Members: []fortinet.PackageMember{{Device: "fgt", VDOM: "root"}}}}, nil
}
func (manager) ListPolicies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return []fortinet.FirewallPolicy{{
		PolicyID: 1, Status: "enable", Action: "deny", SourceInterfaces: []string{"lan"}, DestinationInterfaces: []string{"wan"},
		SourceAddresses: []string{"all"}, DestinationAddresses: []string{"all"}, Services: []string{"ALL"},
	}}, nil
}
func (manager) ListDeviceGroups(context.Context, string) ([]fortinet.DeviceGroup, error) {
	return nil, nil
}
func (manager) ListIPv6Policies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return nil, nil
}
func (manager) ListAddresses(context.Context, string) ([]fortinet.AddressObject, error) {
	return nil, nil
}
func (manager) ListServices(context.Context, string) ([]fortinet.ServiceObject, error) {
	return nil, nil
}
func (manager) Close() error { return nil }

var unavailable = errors.New("no live or generic reads in this synthetic demo")

func (manager) ProxyGet(context.Context, string, string, string, string) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{}, unavailable
}
func (manager) PolicyLookup(context.Context, string, string, string, fortinet.PolicyLookupRequest) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{}, unavailable
}
func (manager) Read(context.Context, string, map[string]any) (any, error) { return nil, unavailable }
