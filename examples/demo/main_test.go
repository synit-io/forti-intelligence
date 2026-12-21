package main

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func TestDemo(t *testing.T) {
	if os.Getenv("FORTI_DEMO_CHILD") == "1" {
		main()
		os.Exit(0) // Keep the test runner's PASS line off the protocol stream.
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDemo$")
	cmd.Env = append(os.Environ(), "FORTI_DEMO_CHILD=1")
	client := mcp.NewClient(&mcp.Implementation{Name: "demo-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 2 {
		t.Fatalf("expected two tools, got %d", len(tools.Tools))
	}
	if session.InitializeResult().Instructions != demoInstructions {
		t.Fatal("missing demo instructions")
	}
	for _, tool := range tools.Tools {
		if tool.Name != "inventory_status" && tool.Name != "investigate_traffic" {
			t.Fatalf("unexpected tool %q", tool.Name)
		}
		if tool.Name == "investigate_traffic" {
			schema, err := json.Marshal(tool.InputSchema)
			if err != nil || tool.Description != demoInstructions ||
				strings.Contains(string(schema), "include_logs") || !strings.Contains(string(schema), "203.0.113.50") {
				t.Fatalf("unexpected demo schema: %s", schema)
			}
		}
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "refresh_inventory", Arguments: map[string]any{}}); err == nil && !res.IsError {
		t.Fatal("disabled tool succeeded")
	}
	call := func(name string, args map[string]any) string {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %v", name, res, err)
		}
		return res.Content[0].(*mcp.TextContent).Text
	}
	args := map[string]any{"source_ip": "10.0.0.42", "destination_ip": "203.0.113.50", "destination_port": 443, "protocol": "tcp", "detail": "compact"}
	var out service.CompactInvestigation
	if err := json.Unmarshal([]byte(call("investigate_traffic", args)), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Hops) != 1 || out.Hops[0].Policy == nil || len(out.Hops[0].Policy.Decisions) != 1 {
		t.Fatalf("expected one decision: %+v", out.Hops)
	}
	hop := out.Hops[0]
	if !slices.Equal(hop.Route.Ingress, []string{"lan"}) || !slices.Equal(hop.Route.EgressInterfaces, []string{"wan"}) {
		t.Fatalf("unexpected route: %+v", hop.Route)
	}
	policy := hop.Policy
	if len(policy.Matches) != 1 || !policy.Matches[0].FirstMatch || policy.Matches[0].EvidenceType != "configured_policy" ||
		len(policy.LiveLookups) != 1 || policy.LiveLookups[0].Error != unavailable.Error() {
		t.Fatalf("unexpected policy evidence: %+v", policy)
	}
	d := policy.Decisions[0]
	if d.Profile != "fmg" || d.VDOM != "root" || d.ADOM != adom || d.Device != "fgt" ||
		d.Package != "pkg" || d.PolicyID != 1 || d.Action != "deny" || d.Confidence != "likely" {
		t.Fatalf("unexpected policy: %+v", d)
	}
	if out.Coverage.ReturnPath != "not checked" || out.Coverage.Logs != "not requested" {
		t.Fatalf("unexpected evidence: %+v %+v", d, out.Coverage)
	}
	var inv inventory.Snapshot
	if err := json.Unmarshal([]byte(call("inventory_status", map[string]any{})), &inv); err != nil {
		t.Fatal(err)
	}
	if inv.GeneratedAt.IsZero() || !inv.GeneratedAt.Equal(policy.SnapshotAt) || len(inv.Devices) != 1 {
		t.Fatalf("unexpected snapshot: %+v", inv)
	}
	device := inv.Devices[0]
	if device.Name != d.Device || device.ADOM != d.ADOM || device.Profile != d.Profile ||
		len(device.PackageTargets) != 1 || device.PackageTargets[0].Package != d.Package ||
		device.PackageTargets[0].VDOM != d.VDOM {
		t.Fatalf("unexpected package target: %+v", device)
	}
	t.Logf("%s/%s %s to %s, package %s policy %d: %s (%s). No live lookup or logs. Return path %s.",
		d.Device, d.VDOM, hop.Route.Ingress[0], hop.Route.EgressInterfaces[0], d.Package, d.PolicyID, d.Action, d.Confidence, out.Coverage.ReturnPath)
	full := maps.Clone(args)
	delete(full, "detail")
	call("investigate_traffic", full)
	full["detail"] = "full"
	full["source_port"] = 54321
	call("investigate_traffic", full)
	for key, value := range map[string]any{
		"source_ip": "10.0.0.43", "destination_port": 80, "protocol": "udp", "source_port": 1234,
		"url": "https://example.invalid", "include_logs": true, "destination_ip": "example.invalid",
	} {
		bad := maps.Clone(args)
		bad[key] = value
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "investigate_traffic", Arguments: bad})
		if err != nil || !res.IsError || res.Content[0].(*mcp.TextContent).Text != demoInstructions {
			t.Errorf("%s should be refused: %v", key, err)
		}
	}
}
