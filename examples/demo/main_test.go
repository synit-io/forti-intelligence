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
	"github.com/synit-io/forti-intelligence/internal/fortinet"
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
	want := []string{"get_firewall_sessions", "get_package_install_status", "inventory_status", "investigate_traffic",
		"list_firewall_policies", "list_policy_objects", "lookup_firewall_policy", "resolve_route"}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		schema, err := json.Marshal(tool.InputSchema)
		if err != nil || tool.Description == "" || !strings.Contains(string(schema), adom) || strings.Contains(string(schema), `"url"`) {
			t.Fatalf("unexpected %s schema: %s", tool.Name, schema)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, want) || session.InitializeResult().Instructions != demoInstructions {
		t.Fatalf("unexpected demo catalog: %v", names)
	}

	call := func(name string, args map[string]any, out any) {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %v", name, res, err)
		}
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	var inv inventory.Snapshot
	call("inventory_status", map[string]any{"include_interfaces": true, "include_routes": true}, &inv)
	if inv.GeneratedAt.IsZero() || len(inv.Errors) != 0 || len(inv.Devices) != 2 {
		t.Fatalf("unexpected inventory: %+v", inv)
	}
	for _, d := range inv.Devices {
		var status struct {
			Packages map[string]fortinet.PackageStatus `json:"install_status"`
		}
		call("get_package_install_status", map[string]any{"device": d.Name, "vdom": "root"}, &status)
		pkg := status.Packages[d.Name+"/root"]
		if len(d.Interfaces) != 2 || len(d.Routes) != 1 || len(d.PackageTargets) != 1 ||
			pkg.Package != d.PackageTargets[0].Package || pkg.Status != "installed" || pkg.VDOM != d.PackageTargets[0].VDOM {
			t.Fatalf("unexpected device or installation: %+v %+v", d, pkg)
		}
	}
	var rules struct {
		Packages map[string][]fortinet.FirewallPolicy
	}
	call("list_firewall_policies", map[string]any{"adom": adom, "include_raw": true}, &rules)
	b, c := rules.Packages["branch-policy"], rules.Packages["core-policy"]
	if len(b) != 2 || len(c) != 2 || b[0].PolicyID != 44 || b[1].PolicyID != 45 || b[1].Action != "deny" ||
		c[0].PolicyID != 8 || c[1].PolicyID != 9 || b[0].Raw["nat"] != "enable" || b[0].Raw["ippool"] != "disable" ||
		!slices.Equal(c[0].SourceAddresses, []string{"client-a"}) {
		t.Fatalf("unexpected policies: %+v", rules)
	}
	var address struct{ Objects fortinet.AddressObject }
	call("list_policy_objects", map[string]any{"device": core, "object_type": "firewall/address", "name": "client-a"}, &address)
	if address.Objects.Subnet != "10.1.0.10/32" {
		t.Fatalf("unexpected allow rule source: %+v", address)
	}

	target := map[string]any{"destination_ip": serverIP, "destination_port": 443, "protocol": "tcp"}
	type sample struct {
		Sessions []struct {
			Src   string
			Sport int
			SNAT  string
			Port  int `json:"snat_port"`
		}
	}
	find := maps.Clone(target)
	find["device"], find["source_ip"] = branch, clientA
	var single sample
	call("get_firewall_sessions", find, &single)
	if len(single.Sessions) != 1 || single.Sessions[0].Sport != 54321 {
		t.Fatalf("expected one session: %+v", single)
	}
	flow := maps.Clone(target)
	flow["source_ip"], flow["source_port"], flow["detail"] = clientA, single.Sessions[0].Sport, "compact"
	var original service.CompactInvestigation
	call("investigate_traffic", flow, &original)
	if len(original.Hops) != 2 || original.Hops[1].Policy == nil || len(original.Hops[1].Policy.Decisions) != 1 ||
		original.Hops[1].Policy.Decisions[0].PolicyID != 8 || original.Hops[1].Logs != nil ||
		!strings.Contains(strings.Join(original.Hops[1].Warnings, " "), "NAT is not resolved") {
		t.Fatalf("expected conditional original-source allow: %+v", original.Hops)
	}
	flow["trace_nat"], flow["per_hop_logs"] = true, true
	var traced service.CompactInvestigation
	call("investigate_traffic", flow, &traced)
	checkTrace(t, traced.InvestigateOutput, inv.GeneratedAt, clientA, 54321, 45000)
	if traced.Coverage.ReturnPath != "not checked" || traced.Policy != nil {
		t.Fatalf("unexpected compact evidence: %+v", traced.Coverage)
	}
	flow["detail"] = "full"
	var full service.InvestigateOutput
	call("investigate_traffic", flow, &full)
	checkTrace(t, full, inv.GeneratedAt, clientA, 54321, 45000)
	delete(flow, "detail")
	flow["source_ip"], flow["source_port"] = clientB, 54322
	var second service.InvestigateOutput
	call("investigate_traffic", flow, &second)
	checkTrace(t, second, inv.GeneratedAt, clientB, 54322, 45001)

	lookup := maps.Clone(target)
	lookup["device"], lookup["source_interface"] = core, "transit"
	for ip, want := range map[string]int{clientA: 8, clientB: 9, branchIP: 9} {
		lookup["source_ip"] = ip
		var policy service.PolicyLookupOutput
		call("lookup_firewall_policy", lookup, &policy)
		if len(policy.Decisions) != 1 || policy.Decisions[0].PolicyID != want || len(policy.LiveLookups) != 1 || policy.LiveLookups[0].Agreement != "agrees" {
			t.Fatalf("core prediction for %s: %+v", ip, policy)
		}
	}
	delete(find, "source_ip")
	find["policy_id"] = 44
	var both sample
	call("get_firewall_sessions", find, &both)
	if len(both.Sessions) != 2 || both.Sessions[0].Src != clientA || both.Sessions[1].Src != clientB ||
		both.Sessions[0].SNAT != branchIP || both.Sessions[1].SNAT != branchIP ||
		both.Sessions[0].Port != 45000 || both.Sessions[1].Port != 45001 {
		t.Fatalf("unexpected clients sharing the interface: %+v", both)
	}
	var back service.RouteLookupOutput
	call("resolve_route", map[string]any{"device": core, "vdom": "root", "ip": clientA, "live": true}, &back)
	if back.Comparison == nil || back.Comparison.Status != "match" || len(back.Decisions) != 1 ||
		len(back.Decisions[0].Routes) != 1 || back.Decisions[0].Routes[0].Gateway != branchIP {
		t.Fatalf("unexpected route to client: %+v", back)
	}

	first, last := traced.Hops[0], traced.Hops[1]
	before, after := first.Route.Translation.Before, first.Route.Translation.After
	t.Logf("Synthetic HTTPS investigation · %s:%d → %s:%d", before.SourceIP, before.SourcePort, before.DestinationIP, before.DestinationPort)
	t.Logf("%s policy %d logged an accept. Outgoing interface NAT changed the source to %s:%d.",
		first.Route.Device, first.Policy.Decisions[0].PolicyID, after.SourceIP, after.SourcePort)
	t.Logf("%s policy %d logged a denial. Policy %d allows the original client address.",
		last.Route.Device, last.Policy.Decisions[0].PolicyID, original.Hops[1].Policy.Decisions[0].PolicyID)
	t.Logf("%s also uses %s. An address-only exception could admit both clients.", both.Sessions[1].Src, after.SourceIP)
	t.Logf("Configured and simulated installed routes back to %s agree. Replies and HTTPS delivery remain unverified.", before.SourceIP)

	for name, args := range map[string]map[string]any{
		"refresh_inventory":          {},
		"inventory_status":           {"profile": "other"},
		"investigate_traffic":        {"source_ip": clientA, "destination_ip": "example.invalid", "destination_port": 443, "protocol": "tcp"},
		"lookup_firewall_policy":     {"device": core, "source_interface": "transit", "source_ip": clientA, "destination_ip": "example.invalid", "destination_port": 443, "protocol": "tcp"},
		"list_policy_objects":        {"adom": adom, "object_type": "firewall/vip"},
		"get_firewall_sessions":      {"device": branch, "source_ip": clientA, "source_port": 54322},
		"resolve_route":              {"device": core, "vdom": "root", "ip": "example.invalid"},
		"get_package_install_status": {"device": branch, "vdom": "other"},
		"list_firewall_policies":     {"device": core, "policy_id": 44},
	} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "Unsupported demo request") {
			t.Errorf("%s should be refused before dispatch: %v %v", name, res, err)
		}
	}
}

func checkTrace(t *testing.T, out service.InvestigateOutput, snapshot time.Time, client string, port, translated int) {
	t.Helper()
	if len(out.Errors) != 0 || len(out.Hops) != 2 || out.Route.Path == nil || out.Route.Path.End != "destination_connected" || out.ReturnPath != nil {
		t.Fatalf("unexpected trace: %+v", out)
	}
	first, last := out.Hops[0], out.Hops[1]
	tr := first.Route.Translation
	if tr == nil || tr.Source != "fortigate_session" || tr.Before.SourceIP != client || tr.Before.SourcePort != port ||
		tr.After.SourceIP != branchIP || tr.After.SourcePort != translated || last.Route.Flow == nil || *last.Route.Flow != tr.After ||
		last.Route.Translation != nil || !slices.Equal(first.Route.Gateways, []string{coreIP}) {
		t.Fatalf("unexpected NAT trace: %+v", tr)
	}
	for i, expected := range []struct {
		device, pkg, action string
		id                  int
		flow                service.WireFlow
	}{{branch, "branch-policy", "accept", 44, tr.Before}, {core, "core-policy", "deny", 9, tr.After}} {
		h := out.Hops[i]
		p, logs := h.Policy, h.Logs
		if len(h.Errors) != 0 || p == nil || !p.Complete || !p.SnapshotAt.Equal(snapshot) || len(p.Decisions) != 1 ||
			len(p.LiveLookups) != 1 || p.LiveLookups[0].Agreement != "agrees" || len(p.Matches) == 0 || !p.Matches[0].FirstMatch ||
			p.Query.SourceIP != expected.flow.SourceIP || p.Query.SourcePort != expected.flow.SourcePort {
			t.Fatalf("hop %d: unexpected evidence: %+v", i+1, h)
		}
		d := p.Decisions[0]
		if d.Profile != "fmg" || d.ADOM != adom || d.Device != expected.device || d.VDOM != "root" ||
			d.Package != expected.pkg || d.PolicyID != expected.id || d.Action != expected.action {
			t.Fatalf("hop %d: unexpected decision: %+v", i+1, d)
		}
		if logs == nil || !logs.Complete || logs.Count != 1 || logs.ADOM != logADOM || logs.Device != expected.device ||
			!logs.StartTime.Equal(first.Logs.StartTime) || !logs.EndTime.Equal(first.Logs.EndTime) {
			t.Fatalf("hop %d: missing scoped log: %+v", i+1, logs)
		}
		rows, ok := logs.Records.([]any)
		if !ok || len(rows) != 1 {
			t.Fatalf("expected one event: %v", logs.Records)
		}
		row, _ := rows[0].(map[string]any)
		stamp, _ := row["time"].(string)
		at, err := time.Parse(time.RFC3339, stamp)
		if err != nil || at.Before(logs.StartTime) || at.After(logs.EndTime) || row["synthetic"] != true ||
			row["devname"] != expected.device || row["vd"] != "root" || row["action"] != expected.action || row["policyid"] != float64(expected.id) ||
			row["srcip"] != expected.flow.SourceIP || row["srcport"] != float64(expected.flow.SourcePort) ||
			row["dstip"] != serverIP || row["dstport"] != 443.0 || row["proto"] != 6.0 ||
			(i == 0 && (row["transip"] != branchIP || row["transport"] != float64(translated))) {
			t.Fatalf("hop %d: wrong traffic event: %+v", i+1, row)
		}
	}
}
