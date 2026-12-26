package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

type fleetManager struct {
	fortinet.Manager
	size  int
	calls atomic.Int32
}

func (*fleetManager) Name() string { return "fmg" }
func (*fleetManager) ListADOMs(context.Context) ([]fortinet.ADOM, error) {
	return []fortinet.ADOM{{Name: "test-adom-fleet"}}, nil
}
func (m *fleetManager) ListDevices(context.Context, string) ([]fortinet.Device, error) {
	devices := make([]fortinet.Device, m.size)
	for i := range devices {
		devices[i] = fortinet.Device{Name: fmt.Sprintf("edge-%04d", m.size-1-i), VDOMs: []string{"root"}, Hostname: strings.Repeat("x", 460)}
	}
	return devices, nil
}
func (m *fleetManager) ListDeviceGroups(context.Context, string) ([]fortinet.DeviceGroup, error) {
	var groups []fortinet.DeviceGroup
	for i := range m.size / 10 {
		groups = append(groups, fortinet.DeviceGroup{Name: fmt.Sprintf("group-%d", i), MemberError: fmt.Sprintf("unreadable group %d", i)})
	}
	return groups, nil
}
func (m *fleetManager) ListPolicyPackages(context.Context, string) ([]fortinet.PolicyPackage, error) {
	pkg := fortinet.PolicyPackage{Name: "shared"}
	for i := range m.size {
		pkg.Members = append(pkg.Members, fortinet.PackageMember{Device: fmt.Sprintf("edge-%04d", i), VDOM: "root"})
	}
	return []fortinet.PolicyPackage{pkg}, nil
}
func (*fleetManager) ListInterfaces(context.Context, string, string) ([]fortinet.Interface, error) {
	return []fortinet.Interface{}, nil
}
func (m *fleetManager) ListPolicies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	m.calls.Add(1)
	return []fortinet.FirewallPolicy{{PolicyID: 4}, {PolicyID: 8}}, nil
}
func (m *fleetManager) ProxyGet(context.Context, string, string, string, string) (fortinet.ProxyResult, error) {
	m.calls.Add(1)
	return fortinet.ProxyResult{Data: []any{map[string]any{"src": "192.0.2.7", "policyid": 4}, map[string]any{"src": "192.0.2.8", "policyid": 8}}}, nil
}
func fleetClient(t testing.TB, size, capBytes int) (*mcp.ClientSession, *inventory.Store, *fleetManager) {
	t.Helper()
	manager := &fleetManager{size: size}
	managers := map[string]fortinet.Manager{"fmg": manager}
	store := inventory.NewStore(managers, 0, 1)
	store.Refresh(t.Context())
	cfg := config.Default()
	cfg.Server.MaxResultBytes = capBytes
	cfg.Profiles = []config.ProfileConfig{{Name: "fmg", Product: config.ProductFortiManager, ADOMs: []string{"test-adom-fleet"}}}
	app := service.New(cfg, store, managers, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	audit := &AuditLog{output: io.Discard, logger: logger}
	return memorySession(t, NewWithAudit(app, cfg.Server, logger, audit)), store, manager
}

// Include response encoding and the in-memory MCP round trip, without
// charging the call for session setup, inventory refresh or log I/O.
func BenchmarkClientStatus(b *testing.B) {
	for _, size := range []int{10, 1200} {
		session, _, _ := fleetClient(b, size, config.DefaultMaxResultBytes)
		for _, view := range []string{"inventory", "exceptions"} {
			b.Run(fmt.Sprintf("%d/%s", size, view), func(b *testing.B) {
				req := &mcp.CallToolParams{Name: "inventory_status", Arguments: map[string]any{
					"adom": "test-adom-fleet", "limit": 50, "view": view,
				}}
				b.ReportAllocs()
				for b.Loop() {
					result, err := session.CallTool(b.Context(), req)
					if err != nil || result.IsError || len(result.Content) == 0 {
						b.Fatal("bad inventory response", err, result)
					}
				}
			})
		}
	}
}

func TestMCPPolicyIDPresence(t *testing.T) {
	t.Parallel()
	session, _, m := fleetClient(t, 1, config.DefaultMaxResultBytes)
	for _, tool := range []string{"list_firewall_policies", "get_policy_usage", "get_firewall_sessions"} {
		for _, id := range []any{0, -1, nil, 4} {
			args := map[string]any{"device": "edge-0000"}
			if id != nil {
				args["policy_id"] = id
			}
			before := m.calls.Load()
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
			if id == 0 || id == -1 {
				if err == nil && !result.IsError || before != m.calls.Load() {
					t.Errorf("%s accepted %v or read data", tool, id)
				}
				continue
			}
			if err != nil || result.IsError {
				t.Fatalf("%s %v failed: %v %v", tool, id, err, result)
			}
			text := result.Content[0].(*mcp.TextContent).Text
			if !strings.Contains(text, `"policy_id":4`) || strings.Contains(text, `"policy_id":8`) != (id == nil) {
				t.Errorf("%s selection %v: %s", tool, id, text)
			}
		}
	}
}

func TestMCPInventoryContinuation(t *testing.T) {
	t.Parallel()
	const size = 1200
	session, store, _ := fleetClient(t, size, config.DefaultMaxResultBytes)
	full, _ := json.Marshal(store.Snapshot())
	if len(full) <= config.DefaultMaxResultBytes {
		t.Fatal("fixture fits without paging")
	}
	type page struct {
		inventory.Snapshot
		Next        map[string]any                        `json:"next"`
		Totals      map[string]int                        `json:"totals"`
		Assignments []struct{ Kind, Device, Name string } `json:"assignments"`
		Restart     bool                                  `json:"restart_required"`
		Reason      string                                `json:"restart_reason"`
	}
	read := func(tool string, args map[string]any) page {
		t.Helper()
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil || result.IsError {
			t.Fatalf("inventory failed: %v %v", err, result)
		}
		text := result.Content[0].(*mcp.TextContent).Text
		var out page
		if len(text) > config.DefaultMaxResultBytes || json.Unmarshal([]byte(text), &out) != nil {
			t.Fatal("invalid or oversized page")
		}
		return out
	}
	first := read("inventory_status", map[string]any{"adom": "test-adom-fleet"})
	if first.Next == nil || first.Totals["devices"] != size {
		t.Fatal("no continuation or incorrect total")
	}
	current := first
	devices, errors, assignments := 0, 0, 0
	targets := map[string]bool{}
	for pages := 0; ; pages++ {
		if pages > 200 || !current.GeneratedAt.Equal(first.GeneratedAt) {
			t.Fatal("lost snapshot or cursor failed to advance")
		}
		for _, d := range current.Devices {
			if d.Name != fmt.Sprintf("edge-%04d", devices) {
				t.Fatalf("device gap at %d", devices)
			}
			devices++
		}
		errors += len(current.Errors)
		assignments += len(current.Assignments)
		for _, a := range current.Assignments {
			if a.Kind == "package_target" {
				if targets[a.Device] || a.Name != "shared" {
					t.Fatal("duplicate or misattributed target")
				}
				targets[a.Device] = true
			}
		}
		if current.Next == nil {
			break
		}
		current = read("inventory_status", current.Next)
	}
	if devices != size || errors != size/10 || len(targets) != size || assignments != first.Totals["assignments"] {
		t.Errorf("missing rows: %d devices %d errors %d targets %d assignments", devices, errors, len(targets), assignments)
	}
	selected := read("inventory_status", map[string]any{"device": "edge-0010"})
	if len(selected.Devices) != 1 || selected.Devices[0].Name != "edge-0010" || len(selected.Devices[0].PackageTargets) != 1 || len(selected.ADOMs[0].Packages) > 0 {
		t.Error("wrong device scope")
	}
	refreshed := read("refresh_inventory", map[string]any{})
	if refreshed.Next == nil {
		t.Fatal("missing refresh continuation")
	}
	stale := read("inventory_status", first.Next)
	if !stale.Restart || stale.Reason == "" || len(stale.Devices) > 0 || stale.Next == nil || stale.Next["adom"] != "test-adom-fleet" {
		t.Fatal("continued across snapshots")
	}
}

func TestInventoryShrinksPagesWithoutSkippingRows(t *testing.T) {
	t.Parallel()
	const capBytes = 64 << 10
	session, _, m := fleetClient(t, 140, capBytes)
	for _, args := range []map[string]any{{"destination_ip": "not-an-ip"}, {"source_ip": "192.0.2.0/24"}, {"source_port": 0}, {"destination_port": 65536}, {"policy_id": nil}} {
		args["device"] = "edge-0001"
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_firewall_sessions", Arguments: args})
		if err == nil && !result.IsError || m.calls.Load() != 0 {
			t.Errorf("invalid session selector reached the monitor: %v", args)
		}
	}
	args := map[string]any{"profile": "fmg", "limit": 100}
	devices, errors, assignments := 0, 0, 0
	for pages := 0; args != nil; pages++ {
		if pages > 30 {
			t.Fatal("cursor did not terminate")
		}
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "inventory_status", Arguments: args})
		if err != nil || result.IsError {
			t.Fatalf("page %d: %v %v", pages, result, err)
		}
		var out struct {
			inventory.Snapshot
			Next        map[string]any `json:"next"`
			Assignments []any          `json:"assignments"`
			Limit       int            `json:"limit"`
		}
		text := result.Content[0].(*mcp.TextContent).Text
		if err := json.Unmarshal([]byte(text), &out); err != nil || len(text) > capBytes || pages == 0 && out.Limit >= 100 {
			t.Fatalf("page %d size %d, limit %d: %v", pages, len(text), out.Limit, err)
		}
		for _, d := range out.Devices {
			if d.Name != fmt.Sprintf("edge-%04d", devices) {
				t.Fatalf("skipped %d", devices)
			}
			devices++
		}
		errors += len(out.Errors)
		assignments += len(out.Assignments)
		args = out.Next
	}
	if devices != 140 || errors != 14 || assignments != 421 {
		t.Fatalf("devices=%d errors=%d assignments=%d", devices, errors, assignments)
	}
}
