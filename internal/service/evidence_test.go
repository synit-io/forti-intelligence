package service

import (
	"context"
	"errors"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func TestFreshInterfaceMembership(t *testing.T) {
	app, m := toolFixture(t)
	app.store = inventory.NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
	for _, fresh := range []bool{false, true} {
		if data, err := app.GetInterfaces(t.Context(), "fmg", "test-adom-other", "fgt", "", false, fresh); err == nil || data != nil {
			t.Errorf("unverified membership returned %v", data)
		}
	}
	if m.interfaceReads.Load() != 0 {
		t.Error("unscoped read before membership check")
	}
	if _, err := app.GetInterfaces(t.Context(), "fmg", "test-adom-branch", "fgt", "", false, true); err != nil {
		t.Fatal(err)
	}
	app.store.Refresh(t.Context())
	original := m.devices["test-adom-branch"][0]
	m.devices["test-adom-branch"] = nil
	if data, err := app.GetInterfaces(t.Context(), "fmg", "", "fgt", "", false, true); err == nil || data != nil {
		t.Error("stale inventory proved membership")
	}
	m.devices["test-adom-branch"] = []fortinet.Device{original, original}
	if data, err := app.GetInterfaces(t.Context(), "fmg", "test-adom-branch", "fgt", "", false, true); err == nil || data != nil {
		t.Error("ambiguous device returned interfaces")
	}
}

func TestDeviceReplacementInvalidatesMonitorAndInstallStatus(t *testing.T) {
	app, m, _ := deskFixture(t)
	for i := range 2 {
		if _, err := app.GetVPNStatus(t.Context(), DeviceScope{Device: "fgt"}); err != nil {
			t.Fatal(err)
		}
		if _, err := app.GetPackageInstallStatus(t.Context(), DeviceScope{Device: "fgt", VDOM: "root"}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			m.devices["test-adom-branch"][0].Serial = "replacement"
			app.store.Refresh(t.Context())
		}
	}
	if m.proxyCalls.Load() != 4 || m.statusCalls.Load() != 2 {
		t.Errorf("reused old serial: monitors=%d statuses=%d", m.proxyCalls.Load(), m.statusCalls.Load())
	}
}

type evidenceManager struct {
	*fakeManager
	fail string
}

func (m *evidenceManager) ListInterfacesBatch(_ context.Context, adom string, devices []string) (map[string]fortinet.InterfaceBatchResult, error) {
	results := map[string]fortinet.InterfaceBatchResult{}
	for _, d := range devices {
		r := fortinet.InterfaceBatchResult{Interfaces: append([]fortinet.Interface(nil), m.interfaces[adom+"/"+d]...)}
		if d == "fgt" {
			switch m.fail {
			case "zones", "root-only":
				if m.fail == "root-only" {
					r.FailedZoneVDOMs = []string{"root"}
				}
				r.ZoneError = errors.New("zone read failed")
				r.Interfaces[0].Zone = ""
			case "interfaces":
				r.InterfaceError = errors.New("interface read failed")
				r.Interfaces = nil
			}
		}
		results[d] = r
	}
	return results, nil
}

func (m *evidenceManager) ListRoutesBatch(_ context.Context, _ string, targets []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	out := map[string]fortinet.RouteBatchResult{}
	for _, target := range targets {
		r := fortinet.RouteBatchResult{}
		if m.fail == "root-only" {
			r = fortinet.RouteBatchResult{Err: errors.New("root routes failed"), FailedVDOMs: []string{"root"}, PolicyOK: true, SDWANOK: true, Routes: []fortinet.Route{{VDOM: "blue", Destination: "192.0.2.0/24", Interface: "wan"}}}
		}
		if target.Device == "fgt" && m.fail == "routes" {
			r.Err = errors.New("route read failed")
		}
		out[target.Device] = r
	}
	return out, nil
}

func TestPolicyEvidenceLossAndRecovery(t *testing.T) {
	rule := lanToWAN(44, "accept", "ALL")
	rule.SourceInterfaces = []string{"clients"}
	app, base := lookupFixture(t, []fortinet.FirewallPolicy{rule}, nil, nil)
	const adom = "test-adom-primary"
	base.devices[adom][0].Serial = "unit-a"
	base.interfaces[adom+"/fgt"][0].Zone = "clients"
	base.devices[adom] = append(base.devices[adom], fortinet.Device{Name: "other", Serial: "unit-b", VDOMs: []string{"root"}})
	base.interfaces[adom+"/other"] = base.interfaces[adom+"/fgt"]
	base.packages[adom][0].Members = append(base.packages[adom][0].Members, fortinet.PackageMember{Device: "other", VDOM: "root"})
	m := &evidenceManager{fakeManager: base}
	app.store = inventory.NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
	for _, stage := range []string{"zones", "", "zones", "interfaces", "routes", ""} {
		m.fail = stage
		app.store.Refresh(t.Context())
		for _, device := range []string{"fgt", "other"} {
			out := lookup(t, app, PolicyLookupInput{Device: device, VDOM: "root", Protocol: "udp", DestinationPort: 53})
			if len(out.Decisions) != 1 {
				t.Fatalf("%s %s decisions=%v", stage, device, out.Decisions)
			}
			d := out.Decisions[0]
			if stage != "" && device == "fgt" {
				if out.Complete || (d.Confidence != "tentative" && d.Action != "unknown") || d.Action == "implicit_deny" {
					t.Errorf("%s produced complete=%v decision=%+v", stage, out.Complete, d)
				}
			} else if !out.Complete || d.Action != "accept" || d.Confidence == "tentative" {
				t.Errorf("%s %s lost verified decision: %+v", stage, device, d)
			}
		}
	}
}

func TestPartialVDOMReadsLeaveOtherVerdictsAndRoutesIntact(t *testing.T) {
	rule := lanToWAN(44, "accept", "ALL")
	rule.SourceInterfaces = []string{"clients"}
	app, base := lookupFixture(t, []fortinet.FirewallPolicy{rule}, nil, nil)
	const adom = "test-adom-primary"
	base.devices[adom][0].VDOMs = []string{"root", "blue"}
	base.interfaces[adom+"/fgt"][0].Zone = "clients"
	for _, iface := range base.interfaces[adom+"/fgt"] {
		iface.VDOM = "blue"
		base.interfaces[adom+"/fgt"] = append(base.interfaces[adom+"/fgt"], iface)
	}
	base.packages[adom][0].Members = append(base.packages[adom][0].Members, fortinet.PackageMember{Device: "fgt", VDOM: "blue"})
	m := &evidenceManager{fakeManager: base, fail: "root-only"}
	app.store = inventory.NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
	d := app.store.Refresh(t.Context()).Devices[0]
	if len(d.Routes) != 1 || d.Routes[0].VDOM != "blue" {
		t.Fatal("unaffected route discarded")
	}
	for _, vdom := range []string{"root", "blue"} {
		out := lookup(t, app, PolicyLookupInput{Device: "fgt", VDOM: vdom, Protocol: "udp", DestinationPort: 53})
		if len(out.Decisions) != 1 || out.Complete != (vdom == "blue") || (vdom == "root" && out.Decisions[0].Action != "unknown") || (vdom == "blue" && out.Decisions[0].Action != "accept") {
			t.Errorf("VDOM %s verdicts %+v, complete=%v", vdom, out.Decisions, out.Complete)
		}
	}
}
