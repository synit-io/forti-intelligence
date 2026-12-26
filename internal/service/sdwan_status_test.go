package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func TestSDWANEvidence(t *testing.T) {
	app, m := monitorFixture(t)
	d := sdwanDevice()
	d.Name, d.Profile, d.Serial = "fgt", "fmg", "FGT123"
	d.PolicyRoutes = nil
	d.SDWAN[0].Rules[0].Dst = []string{"all"}
	m.devices[d.ADOM] = []fortinet.Device{d}
	m.interfaces[d.ADOM+"/fgt"] = d.Interfaces
	app.store = inventory.NewStore(map[string]fortinet.Manager{"fmg": &multiRouteManager{fakeManager: m.fakeManager, routed: map[string]fortinet.Device{d.Name: d}}}, 0, 1)
	app.store.Refresh(t.Context())
	scope := DeviceScope{"fmg", d.ADOM, "fgt", "root"}
	current := ""
	m.proxyOverride = func(path string) (any, error) {
		switch {
		case strings.Contains(path, "system/interface"):
			return map[string]any{"wan1": map[string]any{"admin": "up", "link": true, "rx_errors": 3, "tx_errors": 0, "rx_dropped": 2, "tx_dropped": 0}, "wan2": map[string]any{"link": true}}, nil
		case strings.Contains(path, "health-check"):
			if current == "permission" {
				return nil, errors.New("permission denied")
			}
			return map[string]any{"internet": map[string]any{"wan1": map[string]any{"state": "alive", "sla_targets_met": false, "packet_loss": 15, "latency": 120, "jitter": 32, "server": "192.0.2.9", "timestamp": 123}}}, nil
		case strings.Contains(path, "sla-log"):
			return []any{map[string]any{"interface": "wan1", "state": "failed", "packetloss": 15}}, nil
		case strings.Contains(path, "firewall/session"):
			row := map[string]any{"src": "10.49.1.5", "dst": "203.0.113.12", "sport": 54321, "dport": 443, "proto": 6, "policyid": 4}
			if current != "missing" {
				row["dstintf"] = "wan2"
			}
			if current == "competing" {
				return []any{row, row}, nil
			}
			return []any{row}, nil
		}
		return nil, errors.New("unexpected read")
	}
	v, err := app.InterfacesWithLive(t.Context(), scope, false, false)
	if err != nil || len(v.(map[string]any)["live"].(map[string]any)["interfaces"].([]linkSample)) != 2 {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := app.InterfacesWithLive(t.Context(), DeviceScope{Device: "fgt"}, false, false); err == nil {
		t.Fatal("unscoped read")
	}
	run := func(q SDWANQuery) map[string]any {
		t.Helper()
		q.DeviceScope = scope
		v, err := app.GetSDWANStatus(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	member := run(SDWANQuery{Member: "wan1"})
	if len(member["links"].([]linkSample)) != 1 || member["links"].([]linkSample)[0].Link != true || len(member["health"].([]map[string]any)) != 1 || member["health"].([]map[string]any)[0]["sla_targets_met"] != false || member["sla"].([]map[string]any)[0]["state"] != "failed" || member["observed_selection"] != nil {
		t.Fatalf("%+v", member)
	}
	if missing := run(SDWANQuery{RuleID: 999}); missing["links"] != nil || missing["partial"] != true {
		t.Fatal("missing rule broadened scope")
	}
	if single := run(SDWANQuery{RuleID: 2}); len(single["members"].([]fortinet.SDWANMember)) != 1 || len(single["links"].([]linkSample)) != 1 {
		t.Fatal("unrelated members included")
	}
	rule := run(SDWANQuery{RuleID: 1})
	ordered := rule["eligible_members"].([]fortinet.SDWANMember)
	if len(ordered) != 2 || ordered[0].Interface != "wan2" || rule["observed_selection"] != nil {
		t.Fatal(rule)
	}
	for _, mode := range []string{"missing", "competing", "observed", "permission"} {
		current = mode
		flow := run(SDWANQuery{SourceIP: "10.49.1.5", DestinationIP: "203.0.113.12", Protocol: "tcp", SourcePort: 54321, DestinationPort: 443})
		if len(flow["eligible_members"].([]fortinet.SDWANMember)) != 2 {
			t.Fatalf("flow %+v", flow)
		}
		if mode == "missing" || mode == "competing" {
			if flow["observed_selection"] != nil || flow["partial"] != true {
				t.Fatal(flow)
			}
		} else if flow["observed_selection"] == nil || flow["observed_selection"].(map[string]any)["interface"] != "wan2" {
			t.Fatal(flow)
		}
		if mode == "permission" && (len(flow["health"].([]map[string]any)) != 0 || flow["partial"] != true) {
			t.Fatal(flow)
		}
	}
	before := m.proxyCalls.Load()
	for _, q := range []SDWANQuery{{DeviceScope: scope, RuleID: 1, Member: "wan1"}, {DeviceScope: scope, SourceIP: "10.49.1.5"}, {DeviceScope: scope, RuleID: -1}} {
		if _, err := app.GetSDWANStatus(t.Context(), q); err == nil || m.proxyCalls.Load() != before {
			t.Fatal("invalid selector triggered a read")
		}
	}
}

func TestCounterResetsRespectIdentityAndTime(t *testing.T) {
	app, _ := monitorFixture(t)
	m := monitorReads{app: app, DeviceScope: DeviceScope{Device: "fgt", VDOM: "root"}, serial: "FGT123", readAt: map[string]time.Time{}}
	now := time.Now()
	run := func(seconds int, count int) linkSample {
		m.readAt["interfaces"] = now.Add(time.Duration(seconds) * time.Second)
		return m.compareLinks([]linkSample{{Interface: "wan1", Counters: map[string]*int{"rx_errors": &count}}})[0]
	}
	if len(run(0, 40).Decreased) != 0 || len(run(30, 2).Decreased) != 1 || len(run(30, 2).Decreased) != 1 || len(run(60, 4).Decreased) != 0 {
		t.Fatal("counter comparison")
	}
	m.VDOM = "other"
	if !run(90, 0).Previous.IsZero() {
		t.Fatal("mixed scopes")
	}
	m.VDOM = "root"
	m.serial = "FGT456"
	if !run(120, 1).Previous.IsZero() {
		t.Fatal("mixed devices")
	}
	app.clearCaches()
	m.epoch = app.cacheEpoch.Load()
	if !run(150, 0).Previous.IsZero() {
		t.Fatal("retained after refresh")
	}
}
