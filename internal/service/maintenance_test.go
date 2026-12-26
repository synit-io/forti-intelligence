package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type maintenanceManager struct {
	*deskManager
	scenario      string
	resources     []string
	targets       int
	failDiscovery bool
	duringCheck   func()
}

func (m *maintenanceManager) ListADOMs(ctx context.Context) ([]fortinet.ADOM, error) {
	if m.failDiscovery {
		return nil, errors.New("permission denied omit-me")
	}
	return m.deskManager.ListADOMs(ctx)
}

func (m *maintenanceManager) PackageStatusBatch(_ context.Context, adom string, targets []fortinet.PackageMember) (map[string]fortinet.PackageStatus, error) {
	m.targets += len(targets)
	if adom != forwardingADOM || m.scenario == "denied" {
		return nil, errors.New("denied omit-me")
	}
	result := map[string]fortinet.PackageStatus{}
	for _, v := range targets {
		device := v.Device
		if m.scenario == "foreign" {
			device = "omit-me"
		}
		result[v.Device+"/"+v.VDOM] = fortinet.PackageStatus{Device: device, VDOM: v.VDOM, Status: "modified"}
	}
	return result, nil
}
func (m *maintenanceManager) ProxyGet(_ context.Context, adom, device, vd, path string) (fortinet.ProxyResult, error) {
	m.resources = append(m.resources, path)
	if m.duringCheck != nil {
		m.duringCheck()
	}
	if m.scenario == "denied" {
		return fortinet.ProxyResult{}, errors.New("denied omit-me")
	}
	now := time.Now()
	reply := fortinet.ProxyResult{Device: device, ADOM: adom, VDOM: vd, ReadAt: now}
	if m.scenario == "foreign" {
		reply.Device = "omit-me"
	}
	switch path {
	case "/api/v2/monitor/system/status":
		reply.Data = map[string]any{"version": "7.6", "hostname": "omit-me"}
	case "/api/v2/monitor/license/status":
		reply.Data = map[string]any{"forticare": map[string]any{"account": "omit-me", "support": map[string]any{"enhanced": map[string]any{"expires": now.Add(24 * time.Hour).Unix()}}}, "fortiguard": map[string]any{"expires": now.Add(-time.Hour).Unix()}}
	case "/api/v2/monitor/system/available-certificates":
		if vd != "root" {
			return fortinet.ProxyResult{}, errors.New("wrong VDOM")
		}
		reply.Data = []any{map[string]any{"name": "omit-me", "valid_to": now.Add(-time.Hour).Unix(), "certificate": "omit-me"}, map[string]any{"name": "omit-me", "valid_to": now.Add(15 * 24 * time.Hour).Format(time.RFC3339)}}
		if m.scenario == "truncated" {
			reply.Raw = map[string]any{"limit_reached": true, "results": reply.Data}
		}
		if m.scenario == "wrong vdom" {
			reply.Data = []any{map[string]any{"vd": "blue", "valid_to": now.Add(-time.Hour).Unix()}}
		}
	case "/api/v2/monitor/system/ha-peer", "/api/v2/monitor/system/ha-checksums":
		reply.Data = []any{map[string]any{"serial_no": "FGT123", "checksum": "a"}, map[string]any{"serial_no": "FGT124", "checksum": "b"}}
	default:
		return fortinet.ProxyResult{}, fmt.Errorf("unexpected resource")
	}
	return reply, nil
}

type maintenanceAnalyzer struct {
	*focusAnalyzer
	scenario string
	calls    int
}

func (a *maintenanceAnalyzer) Read(_ context.Context, path string, _ map[string]any) (any, error) {
	a.calls++
	if a.scenario == "denied" {
		return nil, errors.New("denied omit-me")
	}
	switch path {
	case "/dvmdb/adom/test-adom-analyzer/device":
		row := map[string]any{"sn": "FGT123", "devname": "branch-log"}
		if a.scenario == "partial mapping" {
			return map[string]any{"results": []any{row}, "has_more": true}, nil
		}
		if a.scenario == "wrong adom" {
			row["adom"] = "test-adom-other"
		}
		return []any{row}, nil
	case "/logview/adom/test-adom-analyzer/logstats":
		row := map[string]any{"devname": "branch-log", "serial": "FGT123", "lastlog": time.Now().Add(-2 * time.Hour).Unix(), "details": "omit-me"}
		switch a.scenario {
		case "foreign":
			row["serial"] = "FGT789"
		case "bad response":
			return map[string]any{"message": "invalid omit-me"}, nil
		case "different name":
			row["devname"] = "other"
		case "missing":
			return []any{}, nil
		case "recent":
			row["lastlog"] = time.Now().Add(-time.Minute).Unix()
		case "duplicate":
			return []any{row, row}, nil
		case "truncated":
			return map[string]any{"results": []any{row}, "has_more": true}, nil
		}
		return []any{row}, nil
	}
	return nil, errors.New("unexpected analyzer read")
}

func maintenanceFixture(t *testing.T, scenario string) (*Service, *maintenanceManager, *maintenanceAnalyzer) {
	t.Helper()
	app, base, faz := adminFlowFixture(t)
	app.cfg.Profiles[0].ADOMs = []string{forwardingADOM}
	app.cfg.Profiles[0].URL = "https://omit-me.invalid"
	app.cfg.Profiles[1].Timezone = "Europe/Berlin"
	app.cfg.Profiles[1].Headers = map[string]string{"custom": "omit-me"}
	base.devices[forwardingADOM][0].ConfigStatus = "insync"
	app.store.Refresh(t.Context())
	mgr := &maintenanceManager{deskManager: base, scenario: scenario}
	a := &maintenanceAnalyzer{focusAnalyzer: faz, scenario: scenario}
	app.managers["fmg"], app.analyzers["faz"] = mgr, a
	return app, mgr, a
}

func TestMaintenanceOptionalChecks(t *testing.T) {
	for _, scenario := range []string{"normal", "denied", "partial mapping", "wrong adom", "bad response", "different name", "foreign", "missing", "duplicate", "truncated", "wrong vdom", "recent", "selective", "missing vdom"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, a := maintenanceFixture(t, scenario)
			q := InventoryQuery{View: "exceptions", Profile: "fmg", ADOM: forwardingADOM, LogProfile: "faz", LogADOM: "test-adom-analyzer", Checks: MaintenanceChecks}
			if scenario == "selective" {
				q.Checks = []string{"logging"}
			}
			if scenario == "missing vdom" {
				q.CertificateVDOM = "blue"
			}
			page, err := app.InventoryExceptions(t.Context(), q, 0)
			if err != nil {
				t.Fatal(err)
			}
			checkProjection(t, page)
			if len(page.Exceptions) != 1 {
				t.Fatal(page)
			}
			d := page.Exceptions[0]
			if scenario == "selective" {
				if len(m.resources) != 0 || m.targets != 0 || a.calls != 2 || !slices.Equal(d.Findings, []string{"logging_gap"}) {
					t.Fatal(page)
				}
				return
			}
			if scenario == "normal" {
				for _, key := range []string{"logging_gap", "support_expiring", "certificate_expired", "certificate_expiring", "package_out_of_sync", "ha_mismatch"} {
					if page.PageCounts[key] != 1 {
						t.Fatalf("missing %s: %v", key, page)
					}
				}
				if page.Partial || len(d.Unavailable) != 0 || len(m.resources) != 5 || m.targets != 1 || page.Observations["fgt"]["monitor"] != "readable" || page.PageCounts["support_expired"] != 0 {
					t.Fatal(page)
				}
			}
			if scenario == "foreign" || scenario == "denied" {
				if len(d.Findings) > 0 || len(d.Unavailable) != len(MaintenanceChecks) || !page.Partial {
					t.Fatal(page)
				}
			}
			if slices.Contains([]string{"duplicate", "truncated", "recent", "partial mapping", "wrong adom", "bad response", "different name"}, scenario) {
				if slices.Contains(d.Findings, "logging_gap") || slices.Contains(d.Unavailable, "logging") != (scenario != "recent") {
					t.Fatal(page)
				}
			}
			if scenario == "missing" && (!slices.Contains(d.Findings, "logging_gap") || !slices.Contains(d.Unavailable, "logging")) {
				t.Fatal(page)
			}
			if scenario == "missing vdom" || scenario == "truncated" || scenario == "wrong vdom" {
				if !slices.Contains(d.Unavailable, "certificates") || slices.Contains(d.Findings, "certificate_expired") {
					t.Fatal(page)
				}
			}
		})
	}
}

func TestMaintenancePagingAndReadBounds(t *testing.T) {
	app, m, a := maintenanceFixture(t, "normal")
	m.devices[forwardingADOM] = nil
	for i := range 12 {
		d := fortinet.Device{Name: fmt.Sprintf("branch-%02d", i), Profile: "fmg", ADOM: forwardingADOM, Serial: fmt.Sprintf("FGT%03d", i), VDOMs: []string{"root", "v1", "v2", "v3", "v4"}, ConfigStatus: "insync", ConnectionStatus: "up"}
		if i == 7 {
			d.ConfigStatus = "outofsync"
		}
		if i == 11 {
			d.ConnectionStatus = "down"
		}
		m.devices[forwardingADOM] = append(m.devices[forwardingADOM], d)
	}
	app.store.Refresh(t.Context())
	q := InventoryQuery{View: "exceptions", Limit: 6}
	first, err := app.InventoryExceptions(t.Context(), q, 0)
	if err != nil || first.Next == nil || first.Scanned != 6 || len(first.Exceptions) != 0 || first.TotalDevices != 12 || len(first.Profiles) != 2 {
		t.Fatal(err, first)
	}
	checkProjection(t, first)
	if !first.Profiles[0].Default || !first.Profiles[1].Default || first.Profiles[1].Timezone != "Europe/Berlin" || !slices.Equal(first.Profiles[1].AllowedADOMs, []string{"test-adom-analyzer"}) {
		t.Fatal(first.Profiles)
	}
	last, err := app.InventoryExceptions(t.Context(), *first.Next, 0)
	if err != nil || last.Next != nil || last.PageCounts["out_of_sync"] != 1 || last.PageCounts["offline"] != 1 || a.calls != 0 || len(m.resources) != 0 || m.targets != 0 {
		t.Fatal(err, last)
	}
	exact, err := app.InventoryExceptions(t.Context(), InventoryQuery{View: "exceptions", Device: "branch-07"}, 0)
	if err != nil || exact.TotalDevices != 1 || exact.PageCounts["out_of_sync"] != 1 || len(exact.Profiles) != 1 || exact.Profiles[0].Name != "fmg" {
		t.Fatal("exact device must only include its manager profile", err, exact)
	}
	q = InventoryQuery{View: "exceptions", Profile: "fmg", ADOM: forwardingADOM, Checks: []string{"packages", "support"}, Limit: 92}
	checked, err := app.InventoryExceptions(t.Context(), q, 0)
	if err != nil || checked.Limit != 5 || len(m.resources) != 5 || m.targets != 20 || !checked.Partial || checked.Next == nil || checked.Next.Offset != 5 || checked.Next.Checks[0] != "packages" {
		t.Fatal(err, checked)
	}
	app.store.Refresh(t.Context())
	restart, err := app.InventoryExceptions(t.Context(), *checked.Next, 0)
	if err != nil || !restart.RestartRequired || restart.Next == nil || restart.Next.Offset != 0 || len(m.resources) != 5 || m.targets != 20 {
		t.Fatal(err, restart)
	}
	q = InventoryQuery{View: "exceptions", Profile: "fmg", ADOM: forwardingADOM}
	for i := range m.devices[forwardingADOM] {
		m.devices[forwardingADOM][i].ConnectionStatus = "down"
	}
	app.store.Refresh(t.Context())
	seen := map[string]bool{}
	for {
		page, err := app.InventoryExceptions(t.Context(), q, 1200)
		b, _ := json.Marshal(page)
		if err != nil || len(b) > 1200 || page.Scanned > 6 {
			t.Fatalf("page %d %v %v", len(b), err, page)
		}
		for _, row := range page.Exceptions {
			if seen[row.Device] {
				t.Fatal("duplicate device")
			}
			seen[row.Device] = true
		}
		if page.Next == nil {
			break
		}
		q = *page.Next
	}
	if len(seen) != 12 {
		t.Fatal("skipped a device")
	}
}

func TestMaintenanceValidationAndAnalyzerOnly(t *testing.T) {
	app, m, a := maintenanceFixture(t, "normal")
	for _, q := range []InventoryQuery{
		{IncludeRaw: true}, {Offset: 2}, {Checks: []string{}}, {Checks: []string{"logging"}},
		{Profile: "fmg", ADOM: forwardingADOM, Checks: []string{"monitor", "monitor"}},
		{Profile: "fmg", ADOM: forwardingADOM, Checks: []string{"unknown"}},
		{Profile: "fmg", ADOM: forwardingADOM, Checks: []string{"support"}, ExpiryDays: 400},
		{Profile: "fmg", ADOM: forwardingADOM, Checks: []string{"logging"}, LogProfile: "faz", LogADOM: "test-adom-other"},
		{Profile: "fmg", ADOM: "test-adom-other", Checks: []string{"support"}},
	} {
		q.View = "exceptions"
		if _, err := app.InventoryExceptions(t.Context(), q, 0); err == nil {
			t.Fatalf("accepted %v", q)
		}
	}
	if len(m.resources) != 0 || m.targets != 0 || a.calls != 0 {
		t.Fatal("invalid selectors dispatched")
	}
	app.store = nil
	app.cfg.Profiles = app.cfg.Profiles[1:]
	app.managers = nil
	for _, profile := range []string{"", "faz"} {
		page, err := app.InventoryExceptions(t.Context(), InventoryQuery{View: "exceptions", Profile: profile}, 0)
		if err != nil || len(page.Profiles) != 1 || page.Profiles[0].Product != config.ProductFortiAnalyzer || !page.Partial || page.TotalDevices != 0 || a.calls != 0 {
			t.Fatal(err, page)
		}
		checkProjection(t, page)
		if b, _ := json.Marshal(page); strings.Contains(string(b), "https://") {
			t.Fatal("serialized connection URL")
		}
	}
}

func TestMaintenanceRetainedAndChangingSnapshot(t *testing.T) {
	app, m, _ := maintenanceFixture(t, "normal")
	m.devices[forwardingADOM][0].ConnectionStatus = "down"
	app.store = inventory.NewStore(app.managers, time.Hour, 2)
	current := app.store.Refresh(t.Context())
	if len(current.UnavailableDevices) != 1 {
		t.Fatal("expected current offline notice")
	}
	m.failDiscovery = true
	app.store.Refresh(t.Context())
	q := InventoryQuery{View: "exceptions", Profile: "fmg", ADOM: forwardingADOM}
	page, err := app.InventoryExceptions(t.Context(), q, 0)
	if err != nil || !page.Partial || len(page.Failures) != 1 || page.PageCounts["retained"] != 1 || page.PageCounts["last_known_offline"] != 1 || page.PageCounts["offline"] != 0 || !page.Exceptions[0].StatusAsOf.Equal(current.UnavailableDevices[0].StatusAsOf) {
		t.Fatal(page, err)
	}
	checkProjection(t, page)
	m.failDiscovery = false
	m.devices[forwardingADOM][0].ConnectionStatus = "up"
	app.store.Refresh(t.Context())
	m.duringCheck = func() { app.store.Refresh(t.Context()) }
	q.Checks = []string{"monitor"}
	page, err = app.InventoryExceptions(t.Context(), q, 0)
	if err != nil || !page.RestartRequired || page.Next == nil || page.Next.Offset != 0 || page.Observations != nil || len(m.resources) != 1 {
		t.Fatal(page, err)
	}
}

func TestMaintenanceFreshScopesAndExpiryBoundaries(t *testing.T) {
	now := time.Now()
	view := inventory.Snapshot{GeneratedAt: now, Errors: []inventory.RefreshError{{Profile: "fmg", Stage: "refresh"}}}
	d := fortinet.Device{Profile: "fmg", ADOM: forwardingADOM, Name: "fgt", DataAsOf: now.Add(time.Second)}
	if discoveryRetained(view, d) {
		t.Fatal("a profile timeout marked a freshly read device as retained")
	}
	d.RoutesAsOf = now.Add(-time.Hour)
	if !discoveryRetained(view, d) {
		t.Fatal("missing retained routes")
	}
	var item deviceException
	result, ok := item.expiry("support", []time.Time{{}, now, now.Add(24 * time.Hour), now.Add(24*time.Hour + time.Second)}, now, 1)
	if ok || result["unknown"] != 1 || result["expired"] != 1 || result["expiring"] != 1 || result["earliest_expiry"] != now {
		t.Fatal(result)
	}
}
