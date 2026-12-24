package service

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type traceManager struct {
	*multiRouteManager
	sessions map[string][]any
	raw      any
}

func (m *traceManager) ProxyGet(_ context.Context, adom, device, vdom, resource string) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{ADOM: adom, Device: device, VDOM: vdom, Resource: resource, Data: m.sessions[device], Raw: m.raw}, nil
}

func traceFixture(t *testing.T) (*Service, *traceManager, InvestigateInput) {
	t.Helper()
	app := twoHopFixture(t)
	m := &traceManager{multiRouteManager: app.managers["fmg"].(*multiRouteManager), sessions: map[string][]any{}}
	const adom = "test-adom-primary"
	devices := m.devices[adom]
	for i := range devices {
		devices[i].Serial = "serial-" + devices[i].Name
	}
	hub := m.routed["hub"]
	hub.Routes = append(hub.Routes, fortinet.Route{VDOM: "root", Destination: "10.1.0.0/24", Interface: "transit", Gateway: "172.16.0.1"})
	m.routed["hub"] = hub
	m.packages = map[string][]fortinet.PolicyPackage{adom: {{Name: "test-package", Members: []fortinet.PackageMember{{Device: "branch", VDOM: "root"}, {Device: "hub", VDOM: "root"}}}}}
	app.managers["fmg"] = m
	app.store.Refresh(t.Context())
	m.sessions["branch"] = []any{map[string]any{"src": "10.1.0.10", "dst": "192.0.2.1", "sport": 55001, "dport": 443, "proto": 6, "snat": "172.16.0.1", "snat_port": 45000, "dnat": "198.51.100.55", "dnat_port": 8443}}
	return app, m, InvestigateInput{Device: "branch", SourceIP: "10.1.0.10", DestinationIP: "192.0.2.1", SourcePort: 55001, DestinationPort: 443, Protocol: "tcp"}
}

func TestTraceNATDownstream(t *testing.T) {
	app, m, in := traceFixture(t)
	in.TraceNAT = true
	out, err := app.Investigate(t.Context(), in)
	if err != nil || len(out.Hops) != 2 {
		t.Fatalf("path %v %v", out.Route.Path, err)
	}
	first, next := out.Hops[0], out.Hops[1]
	tr := first.Route.Translation
	if tr == nil || tr.Before.SourceIP != in.SourceIP || tr.After.SourceIP != "172.16.0.1" || tr.After.DestinationIP != "198.51.100.55" || *next.Route.Flow != tr.After || out.Route.Path.End != "destination_connected" {
		t.Fatalf("translation=%+v path=%+v", tr, out.Route.Path)
	}
	if next.Policy == nil || next.Policy.Query.SourcePort != 45000 || next.Policy.Query.DestinationPort != 8443 || next.Policy.Query.SourceIP != tr.After.SourceIP || next.Policy.Query.DestinationIP != tr.After.DestinationIP {
		t.Fatalf("downstream policy=%+v", next.Policy)
	}
	m.sessions["branch"] = append(m.sessions["branch"], m.sessions["branch"][0])
	out, err = app.Investigate(t.Context(), in)
	if err != nil || len(out.Hops) != 2 || out.Hops[0].Route.Translation != nil || out.Hops[1].Route.Flow.SourceIP != in.SourceIP || len(out.Hops[0].Route.Notes) == 0 {
		t.Fatalf("ambiguous session: %+v %v", out.Route.Path, err)
	}
}

func TestTraceReturnPath(t *testing.T) {
	app, _, in := traceFixture(t)
	in.IncludeReturnPath = true
	out, err := app.Investigate(t.Context(), in)
	r := out.ReturnPath
	if err != nil || r == nil || r.ReturnPath != nil || len(r.Hops) != 2 || r.Hops[0].Route.Device != "hub" || r.Hops[1].Route.Device != "branch" || r.Route.Path.End != "destination_connected" {
		t.Fatalf("reply=%+v err=%v", r, err)
	}
	if r.Policy == nil || r.Policy.Query.SourceIP != in.DestinationIP || r.Policy.Query.DestinationPort != in.SourcePort || r.Policy.Query.SourcePort != 443 || r.Policy.Query.SourceInterface != "wan" {
		t.Fatalf("reply policy=%+v", r.Policy)
	}
	if compact := CompactInvestigate(in, out); compact.ReturnPath == nil || len(compact.ReturnPath.Hops) != 2 || compact.Coverage.ReturnPath == "not checked" {
		t.Fatal("compact lost reply")
	}
}

func TestTracePerHopLogs(t *testing.T) {
	app, _, in := traceFixture(t)
	analyzer := &focusAnalyzer{devices: []map[string]any{{"sn": "serial-branch", "devname": "logged-branch"}, {"sn": "serial-hub", "devname": "logged-hub"}}}
	var calls []fortinet.LogSearchRequest
	analyzer.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
		calls = append(calls, q)
		return fortinet.LogSearchResult{Device: q.Device, Filter: q.Filter, Complete: true, Count: 1}, nil
	}
	app.cfg.Profiles = append(app.cfg.Profiles, config.ProfileConfig{Name: "faz", Product: config.ProductFortiAnalyzer, ADOMs: []string{"test-adom-logs"}})
	app.analyzers = map[string]fortinet.Analyzer{"faz": analyzer}
	in.TraceNAT, in.PerHopLogs, in.IncludeLogs = true, true, true
	out, err := app.Investigate(t.Context(), in)
	if err != nil || len(calls) != 2 || out.Logs != nil || out.Hops[1].Logs == nil {
		t.Fatalf("calls=%v errors=%v err=%v", calls, out.Errors, err)
	}
	if calls[0].Device != "logged-branch" || calls[1].Device != "logged-hub" || !strings.Contains(calls[1].Filter, "srcport=45000") || !strings.Contains(calls[1].Filter, `vd="root"`) || calls[1].ADOM != "test-adom-logs" {
		t.Errorf("scopes=%v", calls)
	}
}

func TestTraceUnverifiedHopSkipsLogs(t *testing.T) {
	app, _, in := traceFixture(t)
	analyzer := &focusAnalyzer{devices: []map[string]any{{"sn": "serial-branch", "devname": "shared"}, {"sn": "serial-hub", "devname": "shared"}}}
	analyzer.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
		t.Errorf("unexpected broad search: %v", q)
		return fortinet.LogSearchResult{}, nil
	}
	app.cfg.Profiles = append(app.cfg.Profiles, config.ProfileConfig{Name: "faz", Product: config.ProductFortiAnalyzer})
	app.analyzers = map[string]fortinet.Analyzer{"faz": analyzer}
	in.PerHopLogs = true
	out, err := app.Investigate(t.Context(), in)
	if err != nil || len(out.Hops) != 2 || len(out.Hops[1].Errors) == 0 || out.Hops[1].Logs != nil {
		t.Fatalf("errors=%v %v", out.Errors, err)
	}
}

func TestTraceVRFIsolation(t *testing.T) {
	app, m, _ := deskFixture(t)
	const key = "test-adom-branch/fgt"
	m.interfaces[key] = append(m.interfaces[key], fortinet.Interface{VDOM: "root", VRF: 7, Name: "blue", Networks: []string{"10.1.1.0/24"}})
	app.store.Refresh(t.Context())
	m.proxyOverride = func(string) (any, error) {
		return []any{map[string]any{"vrf": 7, "interface": "blue", "ip_mask": "10.1.1.0/24"}, map[string]any{"vrf": 0, "interface": "lan", "ip_mask": "10.1.1.0/24"}}, nil
	}
	q := RouteLookupInput{Device: "fgt", VDOM: "root", IP: "10.1.1.2", Live: true}
	snapshot := app.store.Snapshot()
	// deskFixture simulates a failed route read. Model a successful empty
	// static table here to isolate connected routes in each VRF.
	snapshot.Errors = nil
	snapshot.Devices = slices.Clone(snapshot.Devices)
	snapshot.Devices[0].DataError = ""
	snapshot.Devices[0].FailedRouteVDOMs = nil
	both, err := app.resolveRouteAddress(t.Context(), q, snapshot)
	if err != nil || !both.Ambiguous || len(both.Decisions) != 0 || both.Comparison.Status != "inconclusive" {
		t.Fatalf("mixed=%+v %v", both, err)
	}
	for vrf, want := range map[int]string{0: "lan", 7: "blue"} {
		q.VRF = &vrf
		v, err := app.resolveRouteAddress(t.Context(), q, snapshot)
		if err != nil || len(v.Decisions) != 1 || v.Decisions[0].VRF != vrf || v.Decisions[0].EgressInterfaces[0] != want || len(v.LiveRoute.Matches) != 1 || *v.LiveRoute.Matches[0].VRF != vrf || v.Comparison.Status != "match" {
			t.Fatalf("vrf %d: %+v %+v %v", vrf, v.Decisions, v.Comparison, err)
		}
	}
}

func TestTraceRouteComparison(t *testing.T) {
	app, m, _ := deskFixture(t)
	m.proxyOverride = func(string) (any, error) {
		return []any{map[string]any{"vrf": 0, "interface": "wan", "ip_mask": "0.0.0.0/0", "gateway": "192.0.2.1"}}, nil
	}
	q := RouteLookupInput{Device: "fgt", VDOM: "root", IP: "10.1.1.2", Live: true}
	incomplete, err := app.ResolveRoute(t.Context(), q)
	if err != nil || incomplete.Comparison.Status != "inconclusive" {
		t.Fatal("failed static route read treated as definitive")
	}
	snapshot := app.store.Snapshot()
	snapshot.Errors = nil
	snapshot.Devices = slices.Clone(snapshot.Devices)
	snapshot.Devices[0].DataError = ""
	snapshot.Devices[0].FailedRouteVDOMs = nil
	out, err := app.resolveRouteAddress(t.Context(), q, snapshot)
	c := out.Comparison
	if err != nil || c == nil || c.Status != "different" || c.Profile != "fmg" || c.ADOM != "test-adom-branch" || c.ConfiguredAt.IsZero() || c.InstalledAt.IsZero() || strings.Join(c.Differences, ",") != "prefix,next_hops" {
		t.Fatalf("comparison=%+v %v", c, err)
	}
	again, _ := app.ResolveRoute(t.Context(), q)
	if !again.Comparison.InstalledAt.Equal(c.InstalledAt) {
		t.Fatal("cache hit changed observation time")
	}
	out.LiveRoute.Status = "partial"
	if compareRoutes(out).Status != "inconclusive" {
		t.Fatal("partial monitor treated as definitive")
	}
}

func TestTraceReplyUsesInverseTranslation(t *testing.T) {
	app, _, in := traceFixture(t)
	in.IncludeReturnPath, in.TraceNAT = true, true
	out, err := app.Investigate(t.Context(), in)
	r := out.ReturnPath
	if err != nil || r == nil || len(r.Hops) != 2 {
		t.Fatalf("reply=%+v err=%v", r, err)
	}
	tr := r.Hops[1].Route.Translation
	if tr == nil || tr.Source != "inferred_inverse_session" || tr.Before.SourcePort != 8443 || tr.Before.DestinationPort != 45000 || tr.After.DestinationIP != in.SourceIP || tr.After.DestinationPort != in.SourcePort || r.Route.Path.End != "destination_connected" {
		t.Fatalf("translation=%+v path=%+v", tr, r.Route.Path)
	}
}

func TestTraceVRFBoundary(t *testing.T) {
	app := twoHopFixture(t)
	snapshot := app.store.Snapshot()
	for i, d := range snapshot.Devices {
		if d.Name == "hub" {
			snapshot.Devices[i].Interfaces = append([]fortinet.Interface(nil), d.Interfaces...)
			snapshot.Devices[i].Interfaces[0].VRF = 3
		}
	}
	zero := 0
	out, err := app.resolveRouteAddress(t.Context(), RouteLookupInput{Device: "branch", VDOM: "root", IP: "192.0.2.1", Follow: true, VRF: &zero}, snapshot)
	if err != nil || out.Path.End != "vrf_boundary" || len(out.Path.Hops) != 1 {
		t.Fatalf("path=%+v err=%v", out.Path, err)
	}
}

func TestTracePolicyComparisonTime(t *testing.T) {
	app, _, _ := deskFixture(t)
	calls := 0
	read := func() (fortinet.ProxyResult, error) { calls++; return fortinet.ProxyResult{}, nil }
	first, err := app.cachedPolicyLookup(t.Context(), "trace", read)
	again, err2 := app.cachedPolicyLookup(t.Context(), "trace", read)
	if err != nil || err2 != nil || calls != 1 || first.ReadAt.IsZero() || !again.ReadAt.Equal(first.ReadAt) {
		t.Fatal("cached policy lookup lost its read time")
	}
}

func TestTraceSessionVRFRequired(t *testing.T) {
	app, m, in := traceFixture(t)
	zero := 0
	in.TraceNAT, in.VRF = true, &zero
	for _, tc := range []struct {
		id   any
		want bool
	}{{nil, false}, {7, false}, {0, true}} {
		m.sessions["branch"][0].(map[string]any)["vrf"] = tc.id
		out, err := app.Investigate(t.Context(), in)
		if err != nil || len(out.Hops) == 0 || (out.Hops[0].Route.Translation != nil) != tc.want {
			t.Errorf("vrf=%v path=%+v err=%v", tc.id, out.Route.Path, err)
		}
	}
}

func TestTraceReplyMissesTranslation(t *testing.T) {
	app, m, in := traceFixture(t)
	m.sessions["branch"][0].(map[string]any)["snat"] = "172.16.0.99"
	in.IncludeReturnPath, in.TraceNAT = true, true
	out, err := app.Investigate(t.Context(), in)
	if err != nil || out.ReturnPath == nil || !strings.Contains(strings.Join(out.ReturnPath.Warnings, " "), "did not undo") {
		t.Fatalf("reply=%+v err=%v", out.ReturnPath, err)
	}
}

func TestTraceLogRowsMustMatchEachHop(t *testing.T) {
	app, _, in := traceFixture(t)
	analyzer := &focusAnalyzer{devices: []map[string]any{{"sn": "serial-branch", "devname": "logged-branch"}, {"sn": "serial-hub", "devname": "logged-hub"}}}
	app.cfg.Profiles = append(app.cfg.Profiles, config.ProfileConfig{Name: "faz", Product: config.ProductFortiAnalyzer, ADOMs: []string{"test-adom-logs"}})
	app.analyzers = map[string]fortinet.Analyzer{"faz": analyzer}
	analyzer.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
		source, destination, port, dport := in.SourceIP, in.DestinationIP, in.SourcePort, in.DestinationPort
		if q.Device == "logged-hub" {
			source, destination, port, dport = "172.16.0.1", "198.51.100.55", 45000, 8443
		}
		var rows []any
		for k, v := range map[string]any{"devname": "another-device", "vd": "other", "vdom": "other", "srcip": "192.0.2.31", "dstip": "192.0.2.45", "srcport": 45001, "dstport": 8080, "proto": 17, "devid": "other-serial", "adom": "test-adom-foreign", "ok": true} {
			r := map[string]any{"srcip": source, "dstip": destination, "srcport": port, "dstport": dport, "proto": 6, "devname": q.Device, "vd": "root"}
			r[k] = v
			rows = append(rows, r)
		}
		return fortinet.LogSearchResult{ADOM: q.ADOM, Device: q.Device, TaskID: "9", Complete: true, PageReadable: true, Count: len(rows), Records: rows, NextAction: &fortinet.LogNextAction{Kind: "next_page"}}, nil
	}
	in.IncludeLogs = true
	for _, perHop := range []bool{false, true} {
		in.TraceNAT, in.PerHopLogs = perHop, perHop
		out, err := app.Investigate(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		results := []*fortinet.LogSearchResult{out.Logs}
		if perHop {
			if len(out.Hops) != 2 {
				t.Fatalf("expected two hops, errors %v", out.Errors)
			}
			results = []*fortinet.LogSearchResult{out.Hops[0].Logs, out.Hops[1].Logs}
		}
		for _, r := range results {
			if r == nil || r.Complete || r.Count != 1 || len(recordsOf(r.Records)) != 1 || recordsOf(r.Records)[0]["ok"] != true || r.NextAction == nil || len(r.Warnings) == 0 {
				t.Fatalf("unverified rows attached to investigation: %+v", r)
			}
		}
	}
}
