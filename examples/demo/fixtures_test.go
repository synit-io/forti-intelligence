package main

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func TestIncompleteEvidence(t *testing.T) {
	for _, test := range []struct {
		name       string
		change     func(*manager, *analyzer)
		translated bool
		skipSearch bool
	}{
		{name: "missing session", change: func(m *manager, _ *analyzer) { m.sessions = m.sessions[1:] }},
		{name: "ambiguous session", change: func(m *manager, _ *analyzer) { m.sessions = append(m.sessions, m.sessions[0]) }},
		{name: "missing core denial", translated: true, change: func(_ *manager, a *analyzer) { a.events = append(a.events[:1], a.events[2:]...) }},
		{name: "ambiguous core identity", translated: true, skipSearch: true, change: func(_ *manager, a *analyzer) {
			a.devices = append(a.devices, map[string]any{"sn": "DEMO-OTHER", "devname": core})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, a := manager{sessions: connections()}, demoAnalyzer()
			test.change(&m, &a)
			_, app := demoService(t.Context(), m, a)
			out, err := app.Investigate(t.Context(), service.InvestigateInput{
				SourceIP: clientA, SourcePort: 54321, DestinationIP: serverIP, DestinationPort: 443,
				Protocol: "tcp", TraceNAT: true, PerHopLogs: true,
			})
			if err != nil || len(out.Hops) != 2 {
				t.Fatalf("trace: %v %+v", err, out)
			}
			first, last := out.Hops[0], out.Hops[1]
			if first.Logs == nil || first.Logs.Count != 1 || last.Policy == nil || len(last.Policy.Decisions) != 1 {
				t.Fatalf("unaffected evidence missing: %+v", out.Hops)
			}
			if test.skipSearch {
				if last.Logs != nil || !strings.Contains(strings.Join(last.Errors, " "), "no unique serial") {
					t.Fatalf("ambiguous device must skip search: %+v", last)
				}
			} else if last.Logs == nil || !last.Logs.Complete || last.Logs.Count != 0 {
				t.Fatalf("unrelated denial attached: %+v", last.Logs)
			}
			if !test.translated {
				if first.Route.Translation != nil || !strings.Contains(strings.Join(first.Route.Notes, " "), "Translation remains unknown") ||
					last.Policy.Query.SourceIP != clientA || last.Policy.Decisions[0].PolicyID != 8 {
					t.Fatalf("unverified translation used: %+v", out.Hops)
				}
			} else if first.Route.Translation == nil || last.Policy.Decisions[0].PolicyID != 9 {
				t.Fatalf("lost predicted denial: %+v", out.Hops)
			}
		})
	}
}

func TestLogScopeAndTime(t *testing.T) {
	a := demoAnalyzer()
	end := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	q := fortinet.LogSearchRequest{
		ADOM: logADOM, Device: core, LogType: "traffic", StartTime: end.Add(-time.Minute), EndTime: end, Limit: 25,
		Filter: `srcip="172.16.0.1" AND dstip="10.30.0.20" AND dstport=443 AND srcport=45000 AND proto=6 AND vd="root"`,
	}
	logs, err := a.SearchLogs(t.Context(), q)
	if err != nil || logs.Count != 1 {
		t.Fatalf("expected one scoped event: %+v %v", logs, err)
	}
	for from, to := range map[string]string{"root": "other", "proto=6": "proto=17", "45000": "54321", "443": "80", serverIP: clientB, branchIP: clientA} {
		bad := q
		bad.Filter = strings.Replace(q.Filter, from, to, 1)
		logs, err := a.SearchLogs(t.Context(), bad)
		if err != nil || logs.Count != 0 {
			t.Errorf("unexpected log for %s: %+v %v", bad.Filter, logs, err)
		}
	}
	q.StartTime = end.Add(-time.Second)
	if logs, err := a.SearchLogs(t.Context(), q); err != nil || logs.Count != 0 {
		t.Fatalf("out-of-window event: %+v %v", logs, err)
	}
}

func TestDemoFlowSchema(t *testing.T) {
	schema := demoTools()["investigate_traffic"]
	base := map[string]any{"source_ip": clientA, "destination_ip": serverIP, "destination_port": 443, "protocol": "TCP"}
	if err := schema.Validate(base); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{
		"source_ip": "10.1.0.12", "destination_ip": "example.invalid", "destination_port": 80, "protocol": "udp",
		"source_port": 54322, "trace_nat": true, "per_hop_logs": true, "url": "https://example.invalid", "include_logs": true,
		"adom": "test-adom-other", "device": core, "detail": "unknown", "log_end": "2026-01-01T00:00:00Z",
	} {
		args := maps.Clone(base)
		args[k] = v
		if err := schema.Validate(args); err == nil {
			t.Errorf("accepted %s=%v", k, v)
		}
	}
}
