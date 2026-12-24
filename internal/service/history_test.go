package service

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestIncidentHistory(t *testing.T) {
	base, manager, _ := deskFixture(t)
	const adom = "test-adom-branch"
	manager.devices[adom] = append(manager.devices[adom], fortinet.Device{Name: "core", Profile: "fmg", ADOM: adom, Serial: "FGT456", VDOMs: []string{"root"}})
	base.store.Refresh(t.Context())
	for _, scenario := range []string{"translated", "ambiguous", "partial", "missing port", "scope", "time", "foreign vdom", "foreign device", "other client", "incomplete", "full page", "missing mapping", "wrong inspection", "unreadable"} {
		t.Run(scenario, func(t *testing.T) {
			a := &focusAnalyzer{}
			m := &deskManager{fakeManager: manager.fakeManager}
			app := New(base.cfg, base.store, map[string]fortinet.Manager{"fmg": m}, map[string]fortinet.Analyzer{"faz": a})
			m.proxyOverride = func(string) (any, error) {
				return []any{map[string]any{"srcip": "10.1.0.10", "dstip": "10.30.0.20", "srcport": 54321, "dstport": 443, "proto": 6, "transip": "192.0.2.99", "transport": 60000}}, nil
			}
			scopes := []DeviceScope{{"fmg", adom, "fgt", "root"}, {"fmg", adom, "core", "root"}}
			a.devices = []map[string]any{{"devname": "branch-log", "sn": "FGT123"}, {"devname": "core-log", "sn": "FGT456"}}
			if scenario == "missing mapping" {
				a.devices = append(a.devices, a.devices[0])
			}
			at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			in := InvestigateInput{SourceIP: "10.1.0.10", DestinationIP: "10.30.0.20", SourcePort: 54321, DestinationPort: 443, Protocol: "tcp", LogProfile: "faz", LogADOM: "test-adom-analyzer", LogStart: at.Add(-time.Minute), LogEnd: at.Add(time.Minute)}
			calls := 0
			a.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
				calls++
				if q.StartTime != in.LogStart || q.EndTime != in.LogEnd || !strings.Contains(q.Filter, `vd="root"`) || q.ADOM != in.LogADOM {
					t.Fatalf("scope %v", q)
				}
				row := map[string]any{"logid": "00001", "eventtime": at.UnixNano(), "devname": q.Device, "vd": "root", "srcip": in.SourceIP, "srcport": in.SourcePort, "dstip": in.DestinationIP, "dstport": 443, "proto": 6, "sessionid": 10, "policyid": 44, "action": "accept", "trandisp": "snat", "transip": "172.16.0.1", "transport": 45000}
				if q.Device == "core-log" {
					if !strings.Contains(q.Filter, `srcip="172.16.0.1"`) || !strings.Contains(q.Filter, "srcport=45000") {
						t.Fatalf("wrong NAT %v", q)
					}
					row["srcip"], row["srcport"], row["sessionid"], row["policyid"], row["action"] = "172.16.0.1", 45000, 17, 9, "deny"
				}
				if q.LogType == "attack" {
					if !strings.Contains(q.Filter, "sessionid=") || !strings.Contains(q.Filter, "policyid=") {
						t.Fatal(q.Filter)
					}
					if scenario == "wrong inspection" {
						row["policyid"] = 22
					}
				}
				rows := []map[string]any{row}
				switch scenario {
				case "ambiguous":
					other := maps.Clone(row)
					other["transport"] = 45001
					rows = append(rows, other)
				case "missing port":
					delete(row, "transport")
				case "foreign vdom":
					row["vd"] = "blue"
				case "foreign device":
					row["devname"] = "core-log"
				case "other client":
					row["srcport"] = 54322
				case "incomplete":
					delete(row, "sessionid")
				case "full page":
					for len(rows) < q.Limit {
						rows = append(rows, row)
					}
				case "scope":
					row["devid"] = "FGT789"
				case "time":
					row["eventtime"] = at.Add(time.Hour).UnixNano()
				}
				return fortinet.LogSearchResult{Profile: "faz", ADOM: q.ADOM, Device: q.Device, LogType: q.LogType, Complete: scenario != "partial", TaskComplete: scenario != "partial", PageReadable: scenario != "unreadable", Count: len(rows), Records: rows}, nil
			}
			out, err := app.InvestigateHistory(t.Context(), in, scopes, "attack")
			if err != nil || m.proxyCalls.Load() != 0 {
				t.Fatalf("err=%v live reads=%d", err, m.proxyCalls.Load())
			}
			switch scenario {
			case "translated", "wrong inspection":
				if calls != 4 || out.Stop != "observed_deny" || out.Hops[1].Traffic[0].Policy != 9 || out.Hops[1].Before.SourcePort != 45000 || (len(out.Hops[0].Inspection) == 1) != (scenario == "translated") || (out.FirstMissing == "") != (scenario == "translated") {
					t.Fatalf("%+v", out)
				}
			default:
				if out.FirstMissing == "" || len(out.Hops) != 1 || scenario == "ambiguous" && (out.Stop != "ambiguous" || len(out.Hops[0].Traffic) != 2) || scenario == "missing mapping" && calls != 0 {
					t.Fatalf("%+v", out)
				}
			}
		})
	}
}

func TestIncidentInputsAndDNAT(t *testing.T) {
	app, _, _ := deskFixture(t)
	in := InvestigateInput{SourceIP: "192.0.2.5", DestinationIP: "192.0.2.6", SourcePort: 54123, DestinationPort: 443, Protocol: "tcp"}
	if _, err := app.InvestigateHistory(t.Context(), in, nil, ""); err == nil {
		t.Fatal("missing window accepted")
	}
	in.LogProfile, in.LogADOM, in.LogEnd = "faz", "test-adom-analyzer", time.Now()
	in.LogStart = in.LogEnd.Add(-time.Minute)
	if _, err := app.InvestigateHistory(t.Context(), in, nil, ""); err == nil {
		t.Fatal("unscoped search accepted")
	}
	f := WireFlow{SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: 443, Protocol: "tcp"}
	row := map[string]any{"tranip": "10.0.0.1", "tranport": "8443"}
	after := historicalTranslation(row, historyEvent{Action: "accept", NAT: "dnat"}, f)
	if after == nil || after.DestinationPort != 8443 || after.SourceIP != f.SourceIP || historicalTranslation(row, historyEvent{Action: "accept", NAT: "noop"}, f) != nil {
		t.Fatal(after)
	}
}
