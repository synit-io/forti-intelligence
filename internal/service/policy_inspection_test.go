package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type inspectionManager struct {
	*deskManager
	paths   []string
	denied  string
	objects map[string]any
}

func (m *inspectionManager) Read(_ context.Context, path string, data map[string]any) (any, error) {
	const base = "/pm/config/adom/test-adom-primary/obj/"
	if !strings.HasPrefix(path, base) || data["loadsub"] != 1 {
		return nil, fmt.Errorf("wrong scope")
	}
	path = strings.TrimPrefix(path, base)
	m.paths = append(m.paths, path)
	if m.denied == path {
		return nil, errors.New("denied omit-me")
	}
	return m.objects[path], nil
}

func adminFlowFixture(t *testing.T) (*Service, *deskManager, *focusAnalyzer) {
	t.Helper()
	app, base := monitorFixture(t, lanToWAN(4, "accept", "ALL"))
	base.devices[forwardingADOM][0].Serial = "FGT123"
	app.store.Refresh(t.Context())
	faz := &focusAnalyzer{devices: []map[string]any{}}
	app.analyzers = map[string]fortinet.Analyzer{"faz": faz}
	app.cfg.Profiles = append(app.cfg.Profiles, config.ProfileConfig{Name: "faz", Product: config.ProductFortiAnalyzer, ADOMs: []string{"test-adom-analyzer"}})
	return app, base, faz
}

func inspectionFixture(t *testing.T) (*Service, *inspectionManager, *focusAnalyzer, PolicyInspectionQuery) {
	t.Helper()
	app, base, faz := adminFlowFixture(t)
	q := PolicyInspectionQuery{Device: "fgt", VDOM: "root", Package: "pkg", Table: "policy", PolicyID: 4}
	rules := base.policies["test-adom-primary/pkg"]
	rules[0].ProfileGroup = "staff"
	rules[0].ProfileType = "group"
	rules[0].UUID = "uuid-four"
	rules[0].UTMStatus = "enable"
	rules[0].IPSSensor = "omit-me"
	base.policies["test-adom-primary/pkg"] = rules
	m := &inspectionManager{deskManager: base, objects: map[string]any{
		"firewall/profile-group/staff": map[string]any{"name": "staff", "ips-sensor": "server protection", "application-list": []any{map[string]any{"name": "apps"}}, "av-profile": "files", "dnsfilter-profile": "dns", "webfilter-profile": "web", "ssl-ssh-profile": "deep", "comments": "omit-me"},
		"application/list/apps":        map[string]any{"name": "apps", "other-application-action": "pass", "entries": []any{map[string]any{"id": 2, "action": "block", "category": []any{1, 2}, "comments": "omit-me"}}},
		"ips/sensor/server protection": map[string]any{"name": "server protection", "entries": []any{map[string]any{"id": 1, "action": "reset", "rule": []any{11, 22}, "status": "enable"}}},
		"dnsfilter/profile/dns":        map[string]any{"name": "dns", "ftgd-dns": map[string]any{"filters": []any{map[string]any{"id": 3, "category": 0, "action": "monitor"}}}},
		"antivirus/profile/files":      map[string]any{"name": "files", "http": map[string]any{"av-scan": "block", "secret": "omit-me"}, "smtp": map[string]any{"av-scan": "disable"}},
	}}
	app.managers["fmg"] = m
	return app, m, faz, q
}

func TestInspectionPolicyScopeAndActions(t *testing.T) {
	for _, scenario := range []string{"normal", "missing references", "foreign rule", "unreadable scope", "malformed selector", "malformed group", "duplicate", "package", "policy scope", "other table", "denied", "dynamic", "conflict", "foreign group", "direct", "limit", "missing group", "no vdom", "invalid incident"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, _, q := inspectionFixture(t)
			rules := m.policies["test-adom-primary/pkg"]
			switch scenario {
			case "no vdom":
				q.VDOM = ""
			case "invalid incident":
				q.Incident = &PolicyIncident{LogProfile: "faz"}
			case "duplicate":
				m.policies["test-adom-primary/pkg"] = append(rules, rules[0])
			case "other table":
				q.Table = "proxy-policy"
			case "package":
				q.Package = "unassigned"
			case "policy scope":
				rules[0].Scope = []fortinet.PackageMember{{Device: "fgt", VDOM: "blue"}}
			case "denied":
				m.denied = "application/list/apps"
			case "dynamic":
				m.objects["application/list/apps"].(map[string]any)["dynamic_mapping"] = []any{map[string]any{"name": "omit-me"}}
			case "missing references":
				rules[0].ProfileType, rules[0].ProfileGroup, rules[0].IPSSensor = "single", "", ""
			case "foreign rule":
				rules[0].Raw = map[string]any{"adom": "test-adom-other"}
			case "unreadable scope":
				rules[0].Raw = map[string]any{"_scope": []any{map[string]any{"unreadable": true}}}
			case "malformed selector":
				m.objects["application/list/apps"].(map[string]any)["entries"] = []any{map[string]any{"action": "pass", "category": []any{map[string]any{"details": "omit-me"}}}}
			case "malformed group":
				m.objects["firewall/profile-group/staff"].(map[string]any)["application-list"] = []any{map[string]any{"details": "omit-me"}}
			case "conflict":
				m.objects["application/list/apps"].(map[string]any)["vdom"] = "blue"
			case "foreign group":
				m.objects["firewall/profile-group/staff"].(map[string]any)["adom"] = "test-adom-other"
			case "missing group":
				delete(m.objects, "firewall/profile-group/staff")
			case "direct":
				rules[0].ProfileType = "single"
				rules[0].ProfileGroup = ""
				rules[0].IPSSensor = "server protection"
			case "limit":
				rows := []any{}
				for i := range 40 {
					rows = append(rows, map[string]any{"id": i + 1, "action": "block"})
				}
				m.objects["application/list/apps"].(map[string]any)["entries"] = rows
			}
			v, err := app.GetPolicyInspection(t.Context(), q)
			if scenario == "no vdom" || scenario == "invalid incident" {
				if err == nil || len(m.paths) > 0 {
					t.Fatal("invalid inspection dispatched")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkProjection(t, v)
			out := v.(map[string]any)
			if m.proxyCalls.Load() != 0 || out["observed"] != nil {
				t.Fatal("unrequested observation")
			}
			if (scenario == "normal" || scenario == "direct") != (out["partial"] == false) {
				t.Fatalf("incorrect coverage: %v", out)
			}
			switch scenario {
			case "missing references":
				if len(m.paths) != 0 {
					t.Fatal(m.paths)
				}
				return
			case "duplicate", "other table", "policy scope", "package", "foreign rule", "unreadable scope":
				if len(m.paths) != 0 || out["rule"] != nil {
					t.Fatal("unverified rule used")
				}
				return
			case "missing group", "foreign group":
				if len(m.paths) != 1 || len(out["configured_engines"].(map[string]inspectionEngine)) != 0 {
					t.Fatal("fell back to direct profile")
				}
				return
			}
			engines := out["configured_engines"].(map[string]inspectionEngine)
			if engines["ips/sensor"].Actions[0].Action != "reset" {
				t.Fatal("IPS omitted")
			}
			switch scenario {
			case "direct":
				if !slices.Equal(m.paths, []string{"ips/sensor/server protection"}) {
					t.Fatal(m.paths)
				}
			case "normal":
				if len(m.paths) != 5 || len(engines) != 4 || engines["application/list"].Actions[1].Action != "block" || engines["dnsfilter/profile"].Actions[0].Selectors["category"][0] != "0" || engines["antivirus/profile"].Actions[1].Action != "disable" {
					t.Fatal(engines)
				}
			case "malformed selector":
				if len(engines["application/list"].Actions) != 2 {
					t.Fatal(engines)
				}
			case "limit":
				if len(engines["application/list"].Actions) != 32 {
					t.Fatal("incorrect action bound")
				}
			default:
				if len(engines["application/list"].Actions) != 0 {
					t.Fatal("unverified action")
				}
			}
		})
	}
}

func TestPolicyInspectionIncidentIdentity(t *testing.T) {
	for _, scenario := range []string{"joined", "dns", "ssl", "attack", "webfilter", "virus", "missing uuid", "different profile", "wrong adom", "local", "conflicting uuid", "different serial", "different uuid", "different policy", "wrong engine", "traffic as inspection", "wrong session", "ambiguous", "partial", "conflicting inspection", "wrong table", "unmapped"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, faz, q := inspectionFixture(t)
			at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			q.Incident = &PolicyIncident{SourceIP: "10.1.1.3", SourcePort: 30201, DestinationIP: "192.0.2.3", DestinationPort: 443, Protocol: "tcp", LogProfile: "faz", LogADOM: "test-adom-analyzer", Start: at.Add(-time.Minute), End: at.Add(time.Minute), Type: "app-ctrl"}
			if slices.Contains(InspectionLogTypes, scenario) {
				q.Incident.Type = scenario
			}
			if scenario != "unmapped" {
				faz.devices = []map[string]any{{"devname": "branch-log", "sn": "FGT123"}}
			}
			calls := 0
			faz.search = func(request fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
				calls++
				if request.Device != "branch-log" || request.ADOM != q.Incident.LogADOM || request.StartTime != q.Incident.Start || !strings.Contains(request.Filter, `vd="root"`) {
					t.Fatal(request)
				}
				r := map[string]any{"eventtime": at.UnixNano(), "devname": "branch-log", "vd": "root", "srcip": "10.1.1.3", "dstip": "192.0.2.3", "srcport": 30201, "dstport": 443, "proto": 6, "sessionid": 9, "policyid": 4, "poluuid": "uuid-four", "policytype": "policy", "action": "accept", "trandisp": "noop", "comments": "omit-me"}
				if calls == 2 {
					if request.LogType != q.Incident.Type || !strings.Contains(request.Filter, "sessionid=9") || !strings.Contains(request.Filter, "policyid=4") {
						t.Fatal(request)
					}
					r["action"], r["subtype"], r["profile"] = "block", "app-ctrl", "apps"
					switch scenario {
					case "dns", "ssl", "attack", "webfilter", "virus":
						r["subtype"] = request.LogType
						r["profile"] = map[string]string{"dns": "dns", "ssl": "deep", "attack": "server protection", "webfilter": "web", "virus": "files"}[scenario]
					case "different profile":
						r["profile"] = "previous"
					case "traffic as inspection":
						r["type"] = "traffic"
					case "wrong engine":
						r["subtype"] = "virus"
					case "wrong session":
						r["sessionid"] = 3
					case "conflicting inspection":
						r["poluuid"] = "other"
					}
				}
				switch scenario {
				case "wrong adom":
					r["adom"] = "test-adom-other"
				case "local":
					r["subtype"] = "local"
				case "different serial":
					r["serial_no"] = "other"
				case "conflicting uuid":
					r["policy_uuid"] = "another"
				case "different policy":
					r["policyid"] = 7
				case "missing uuid":
					delete(r, "poluuid")
				case "different uuid":
					r["poluuid"] = "another"
				case "wrong table":
					r["policytype"] = "proxy-policy"
				}
				rows := []map[string]any{r}
				if scenario == "ambiguous" {
					rows = append(rows, r)
				}
				return fortinet.LogSearchResult{Profile: "faz", ADOM: request.ADOM, Device: request.Device, LogType: request.LogType, Complete: scenario != "partial", TaskComplete: true, PageReadable: true, Count: len(rows), Records: rows}, nil
			}
			v, err := app.GetPolicyInspection(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			checkProjection(t, v)
			out := v.(map[string]any)
			observed, _ := out["observed"].(map[string]any)
			if m.proxyCalls.Load() != 0 || out["configured_engines"] == nil || (out["partial"] == false) != (scenario == "joined" || slices.Contains(InspectionLogTypes, scenario)) {
				t.Fatal(out)
			}
			switch scenario {
			case "dns", "ssl", "attack", "webfilter", "virus", "different profile":
				if calls != 2 || observed["link"] != "matching_uuid" || len(observed["inspection"].([]historyEvent)) != 1 {
					t.Fatal(observed)
				}
			case "joined", "missing uuid":
				events := observed["inspection"].([]historyEvent)
				if len(events) != 1 || events[0].Action != "block" || events[0].Profile != "apps" || (observed["link"] == "matching_uuid") != (scenario == "joined") {
					t.Fatal(observed)
				}
			case "wrong session", "conflicting inspection", "wrong engine", "traffic as inspection":
				if calls != 2 || observed["inspection"] != nil || observed["traffic"] == nil {
					t.Fatal(observed)
				}
			default:
				if calls > 1 || scenario == "unmapped" && calls != 0 || observed != nil {
					t.Fatal("cross-linked unrelated events")
				}
			}
		})
	}
}

func TestPolicyInspectionUsage(t *testing.T) {
	for kind, field := range map[string]string{"application/list": "application-list", "ips/sensor": "ips-sensor", "dnsfilter/profile": "dnsfilter-profile", "antivirus/profile": "av-profile"} {
		t.Run(kind, func(t *testing.T) {
			direct := lanToWAN(4, "accept", "ALL")
			direct.ApplicationList, direct.IPSSensor, direct.DNSFilterProfile, direct.AVProfile = "branch inspection", "branch inspection", "branch inspection", "branch inspection"
			group := lanToWAN(9, "accept", "ALL")
			group.ProfileType, group.ProfileGroup = "group", "staff"
			app, base := monitorFixture(t, direct, group)
			app.managers["fmg"] = &usageManager{deskManager: base, tables: map[string][]any{"firewall/profile-group": {map[string]any{"name": "staff", field: "branch inspection"}}}}
			v, err := app.GetPolicyUsage(t.Context(), PolicyUsageQuery{Device: "fgt", ObjectType: kind, Name: "branch inspection", Recursive: true})
			if err != nil {
				t.Fatal(err)
			}
			out := v.(map[string]any)
			rows := out["where_used"].([]map[string]any)
			if out["where_used_complete"] != true || len(rows) != 4 {
				t.Fatal(out)
			}
			// The fixture serves both the consolidated and legacy policy tables.
			for i, table := range []string{"policy", "policy6"} {
				direct, indirect := rows[2*i], rows[2*i+1]
				if direct["table"] != table || indirect["table"] != table || direct["direct"] != true || indirect["direct"] != false || indirect["path"].(dependencyPath)[1].Via != field || !slices.Equal(direct["fields"].([]string), []string{strings.ReplaceAll(field, "-", "_")}) {
					t.Fatal(rows)
				}
			}
		})
	}
}
