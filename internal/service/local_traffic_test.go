package service

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestLocalInterfaceAndRuleScope(t *testing.T) {
	for _, scenario := range []string{"ping", "malformed reference", "vip", "wrong port", "secondary", "ipv6", "local out", "forwarded", "ambiguous", "foreign vdom", "wrong address", "denied", "partial", "unknown service", "unknown schedule", "missing selector", "mixed vrf", "explicit vrf", "truncated", "admin path", "logs incomplete input", "no vdom", "no protocol", "negated"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, _ := adminFlowFixture(t)
			in := InvestigateInput{Device: "fgt", VDOM: "root", SourceIP: "10.0.0.42", DestinationIP: "10.0.0.1", Protocol: "icmp", ICMPType: new(8), ICMPCode: new(0), SourceInterface: "lan"}
			name := "test-adom-primary/fgt"
			iface := &m.interfaces[name][0]
			service := "PING"
			switch scenario {
			case "no vdom":
				in.VDOM = ""
			case "no protocol":
				in.Protocol = ""
			case "logs incomplete input":
				in.IncludeLogs = true
			case "admin path":
				in.URL = "https://example.invalid"
			case "forwarded":
				in.DestinationIP = "10.0.0.43"
			case "local out":
				in.SourceIP, in.DestinationIP = in.DestinationIP, in.SourceIP
				in.SourceInterface = ""
			case "ambiguous":
				in.SourceIP = "10.0.5.1"
			case "secondary":
				in.DestinationIP = "10.0.0.2"
				iface.Addresses = []string{"10.0.0.2 255.255.255.0"}
			case "ipv6":
				in.SourceIP = "2001:db8::45"
				in.DestinationIP = "2001:db8::1"
				in.ICMPType = new(128)
				iface.IPv6 = []string{"2001:db8::1/64"}
				service = "PING6"
			case "mixed vrf", "explicit vrf":
				m.interfaces[name] = append(m.interfaces[name], fortinet.Interface{VDOM: "root", Name: "blue", IP: in.DestinationIP, VRF: 9})
				if scenario == "explicit vrf" {
					in.VRF = new(0)
				}
			case "vip", "wrong port":
				in.Protocol, in.ICMPType, in.ICMPCode = "tcp", nil, nil
				in.DestinationPort = 443
				service = "HTTPS"
				port := "443"
				if scenario == "wrong port" {
					port = "8443"
				}
				m.addresses[forwardingADOM] = []fortinet.AddressObject{{Name: "public", ExternalIP: in.DestinationIP, PortForward: "enable", VIPProtocol: "tcp", ExternalPort: port, ExternalInterfaces: []string{"lan"}}}
			}
			m.interfaces[name] = append(m.interfaces[name], fortinet.Interface{Name: "omit-me", VDOM: "other", IP: in.DestinationIP})
			app.store.Refresh(t.Context())
			m.proxyOverride = func(path string) (any, error) {
				if strings.HasPrefix(path, "/api/v2/cmdb/system/interface/lan?format=") {
					if scenario == "denied" {
						return nil, errors.New("denied omit-me")
					}
					row := map[string]any{"name": "lan", "ip": "10.0.0.1 255.255.255.0", "vdom": "root", "vrf": 0, "allowaccess": "ping https", "password": "omit-me", "secondaryip": []any{map[string]any{"ip": "10.0.0.2 255.255.255.0", "allowaccess": "ping"}}, "ipv6": map[string]any{"ip6-address": "2001:db8::1/64", "ip6-allowaccess": "ping ssh"}}
					if scenario == "wrong address" {
						row["ip"] = "10.0.0.88 255.255.255.0"
					}
					return []any{row}, nil
				}
				table := "local-in-policy"
				if scenario == "ipv6" {
					table += "6"
				}
				if !strings.HasPrefix(path, "/api/v2/cmdb/firewall/"+table+"?count=100&format=") {
					t.Errorf("unexpected path %s", path)
					return nil, errors.New("unexpected read")
				}
				rule := map[string]any{"policyid": 9, "srcaddr": []any{map[string]any{"name": "all"}}, "dstaddr": "all", "service": service, "intf": "lan", "status": "enable", "schedule": "always", "action": "deny", "comments": "omit-me"}
				disabled, wrong, unrelated := maps.Clone(rule), maps.Clone(rule), maps.Clone(rule)
				disabled["status"] = "disable"
				wrong["intf"] = "other"
				unrelated["service"] = "SSH"
				switch scenario {
				case "foreign vdom":
					rule["vd"] = "blue"
				case "partial":
					return nil, errors.New("denied omit-me")
				case "malformed reference":
					rule["srcaddr"] = []any{map[string]any{"details": "omit-me"}}
				case "unknown service":
					rule["service"] = "custom"
				case "unknown schedule":
					rule["schedule"] = "night"
				case "missing selector":
					delete(rule, "srcaddr")
				case "negated":
					rule["srcaddr-negate"] = "enable"
				case "truncated":
					return map[string]any{"results": []any{rule}, "limit_reached": true}, nil
				}
				return []any{disabled, wrong, unrelated, rule}, nil
			}
			value, err := app.InvestigateLocal(t.Context(), in)
			if slices.Contains([]string{"mixed vrf", "admin path", "logs incomplete input", "no vdom", "no protocol"}, scenario) {
				if err == nil || m.proxyCalls.Load() != 0 {
					t.Fatal("invalid scope dispatched")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := value.(map[string]any)
			checkProjection(t, out)
			if m.policyLookupCalls != 0 {
				t.Fatal("performed transit policy lookup")
			}
			if want := map[string]string{"forwarded": "no_local_match", "local out": "local_out", "ambiguous": "ambiguous"}[scenario]; want != "" {
				if out["classification"] != want || m.proxyCalls.Load() != 0 || out["local_in_candidates"] != nil {
					t.Fatal(out)
				}
				return
			}
			if out["classification"] != "local_in" || m.proxyCalls.Load() != 2 {
				t.Fatal(out)
			}
			rules, _ := out["local_in_candidates"].([]localRule)
			if scenario == "foreign vdom" || scenario == "partial" || scenario == "truncated" {
				if out["partial"] != true || len(rules) > 0 || out["allowaccess"] == nil {
					t.Fatal(out)
				}
				return
			}
			if scenario == "negated" {
				if len(rules) != 0 {
					t.Fatal(out)
				}
				return
			}
			if len(rules) != 1 || *rules[0].ID != 9 || rules[0].Order != 4 {
				t.Fatal(out)
			}
			if scenario == "malformed reference" || scenario == "unknown service" || scenario == "missing selector" || scenario == "unknown schedule" {
				if rules[0].Match != "tentative" || out["partial"] != true {
					t.Fatal(out)
				}
			} else if rules[0].Match != "match" {
				t.Fatal(rules)
			}
			if (scenario == "vip") != (out["vip_overlap"] == "possible") {
				t.Fatal(out)
			}
			want := []string{"ping", "https"}
			switch scenario {
			case "denied", "wrong address":
				want = nil
			case "secondary":
				want = []string{"ping"}
			case "ipv6":
				want = []string{"ping", "ssh"}
			}
			if !slices.Equal(out["allowaccess"].([]string), want) {
				t.Fatal(out)
			}
		})
	}
}

func TestObservedLocalTraffic(t *testing.T) {
	for _, scenario := range []string{"local", "out", "foreign", "partial", "unmapped", "forwarded", "different vrf", "implicit vrf", "wrong adom", "conflicting vdom", "wrong port", "wrong time", "different policy type", "different logged name", "different serial"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, faz := adminFlowFixture(t)
			at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			in := InvestigateInput{Device: "fgt", VDOM: "root", SourceIP: "10.0.0.42", DestinationIP: "10.0.0.1", SourcePort: 50000, DestinationPort: 443, Protocol: "tcp", IncludeLogs: true, LogProfile: "faz", LogADOM: "test-adom-analyzer", LogStart: at.Add(-time.Minute), LogEnd: at.Add(time.Minute), VRF: new(0)}
			if scenario == "out" {
				in.SourceIP, in.DestinationIP = in.DestinationIP, in.SourceIP
			}
			if scenario == "implicit vrf" {
				in.VRF = nil
			}
			if scenario != "unmapped" {
				faz.devices = []map[string]any{{"sn": "FGT123", "devname": "branch-log"}}
			}
			m.proxyOverride = func(string) (any, error) { return nil, errors.New("omit-me") }
			calls := 0
			faz.search = func(request fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
				calls++
				if request.Device != "branch-log" || !strings.Contains(request.Filter, `vd="root" AND subtype="local"`) || !strings.Contains(request.Filter, "srcport=50000") {
					t.Fatal(request)
				}
				r := map[string]any{"devname": "branch-log", "vd": "root", "vrf": 0, "subtype": "local", "eventtime": at.UnixNano(), "srcip": in.SourceIP, "dstip": in.DestinationIP, "proto": 6, "srcport": 50000, "dstport": 443, "policyid": 0, "policytype": "local-in-policy", "action": "deny", "user": "omit-me"}
				switch scenario {
				case "foreign":
					r["vd"] = "blue"
				case "out":
					r["policytype"] = "local-out-policy"
				case "wrong port":
					r["srcport"] = 50001
				case "forwarded":
					r["subtype"] = "forward"
				case "wrong adom":
					r["adom"] = "test-adom-other"
				case "conflicting vdom":
					r["vdom"] = "blue"
				case "different vrf", "implicit vrf":
					r["vrf"] = 2
				case "wrong time":
					r["eventtime"] = at.Add(time.Hour).UnixNano()
				case "different policy type":
					r["policytype"] = "policy"
				case "different logged name":
					r["devname"] = "other"
				case "different serial":
					r["devid"] = "other"
				}
				return fortinet.LogSearchResult{Profile: "faz", ADOM: request.ADOM, Device: request.Device, LogType: "traffic", Complete: true, PageReadable: scenario != "partial", TaskComplete: true, Count: 1, Records: []any{r}}, nil
			}
			value, err := app.InvestigateLocal(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			checkProjection(t, value)
			out := value.(map[string]any)
			observed, _ := out["observed_local"].(map[string]any)
			events, _ := observed["events"].([]map[string]any)
			if (scenario == "unmapped") != (calls == 0) || calls > 1 || (len(events) == 1) != (scenario == "local" || scenario == "out") {
				t.Fatalf("calls=%d out=%v", calls, out)
			}
		})
	}
}

func TestLocalCandidateBoundsAndRefresh(t *testing.T) {
	for _, scenario := range []string{"limit", "refresh", "unknown negation"} {
		t.Run(scenario, func(t *testing.T) {
			app, m, _ := adminFlowFixture(t)
			in := InvestigateInput{Device: "fgt", VDOM: "root", SourceIP: "10.0.0.42", DestinationIP: "10.0.0.1", Protocol: "tcp", DestinationPort: 443, SourceInterface: "lan"}
			m.proxyOverride = func(path string) (any, error) {
				if strings.Contains(path, "system/interface/lan") {
					if scenario == "refresh" {
						app.store.Refresh(t.Context())
					}
					return []any{map[string]any{"name": "lan", "ip": "10.0.0.1", "allowaccess": "https"}}, nil
				}
				rules := []any{}
				for i := range 100 {
					rule := map[string]any{"policyid": i + 1, "action": "accept", "status": "enable", "schedule": "always", "intf": "any", "srcaddr": "all", "dstaddr": "all", "service": "HTTPS"}
					if scenario == "unknown negation" {
						rule["service-negate"] = "invalid"
						return []any{rule}, nil
					}
					rules = append(rules, rule)
				}
				return rules, nil
			}
			res, err := app.InvestigateLocal(t.Context(), in)
			if scenario == "refresh" {
				if err == nil || res != nil {
					t.Fatal("mixed inventory generations")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := res.(map[string]any)
			rules := out["local_in_candidates"].([]localRule)
			if out["partial"] != true || scenario == "limit" && (len(rules) != 25 || *rules[24].ID != 25) || scenario == "unknown negation" && (len(rules) != 1 || rules[0].Match != "tentative") {
				t.Fatal(out)
			}
		})
	}
}
