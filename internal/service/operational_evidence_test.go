package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func monitorFixture(t *testing.T, rules ...fortinet.FirewallPolicy) (*Service, *deskManager) {
	t.Helper()
	app, base := lookupFixture(t, rules, nil, nil)
	manager := &deskManager{fakeManager: base}
	app.managers["fmg"] = manager
	return app, manager
}

func TestHAMemberEvidence(t *testing.T) {
	peer := func(id string) any { return map[string]any{"serial_no": id} }
	sum := func(id, scope, value string) any {
		return map[string]any{"serial": id, "scope": scope, "checksum": value}
	}
	peers := []any{peer("A"), peer("B")}
	equal := []any{sum("A", "global", "abc"), sum("B", "global", "abc")}
	for _, tc := range []struct {
		name        string
		peers, sums any
		state       string
	}{
		{"peer failure", nil, equal, "unknown"},
		{"truncated peers", map[string]any{"results": peers, "has_more": true}, equal, "unknown"},
		{"skipped peers", append(peers, nil), equal, "unknown"},
		{"conflicting identifiers", peers, []any{equal[0], map[string]any{"serial": "B", "sn": "C", "scope": "global", "checksum": "abc"}}, "unknown"},
		{"invalid scope", peers, []any{map[string]any{"serial": "A", "scope": 1, "checksum": "abc"}, map[string]any{"serial": "B", "scope": 2, "checksum": "abc"}}, "unknown"},
		{"duplicate peers", []any{peer("A"), peer("A")}, equal, "unknown"},
		{"anonymous", peers, []any{map[string]any{"checksum": "x"}, map[string]any{"checksum": "x"}}, "unknown"},
		{"metadata", peers, map[string]any{"name": "same", "status": "same"}, "unknown"},
		{"duplicate checksums", peers, []any{equal[0], equal[0]}, "unknown"},
		{"foreign", peers, []any{equal[0], sum("C", "global", "abc")}, "unknown"},
		{"incomplete", append(peers, peer("C")), equal, "unknown"},
		{"different scopes", peers, []any{equal[0], sum("B", "blue", "abc")}, "unknown"},
		{"different fields", peers, []any{map[string]any{"sn": "A", "all": "abc"}, map[string]any{"sn": "B", "global_checksum": "abc"}}, "unknown"},
		{"unequal", peers, []any{equal[0], sum("B", "global", "def")}, "mismatch"},
		{"equal", peers, equal, "match"},
		{"two scopes", peers, append(equal, sum("A", "blue", "def"), sum("B", "blue", "def")), "match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, m := monitorFixture(t)
			m.proxyOverride = func(path string) (any, error) {
				switch {
				case strings.Contains(path, "ha-peer"):
					if tc.peers == nil {
						return nil, errors.New("peer unavailable")
					}
					return tc.peers, nil
				case strings.Contains(path, "ha-checksums"):
					return tc.sums, nil
				}
				return map[string]any{"mode": "a-p"}, nil
			}
			v, err := app.GetHAStatus(t.Context(), DeviceScope{Device: "fgt"})
			if err != nil {
				t.Fatal(err)
			}
			out := v.(map[string]any)
			if out["checksum_sync"] != (tc.state == "match") || out["checksum_status"] != tc.state || out["checksum_reason"] == nil || out["checksum_reason"] == "" {
				t.Errorf("status=%v sync=%v reason=%v", out["checksum_status"], out["checksum_sync"], out["checksum_reason"])
			}
			if tc.name == "metadata" && len(out["checksums"].([]string)) != 0 {
				t.Error("counted metadata")
			}
		})
	}
}

func TestExactIdentityBindings(t *testing.T) {
	app, m := monitorFixture(t)
	m.proxyOverride = func(path string) (any, error) {
		switch {
		case strings.Contains(path, "/dhcp"):
			return []any{map[string]any{"ip": "192.0.2.7", "mac": "aa", "hostname": "sample", "comments": "unrelated"}}, nil
		case strings.Contains(path, "/arp"):
			return []any{map[string]any{"ip": "192.0.2.73", "comment": "was 192.0.2.7", "related": map[string]any{"ip": "192.0.2.7"}}, map[string]any{"ip": "2001:0db8:0:0::1", "mac": "bb"}}, nil
		case strings.Contains(path, "/fsso"):
			return []any{map[string]any{"ip": "192.0.2.7", "user": "a", "comment": "unrelated"}, map[string]any{"ip": "192.0.2.7", "user": "b"}}, nil
		default:
			return []any{map[string]any{"ip": "::ffff:192.0.2.7", "username": "c", "gateway": "unrelated"}}, nil
		}
	}
	for _, bad := range []string{"not-an-ip", "192.0.2.0/24", "fe80::1%lan"} {
		if _, err := app.ResolveAddressIdentity(t.Context(), AddressIdentityQuery{Device: "fgt", IP: bad}); err == nil || m.proxyCalls.Load() != 0 {
			t.Errorf("accepted or fetched for %q", bad)
		}
	}
	for _, ip := range []string{"192.0.2.7", "2001:db8::1"} {
		v, err := app.ResolveAddressIdentity(t.Context(), AddressIdentityQuery{Device: "fgt", IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		matches := v.(map[string]any)["matches"].(map[string][]map[string]any)
		b, _ := json.Marshal(matches)
		if strings.Contains(string(b), "unrelated") || strings.Contains(string(b), "192.0.2.73") {
			t.Error("returned unrelated identity evidence")
		}
		if ip == "192.0.2.7" && (len(matches["arp"]) != 0 || len(matches["fsso"]) != 2 || len(matches["dhcp"]) != 1 || len(matches["firewall_user"]) != 1) {
			t.Fatalf("binding count incorrect: %s", b)
		}
		if ip != "192.0.2.7" && len(matches["arp"]) != 1 {
			t.Error("lost canonical IPv6 match")
		}
	}
}

func TestObjectUsageFieldScope(t *testing.T) {
	rule := lanToWAN(4, "accept", "Shared")
	rule.SourceAddresses = []string{"Shared"}
	rule.DestinationAddresses6 = []string{"Shared"}
	rule.SSLSSHProfile = "Shared"
	rule.WebFilterProfile = "Shared"
	app, m := monitorFixture(t, rule)
	for kind, want := range map[string][]string{
		"firewall/address": {"source_addresses"}, "firewall/address6": {"destination_addresses6"},
		"firewall/service/custom": {"services"}, "firewall/ssl-ssh-profile": {"ssl_ssh_profile"},
		"webfilter/profile": {"webfilter_profile"},
		"":                  {"source_addresses", "destination_addresses6", "services", "ssl_ssh_profile", "webfilter_profile"},
	} {
		v, err := app.GetPolicyUsage(t.Context(), PolicyUsageQuery{Device: "fgt", Name: "Shared", ObjectType: kind})
		if err != nil {
			t.Fatal(err)
		}
		out := v.(map[string]any)
		rows := out["where_used"].([]map[string]any)
		if out["where_used_complete"] != true || out["where_used_scope"] != "direct_policy_fields" || len(rows) == 0 {
			t.Errorf("missing direct coverage for %q", kind)
		}
		for _, row := range rows {
			if row["table"] == "policy" && !reflect.DeepEqual(row["fields"], want) {
				t.Errorf("type %s matched %v", kind, row["fields"])
			}
			if kind == "firewall/address" && row["table"] == "policy6" {
				t.Error("IPv4 search returned a legacy IPv6 reference")
			}
		}
	}
	before := m.proxyCalls.Load()
	for _, q := range []PolicyUsageQuery{{Device: "fgt", Name: " "}, {Device: "fgt", Name: "Shared", ObjectType: " "}, {Device: "fgt", Name: "Shared", ObjectType: "unsupported"}, {Device: "fgt", ObjectType: "firewall/address"}} {
		if _, err := app.GetPolicyUsage(t.Context(), q); err == nil || m.proxyCalls.Load() != before {
			t.Error("unsupported or incomplete selector broadened lookup")
		}
	}
}

type anomalyOnlyManager struct{ *deskManager }

func (m anomalyOnlyManager) Read(context.Context, string, map[string]any) (any, error) {
	return map[string]any{"name": "test", "ssl-anomalies-log": "enable"}, nil
}

func TestDistinctSummaryFields(t *testing.T) {
	app, m := monitorFixture(t)
	m.proxyOverride = func(string) (any, error) {
		return []any{map[string]any{"policyid": 4, "packets": 9, "last_session": 42}, map[string]any{"policyid": 5, "hit_count": 0}}, nil
	}
	v, err := app.GetPolicyUsage(t.Context(), PolicyUsageQuery{Device: "fgt"})
	if err != nil {
		t.Fatal(err)
	}
	hits := v.(map[string]any)["hit_counts"].([]map[string]any)
	if hits[0]["hit_count"] != nil || hits[0]["packets"] != 9 || hits[0]["last_used"] != nil || hits[0]["last_session"] != 42 || hits[1]["hit_count"] != 0 {
		t.Errorf("hit projections: %v", hits)
	}
	app.managers["fmg"] = anomalyOnlyManager{m}
	v, err = app.GetSSLSSHProfile(t.Context(), SSLProfileQuery{Device: "fgt", Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ssl := v.(map[string]any)
	if ssl["untrusted_cert"] != nil || ssl["ssl_anomalies_log"] != "enable" {
		t.Error("anomaly logging became certificate handling")
	}
	for _, pair := range [][2]string{{"sentbyte", "sent_bytes"}, {"rcvdbyte", "received_bytes"}, {"expiry", "expiry"}} {
		session := shortSession(map[string]any{pair[0]: 0})
		if session["bytes"] != nil || session["duration"] != nil || session[pair[1]] != 0 {
			t.Errorf("session substitution: %v", pair)
		}
	}
	tunnel := summarizeIPsec([]any{map[string]any{"incoming": 0, "outgoing": 5}})[0]
	if tunnel["incoming_bytes"] != nil || tunnel["outgoing_bytes"] != nil || tunnel["incoming"] != 0 || tunnel["outgoing"] != 5 {
		t.Errorf("unspecified counters became bytes: %v", tunnel)
	}
	session := shortSession(map[string]any{"duration": 10, "duration_unit": "s", "expiry": 20, "expiry_unit": "ms"})
	if session["duration_unit"] != "s" || session["expiry_unit"] != "ms" {
		t.Errorf("session units lost: %v", session)
	}
	vpn := summarizeSSLVPN([]any{map[string]any{"last_login": 123, "last_login_unit": "s"}})[0]
	if vpn["duration"] != nil || vpn["last_login"] != 123 || vpn["last_login_unit"] != "s" {
		t.Errorf("vpn=%v", vpn)
	}
	for _, k := range []string{"mode", "priority"} {
		peer := summarizeHAPeers([]any{map[string]any{k: 0}})[0]
		if peer["role"] != nil || peer[k] != 0 {
			t.Errorf("peer=%v", peer)
		}
	}
}

func TestPortlessPolicyMatching(t *testing.T) {
	app, _ := lookupFixture(t, []fortinet.FirewallPolicy{lanToWAN(1, "accept", "tunnel"), lanToWAN(2, "deny", "ALL")}, nil, []fortinet.ServiceObject{{Name: "tunnel", Protocol: "IP", ProtocolNumber: new(47)}})
	for proto, want := range map[string]int{"47": 1, "gre": 1, "50": 2, "esp": 2} {
		q := InvestigateInput{SourceIP: "10.0.0.42", DestinationIP: "203.0.113.50", Protocol: proto}
		v, err := app.Investigate(t.Context(), q)
		if err != nil || v.Policy == nil || len(v.Policy.Decisions) != 1 || v.Policy.Decisions[0].PolicyID != want || strings.Contains(CompactInvestigate(q, v).Coverage.Policy, "skipped") {
			t.Errorf("portless %q: %v %v", proto, err, v.Warnings)
		}
	}
}

func TestSelectorValidationBeforeReads(t *testing.T) {
	app, m := monitorFixture(t, lanToWAN(4, "accept", "ALL"))
	for _, id := range []*int{nil, new(0), new(-2), new(4)} {
		_, listErr := app.ListPolicies(t.Context(), PolicyListInput{Device: "fgt", PolicyID: id})
		_, sessionErr := app.GetFirewallSessions(t.Context(), SessionQuery{Device: "fgt", PolicyID: id})
		_, usageErr := app.GetPolicyUsage(t.Context(), PolicyUsageQuery{Device: "fgt", PolicyID: id})
		for _, err := range []error{listErr, sessionErr, usageErr} {
			if id != nil && *id < 1 {
				if err == nil || !strings.Contains(err.Error(), "implicit deny") {
					t.Errorf("missing selector guidance: %v", err)
				}
			} else if err != nil {
				t.Error(err)
			}
		}
	}
	before := m.proxyCalls.Load()
	for _, q := range []SessionQuery{{SourceIP: "invalid"}, {SourceIP: "   "}, {DestinationIP: "fe80::1%lan"}, {SourceIP: "192.0.2.1", DestinationIP: "2001:db8::1"}, {SourcePort: -1}, {SourcePort: 65536}, {DestinationPort: -2}, {DestinationPort: 65536}, {Protocol: "invalid"}} {
		q.Device = "fgt"
		if _, err := app.GetFirewallSessions(t.Context(), q); err == nil || m.proxyCalls.Load() != before {
			t.Errorf("invalid selector passed preflight: %+v", q)
		}
	}
}
