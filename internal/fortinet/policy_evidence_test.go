package fortinet

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestPolicyEvidenceProjection(t *testing.T) {
	for _, fields := range [][]string{policyReadFields, legacyIPv6PolicyFields} {
		for _, key := range []string{"uuid", "nat", "ippool", "poolname", "logtraffic", "logtraffic-start", "application-list", "ips-sensor", "dnsfilter-profile", "av-profile"} {
			if !slices.Contains(fields, key) {
				t.Errorf("missing field %s", key)
			}
		}
	}
	rows := parsePolicies([]any{map[string]any{
		"policyid": 4, "uuid": "policy-four", "nat": "enable", "ippool": "enable", "poolname": []any{map[string]any{"name": "branch pool"}}, "poolname6": []any{"ipv6-pool"}, "logtraffic": "all", "logtraffic-start": "disable",
		"application-list": []any{"apps"}, "ips-sensor": "server protection", "dnsfilter-profile": []any{map[string]any{"name": "dns"}}, "av-profile": "files", "comments": "omit-me",
	}})
	if len(rows) != 1 {
		t.Fatal("missing policy row")
	}
	rows[0].Raw = nil
	b, err := json.Marshal(rows[0])
	if err != nil || strings.Contains(string(b), "omit-me") {
		t.Fatal("raw data in policy")
	}
	for _, part := range []string{`"uuid":"policy-four"`, `"nat":"enable"`, `"ippool":"enable"`, `"pools":["branch pool"]`, `"pools6":["ipv6-pool"]`, `"logtraffic":"all"`, `"logtraffic_start":"disable"`, `"application_list":"apps"`, `"ips_sensor":"server protection"`, `"dnsfilter_profile":"dns"`, `"av_profile":"files"`} {
		if !strings.Contains(string(b), part) {
			t.Errorf("missing %s", part)
		}
	}
	legacy := NormalizeLegacyIPv6Policies(parsePolicies([]any{map[string]any{"policyid": 9, "poolname": "v6"}}))
	legacy[0].Raw = nil
	b, _ = json.Marshal(legacy[0])
	if !strings.Contains(string(b), `"pools6":["v6"]`) || strings.Contains(string(b), `"pools":`) {
		t.Error("wrong pool family")
	}
}

func TestPolicyEvidenceMalformedReferences(t *testing.T) {
	rows := parsePolicies([]any{map[string]any{"policyid": 4, "application-list": []any{map[string]any{"comment": "omit-me"}}, "ips-sensor": []any{"first", "second"}, "poolname": "branch pool", "dnsfilter-profile": map[string]any{"name": "dns"}, "logtraffic": map[string]any{"details": "omit-me"}}})
	p := rows[0]
	if p.ApplicationList != "" || p.IPSSensor != "" || !slices.Equal(p.Pools, []string{"branch pool"}) || p.DNSFilterProfile != "dns" || p.LogTraffic != "" {
		t.Fatal("misread scalar, ambiguous or malformed fields")
	}
}
