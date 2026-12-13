package service

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type natManager struct {
	*fakeManager
	tables     map[string][]any
	failOffset int
}

func (m *natManager) Read(_ context.Context, resource string, data map[string]any) (any, error) {
	table := resource[strings.LastIndex(resource, "/")+1:]
	page := data["range"].([]int)
	if page[0] > 0 && page[0] == m.failOffset {
		return nil, fmt.Errorf("page unavailable")
	}
	rows := m.tables[table]
	return rows[min(len(rows), page[0]):min(len(rows), page[0]+page[1])], nil
}

func TestNATStructuredCandidatesAndPaging(t *testing.T) {
	app, base := lookupFixture(t, nil, []fortinet.AddressObject{{Name: "branch", Subnet: "10.0.0.0/24"}, {Name: "sites", Members: []string{"branch"}}}, nil)
	m := &natManager{fakeManager: base, tables: map[string][]any{
		"central-snat-map": {map[string]any{"name": "branch-snat", "orig-addr": []any{"sites"}, "dst-addr": "all", "nat-ippool": []any{"pool"}}, map[string]any{"name": "unrelated", "srcaddr": "192.0.2.1", "comments": "10.0.0.42"}},
		"ippool":           {map[string]any{"name": "pool", "startip": "198.51.100.1", "endip": "198.51.100.9"}, map[string]any{"name": "local", "startip": "10.0.0.1", "endip": "10.0.0.99"}},
	}}
	for range 200 {
		m.tables["vip"] = append(m.tables["vip"], map[string]any{"extip": "192.0.2.2", "extport": 443})
	}
	m.tables["vip"] = append(m.tables["vip"], map[string]any{"name": "web", "dynamic_mapping": []any{}, "extip": "203.0.113.1-203.0.113.8", "extport": "440-445"}, map[string]any{"name": "other", "extip": "203.0.113.4", "extport": 80}, map[string]any{"name": "blue", "extip": "203.0.113.4", "_scope": []any{map[string]any{"name": "fgt", "vdom": "blue"}}})
	app.managers["fmg"] = m
	value, err := app.GetNATMapping(t.Context(), NATQuery{DeviceScope: DeviceScope{Device: "fgt", VDOM: "root"}, SourceIP: "10.0.0.42", DestinationIP: "203.0.113.4", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	result := value.(map[string]any)
	for key, want := range map[string]int{"central_snat": 1, "ippool": 2, "vip": 1} {
		rows := result[key].([]map[string]any)
		if len(rows) != want || key == "vip" && rows[0]["name"] != "web" {
			t.Errorf("%s matched %d rows", key, len(rows))
		}
	}
	if result["complete"] != true || result["coverage"] == nil {
		t.Errorf("coverage=%v errors=%v", result["coverage"], result["errors"])
	}
}

func TestNATIncompletePages(t *testing.T) {
	for _, fail := range []int{0, 200} {
		app, base := lookupFixture(t, nil, nil, nil)
		m := &natManager{fakeManager: base, tables: map[string][]any{}, failOffset: fail}
		for range 1001 {
			m.tables["vip"] = append(m.tables["vip"], map[string]any{"extip": "203.0.113.4"})
		}
		app.managers["fmg"] = m
		v, err := app.GetNATMapping(t.Context(), NATQuery{DeviceScope: DeviceScope{Device: "fgt"}, DestinationIP: "203.0.113.4"})
		if err != nil {
			t.Fatal(err)
		}
		result := v.(map[string]any)
		n := len(result["vip"].([]map[string]any))
		if result["complete"] != false || n != map[int]int{0: 1000, 200: 200}[fail] || (len(result["errors"].([]any)) > 0) != (fail != 0) {
			t.Errorf("fail=%d rows=%d coverage=%v errors=%v", fail, n, result["coverage"], result["errors"])
		}
	}
}

func TestNATUnresolvedAndInvalidFlow(t *testing.T) {
	app, base := lookupFixture(t, nil, nil, nil)
	app.managers["fmg"] = &natManager{fakeManager: base, tables: map[string][]any{
		"central-snat-map": {map[string]any{"orig-addr": "missing", "dst-addr": "all"}},
		"vip":              {map[string]any{"extip": "203.0.113.1", "dynamic_mapping": []any{map[string]any{"extip": "203.0.113.2"}}}},
	}}
	q := NATQuery{DeviceScope: DeviceScope{Device: "fgt"}, SourceIP: "10.0.0.1", DestinationIP: "203.0.113.1"}
	v, err := app.GetNATMapping(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	result := v.(map[string]any)
	if result["complete"] != false || len(result["vip"].([]map[string]any)) != 0 || len(result["central_snat"].([]map[string]any)) != 0 {
		t.Errorf("unresolved: %v", result)
	}
	q.Port = 65536
	if _, err := app.GetNATMapping(t.Context(), q); err == nil {
		t.Error("invalid port accepted")
	}
	q.Port = 0
	q.SourceIP = "10.0."
	if _, err := app.GetNATMapping(t.Context(), q); err == nil {
		t.Error("invalid source accepted")
	}
}

func TestNATMissingPool(t *testing.T) {
	app, base := lookupFixture(t, nil, nil, nil)
	app.managers["fmg"] = &natManager{fakeManager: base, tables: map[string][]any{"central-snat-map": {map[string]any{"orig-addr": "all", "dst-addr": "all", "nat-ippool": []any{"missing"}}}}}
	value, err := app.GetNATMapping(t.Context(), NATQuery{DeviceScope: DeviceScope{Device: "fgt"}, SourceIP: "10.0.0.42"})
	if err != nil {
		t.Fatal(err)
	}
	result := value.(map[string]any)
	if result["complete"] != false || len(result["errors"].([]any)) == 0 || len(result["central_snat"].([]map[string]any)) != 1 {
		t.Fatalf("missing pool: %v", result)
	}
}
