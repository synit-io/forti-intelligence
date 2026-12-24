package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type usageManager struct {
	*deskManager
	tables map[string][]any
	failed string
}

func (m *usageManager) Read(_ context.Context, path string, _ map[string]any) (any, error) {
	_, table, _ := strings.Cut(path, "/obj/")
	if m.failed == table {
		return nil, errors.New("permission denied")
	}
	if rows, ok := m.tables[table]; ok {
		return rows, nil
	}
	return []any{}, nil
}

func TestRecursiveUsage(t *testing.T) {
	for _, scenario := range []string{"complete", "malformed", "depth", "limit", "cycle", "duplicate", "permission", "service", "vip", "pool", "profile"} {
		t.Run(scenario, func(t *testing.T) {
			rule := lanToWAN(4, "accept", "outer")
			rule.SourceAddresses = []string{"leaf", "outer"}
			rule.DestinationAddresses = []string{"web"}
			rule.ProfileGroup = "outer"
			rule.Scope = []fortinet.PackageMember{{Device: "fgt", VDOM: "root"}}
			rule.Status = "disable"
			rule.Raw = map[string]any{"poolname": []any{"translated"}}
			app, base := monitorFixture(t, rule)
			inner := map[string]any{"name": "inner", "member": []any{"other"}, "exclude-member": []any{"leaf"}}
			outer := map[string]any{"name": "outer", "member": []any{map[string]any{"name": "inner"}}}
			tables := map[string][]any{
				"firewall/address":        {map[string]any{"name": "leaf"}},
				"firewall/addrgrp":        {inner, outer},
				"firewall/vip":            {map[string]any{"name": "web"}},
				"firewall/service/custom": {map[string]any{"name": "leaf"}},
				"firewall/service/group":  {map[string]any{"name": "inner", "member": "leaf"}, outer},
				"firewall/profile-group":  {map[string]any{"name": "outer", "webfilter-profile": "leaf"}},
			}
			m := &usageManager{deskManager: base, tables: tables}
			app.managers["fmg"] = m
			q := PolicyUsageQuery{Device: "fgt", ObjectType: "firewall/address", Name: "leaf", Recursive: true}
			switch scenario {
			case "malformed":
				inner["member"] = []any{"other", map[string]any{"unrecognized": "leaf"}}
			case "depth":
				q.MaxDepth = 1
			case "limit":
				q.Limit = 1
			case "cycle":
				inner["member"] = "outer"
			case "duplicate":
				tables["firewall/addrgrp"] = append(tables["firewall/addrgrp"], map[string]any{"name": "leaf", "member": "other"})
			case "permission":
				m.failed = "firewall/addrgrp"
			case "service":
				q.ObjectType = "firewall/service/custom"
			case "vip":
				q.ObjectType, q.Name = "firewall/vip", "web"
			case "pool":
				q.ObjectType, q.Name = "firewall/ippool", "translated"
			case "profile":
				q.ObjectType = "webfilter/profile"
			}
			v, err := app.GetPolicyUsage(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			out := v.(map[string]any)
			rows := out["where_used"].([]map[string]any)
			if len(rows) == 0 || rows[0]["status"] != "disable" || rows[0]["install_targets"].([]fortinet.PackageMember)[0].Device != "fgt" || len(out["hit_counts"].([]map[string]any)) != 1 {
				t.Fatalf("missing evidence %+v", out)
			}
			if scenario == "complete" {
				if len(rows) != 2 || rows[0]["direct"] != true || rows[1]["path"].(dependencyPath)[1].Via != "exclude-member" || len(rows[1]["path"].(dependencyPath)) != 3 {
					t.Fatalf("paths %v", rows)
				}
			}
			if scenario == "service" || scenario == "profile" {
				if rows[0]["direct"] != false || rows[0]["path"].(dependencyPath)[0].Type != q.ObjectType {
					t.Fatalf("cross type %v", rows)
				}
			}
			switch scenario {
			case "complete", "service", "profile", "vip":
				if out["where_used_complete"] != true || out["partial"] != false {
					t.Fatalf("coverage %+v", out)
				}
			default:
				if out["indirect_complete"] != false || out["partial"] != true || scenario == "duplicate" && out["direct_complete"] != false || scenario == "limit" && len(rows) > 1 {
					t.Fatalf("missed gap %+v", out)
				}
			}
		})
	}
}

func TestUsageRejectsInvalidRecursion(t *testing.T) {
	app, m := monitorFixture(t)
	for _, q := range []PolicyUsageQuery{{Device: "fgt", Recursive: true, Name: "leaf"}, {Device: "fgt", MaxDepth: 1}, {Device: "fgt", Name: "leaf", ObjectType: "firewall/address", Recursive: true, MaxDepth: 13}} {
		if _, err := app.GetPolicyUsage(t.Context(), q); err == nil || m.proxyCalls.Load() != 0 {
			t.Fatal("invalid selector triggered a read")
		}
	}
}

func TestRecursiveUsageLimitNormalization(t *testing.T) {
	app, m := monitorFixture(t)
	m.proxyOverride = func(string) (any, error) {
		rows := make([]any, 205)
		for i := range rows {
			rows[i] = map[string]any{"policyid": i + 1, "hit_count": i}
		}
		return rows, nil
	}
	for limit, want := range map[int]int{-1: 50, 0: 50, 3: 3, 201: 200} {
		v, e := app.GetPolicyUsage(t.Context(), PolicyUsageQuery{Device: "fgt", Name: "leaf", ObjectType: "firewall/address", Recursive: true, Limit: limit})
		if e != nil {
			t.Fatal(e)
		}
		result := v.(map[string]any)
		if result["limit"] != want || len(result["hit_counts"].([]map[string]any)) != want || result["partial"] != true {
			t.Fatal(limit, result)
		}
	}
}
