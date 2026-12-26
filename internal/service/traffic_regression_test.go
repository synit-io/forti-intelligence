package service

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func TestPolicyDNSAddressesHaveIndependentEgress(t *testing.T) {
	deny := lanToWAN(2, "deny", "ALL")
	deny.DestinationInterfaces = []string{"dmz"}
	app, _ := lookupFixture(t, []fortinet.FirewallPolicy{lanToWAN(1, "accept", "ALL"), deny}, nil, nil)
	app.resolver = &fakeDNSResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.50")}, {IP: net.ParseIP("10.0.5.50")}}}
	out := lookup(t, app, PolicyLookupInput{DestinationIP: "multi.example"})
	checkDestinationPolicies(t, out.Decisions, map[string]int{"203.0.113.50": 1, "10.0.5.50": 2})
}

func checkDestinationPolicies(t *testing.T, decisions []PolicyDecision, want map[string]int) {
	t.Helper()
	for _, d := range decisions {
		if id, ok := want[d.DestinationIP]; !ok || d.PolicyID != id {
			t.Fatalf("unexpected or repeated destination policy: %+v", d)
		}
		delete(want, d.DestinationIP)
	}
	if len(want) != 0 {
		t.Errorf("missing destination policies: %v", want)
	}
}

type trafficRouteManager struct {
	*fakeManager
}

func (m *trafficRouteManager) ListRoutesBatch(_ context.Context, adom string, targets []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	results := make(map[string]fortinet.RouteBatchResult)
	for _, target := range targets {
		for _, device := range m.devices[adom] {
			if device.Name == target.Device {
				results[target.Device] = fortinet.RouteBatchResult{Routes: device.Routes, PolicyRoutes: device.PolicyRoutes, StaticOK: true, PolicyOK: true, SDWANOK: true}
			}
		}
	}
	return results, nil
}

func trafficRoutingService(t *testing.T, managers map[string]fortinet.Manager) *Service {
	t.Helper()
	cfg := config.Default()
	for name := range managers {
		cfg.Profiles = append(cfg.Profiles, config.ProfileConfig{Name: name, Product: config.ProductFortiManager, URL: "https://fmg.invalid", Username: "u", Password: "p"})
	}
	store := inventory.NewStore(managers, 0, 1)
	store.Refresh(context.Background())
	return New(cfg, store, managers, nil)
}

func trafficEdge(name string) *trafficRouteManager {
	ifaces := []fortinet.Interface{{Name: "lan", IP: "10.0.0.1/24", Networks: []string{"10.0.0.0/24"}, VDOM: "root"}, {Name: "wan", IP: "203.0.113.2/24", Networks: []string{"203.0.113.0/24"}, VDOM: "root"}}
	device := fortinet.Device{Name: "edge", Profile: name, ADOM: "test-adom-primary", VDOMs: []string{"root"}, Routes: []fortinet.Route{{Family: "ipv4", VDOM: "root", Destination: "0.0.0.0/0", Gateway: "203.0.113.1", Interface: "wan", Distance: 10, Status: "enable"}}}
	return &trafficRouteManager{fakeManager: &fakeManager{name: name, adoms: []fortinet.ADOM{{Name: "test-adom-primary"}}, devices: map[string][]fortinet.Device{"test-adom-primary": {device}}, interfaces: map[string][]fortinet.Interface{"test-adom-primary/edge": ifaces}}}
}

func TestRouteFollowRequiresUniqueDeviceScope(t *testing.T) {
	app := trafficRoutingService(t, map[string]fortinet.Manager{"fmg-a": trafficEdge("fmg-a"), "fmg-b": trafficEdge("fmg-b")})
	out, err := app.ResolveRoute(context.Background(), RouteLookupInput{IP: "8.8.8.8", Device: "edge", Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Path != nil && len(out.Path.Hops) > 0 {
		t.Fatalf("ambiguous=%v yet chose %+v; want unresolved starting scope", out.Ambiguous, out.Path.Hops[0])
	}
}

func TestRouteFollowStopsOnTentativeTerminal(t *testing.T) {
	manager := trafficEdge("fmg")
	manager.devices["test-adom-primary"][0].PolicyRoutes = []fortinet.PolicyRoute{{VDOM: "root", SeqNum: 1, Protocol: 6, StartSourcePort: 1024, EndSourcePort: 65535, Gateway: "203.0.113.3", OutputDevice: "wan", Status: "enable"}}
	app := trafficRoutingService(t, map[string]fortinet.Manager{"fmg": manager})
	out, err := app.ResolveRoute(context.Background(), RouteLookupInput{IP: "8.8.8.8", SourceIP: "10.0.0.42", Protocol: "tcp", DestinationPort: 443, Device: "edge", Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Path == nil || len(out.Path.Hops) != 1 || out.Path.Hops[0].Confidence != "tentative" {
		t.Fatalf("unexpected fixture result: %+v", out.Path)
	}
	if out.Path.End != "tentative_decision" {
		t.Fatalf("tentative hop ended as %q: %s", out.Path.End, out.Path.Note)
	}
}

func TestRefreshSeparatesLiveLookupFlights(t *testing.T) {
	app, _ := lookupFixture(t, nil, nil, nil)
	oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
	oldDone := make(chan struct{})
	go func() {
		defer close(oldDone)
		_, _ = app.cachedPolicyLookup(context.Background(), "same-flow", func() (fortinet.ProxyResult, error) {
			close(oldStarted)
			<-releaseOld
			return fortinet.ProxyResult{Data: "old"}, nil
		})
	}()
	<-oldStarted
	if _, err := app.RefreshInventory(context.Background(), app.cfg.Server.MaxResultBytes); err != nil {
		t.Fatal(err)
	}
	freshStarted := make(chan struct{})
	freshResult := make(chan fortinet.ProxyResult, 1)
	go func() {
		result, _ := app.cachedPolicyLookup(context.Background(), "same-flow", func() (fortinet.ProxyResult, error) {
			close(freshStarted)
			return fortinet.ProxyResult{Data: "fresh"}, nil
		})
		freshResult <- result
	}()
	select {
	case <-freshStarted:
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseOld)
	<-oldDone
	if result := <-freshResult; result.Data != "fresh" {
		t.Fatalf("post-refresh caller received %v from pre-refresh flight", result.Data)
	}
}

func TestInvestigateReportsUnsupportedWebFilter(t *testing.T) {
	app, _ := lookupFixture(t, []fortinet.FirewallPolicy{lanToWAN(1, "accept", "ALL")}, nil, nil)
	out, err := app.Investigate(t.Context(), InvestigateInput{SourceIP: "10.0.0.42", DestinationIP: "203.0.113.50", DestinationPort: 443, Protocol: "tcp", URL: "https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Route.Path == nil || out.Route.Path.LastManagedDevice != "fgt" || out.Policy == nil || len(out.Policy.Decisions) != 1 || out.Policy.Decisions[0].PolicyID != 1 {
		t.Fatalf("lost route or policy after web-filter failure: %+v", out)
	}
	if out.WebFilter != nil || len(out.Errors) != 1 || !strings.Contains(out.Errors[0], `web_filter: FortiManager profile "fmg" does not support web filter reads`) {
		t.Fatalf("missing web-filter failure: result=%+v errors=%v", out.WebFilter, out.Errors)
	}
}

// Only the policy table fails in this fixture. A missing monitor payload
// would represent a second independent failure.
func (m *failingPolicyListManager) ProxyGet(context.Context, string, string, string, string) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{Data: []any{}}, nil
}

func TestPolicyUsageReportsTableErrors(t *testing.T) {
	app, manager := lookupFixture(t, []fortinet.FirewallPolicy{lanToWAN(1, "accept", "ALL")}, nil, nil)
	app.managers["fmg"] = &failingPolicyListManager{fakeManager: manager}
	value, err := app.GetPolicyUsage(context.Background(), PolicyUsageQuery{Profile: "fmg", ADOM: "test-adom-primary", Device: "fgt", Name: "all"})
	if err != nil {
		t.Fatal(err)
	}
	out := value.(map[string]any)
	if out["where_used_complete"] != false || len(out["errors"].([]any)) != 1 {
		t.Fatalf("usage = %+v", out)
	}
	failure := out["errors"].([]any)[0].(map[string]any)
	if failure["profile"] != "fmg" || failure["adom"] != "test-adom-primary" || failure["package"] != "pkg" || failure["table"] != "policy" {
		t.Fatalf("table failure lost scope: %+v", failure)
	}
	if len(out["where_used"].([]map[string]any)) == 0 {
		t.Fatal("successful IPv6 references were lost with the failed IPv4 table")
	}
}

func TestLiveLookupCacheEvictsExpiredEntries(t *testing.T) {
	app, _ := lookupFixture(t, nil, nil, nil)
	app.liveLookupCache["expired"] = liveLookupEntry{created: time.Now().Add(-2 * liveLookupTTL), result: fortinet.ProxyResult{Data: "old"}}
	_, err := app.cachedPolicyLookup(context.Background(), "new", func() (fortinet.ProxyResult, error) { return fortinet.ProxyResult{Data: "fresh"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(app.liveLookupCache) != 1 {
		t.Fatalf("live cache retains expired entry after new insert: entries=%d", len(app.liveLookupCache))
	}
}

func TestLiveLookupRejectsConflictingScopeBeforeCache(t *testing.T) {
	app, manager := lookupFixture(t, []fortinet.FirewallPolicy{lanToWAN(7, "accept", "ALL")}, nil, nil)
	const key = "test-adom-primary/fgt/root/lan/tcp"
	for _, raw := range []any{
		map[string]any{"device": "other"},
		[]any{map[string]any{"response": map[string]any{"vd": "blue"}}},
		map[string]any{"results": []any{}, "has_more": 1},
	} {
		manager.live[key] = fortinet.ProxyResult{Raw: raw, Data: map[string]any{"policyid": float64(7)}}
		got := lookup(t, app, PolicyLookupInput{}).LiveLookups
		if len(got) != 1 || got[0].Error == "" || got[0].Result != nil || got[0].Agreement != "" {
			t.Fatalf("invalid live evidence accepted: %+v", got)
		}
	}
	manager.live[key] = fortinet.ProxyResult{Data: map[string]any{"policyid": float64(7)}}
	if got := lookup(t, app, PolicyLookupInput{}).LiveLookups; len(got) != 1 || got[0].PolicyID == nil || *got[0].PolicyID != 7 || manager.policyLookupCalls != 4 {
		t.Fatalf("failed lookup cached: %+v", got)
	}
}

func TestAmbiguousLivePolicyID(t *testing.T) {
	for _, data := range []any{
		[]any{map[string]any{"policyid": float64(7)}, map[string]any{"policyid": float64(8)}},
		map[string]any{"policyid": float64(7.5)},
		map[string]any{"policy_id": float64(7), "policyid": nil},
	} {
		if id := livePolicyID(data); id != nil {
			t.Fatalf("reported policy %d for ambiguous answer", *id)
		}
	}
}

func TestLiveRouteRejectsConflictingScopeBeforeCache(t *testing.T) {
	app, m, _ := deskFixture(t)
	row := map[string]any{"vrf": 0, "interface": "wan", "ip_mask": "0.0.0.0/0", "device": "other"}
	m.proxyOverride = func(string) (any, error) { return map[string]any{"has_more": "1", "results": []any{row}}, nil }
	q := RouteLookupInput{Device: "fgt", VDOM: "root", IP: "10.1.1.2", Live: true}
	got, err := app.ResolveRoute(t.Context(), q)
	if err != nil || got.LiveRoute.Status != "unavailable" || len(got.LiveRoute.Matches) != 0 {
		t.Fatalf("cross-device route: %+v %v", got.LiveRoute, err)
	}
	row["device"] = "fgt"
	got, err = app.ResolveRoute(t.Context(), q)
	if err != nil || got.LiveRoute.Status != "partial" || len(got.LiveRoute.Matches) != 1 || m.proxyCalls.Load() != 2 {
		t.Fatalf("partial route: %+v %v", got.LiveRoute, err)
	}
}

func TestListPoliciesPreservesTableAcrossPages(t *testing.T) {
	app, m := lookupFixture(t, []fortinet.FirewallPolicy{{PolicyID: 7, SourceAddresses6: []string{"all"}}}, nil, nil)
	for offset, table := range []string{"policy", "policy6"} {
		value, err := app.ListPolicies(t.Context(), PolicyListInput{Device: "fgt", Package: "pkg", IPVersion: "ipv6", PolicyID: new(7), Offset: offset, Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		matches := value.(map[string]any)["packages"].(map[string]any)["pkg"].([]fortinet.FirewallPolicy)
		if len(matches) != 1 || matches[0].Table != table || m.policies["test-adom-primary/pkg"][0].Table != "" {
			t.Fatalf("page %d: %+v", offset, matches)
		}
	}
}
