package service

import (
	"context"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func TestPrefetchUsesTableFreshness(t *testing.T) {
	const adom = "test-adom-prefetch"
	m := &fakeManager{name: "fmg", adoms: []fortinet.ADOM{{Name: adom}}, devices: map[string][]fortinet.Device{adom: {{Name: "edge"}}}, packages: map[string][]fortinet.PolicyPackage{adom: {{Name: "branch", OID: 7}}}, policies: map[string][]fortinet.FirewallPolicy{adom + "/branch": {{PolicyID: 42}}}}
	managers := map[string]fortinet.Manager{"fmg": m}
	store := inventory.NewStore(managers, 0, 1)
	cfg := config.Default()
	cfg.Server.PrefetchCachedPolicies = true
	app := New(cfg, store, managers, nil)
	snapshot := store.Refresh(t.Context())
	if app.packageOID("fmg", adom, "branch") != 7 {
		t.Fatal("missing OID")
	}
	key := func(table string) string { return policyTableKey("fmg", adom, "branch", table) }
	old := time.Now().Add(-objectCacheTTL - time.Second)
	app.policyCache[key("policy")] = policyCacheEntry{created: time.Now(), packageOID: 7, policies: []fortinet.FirewallPolicy{{PolicyID: 1}}}
	app.policyCache[key("policy6")] = policyCacheEntry{created: old, packageOID: 7}
	app.warmCachedPolicies(t.Context(), snapshot)
	if m.ipv6PolicyCalls != 1 || !app.policyCache[key("policy6")].created.After(old) || app.policyCache[key("policy")].policies[0].PolicyID != 1 || len(app.policyCache) != 2 {
		t.Fatalf("warmup reloaded wrong tables: calls=%d entries=%d", m.ipv6PolicyCalls, len(app.policyCache))
	}
	app.warmCachedPolicies(t.Context(), snapshot)
	if m.ipv6PolicyCalls != 1 {
		t.Error("fresh entry was reread")
	}
	m.packages[adom][0].OID = 8
	app.warmCachedPolicies(t.Context(), store.Refresh(t.Context()))
	if m.ipv6PolicyCalls != 2 || app.policyCache[key("policy")].packageOID != 8 {
		t.Error("changed package identity reused fresh entry")
	}
}

type stalledWebReader struct {
	*webFilterManager
	started chan context.Context
}

func (m *stalledWebReader) ListWebFilterProfiles(ctx context.Context, _ string) ([]fortinet.WebFilterProfile, error) {
	select {
	case m.started <- ctx:
	case <-ctx.Done():
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestDetachedWebLoadRespectsPriorityAndShutdown(t *testing.T) {
	m := &stalledWebReader{webFilterManager: &webFilterManager{fakeManager: &fakeManager{name: "fmg"}}, started: make(chan context.Context, 1)}
	app := New(config.Default(), inventory.NewStore(nil, 0, 1), nil, nil)
	defer app.Shutdown()
	load := app.webFilterLoadFor(m, m, "test-adom-one", nil, "", time.Now())
	select {
	case ctx := <-m.started:
		if !fortinet.IsBackground(ctx) {
			t.Error("detached web reader got interactive priority")
		}
	case <-time.After(time.Second):
		t.Fatal("load never started")
	}
	app.Shutdown()
	select {
	case <-load.done:
	case <-time.After(time.Second):
		t.Fatal("shutdown left a detached load running")
	}
	app.WaitBackground()
}

type changingPackageManager struct {
	*fakeManager
	started, release chan struct{}
}

func (m *changingPackageManager) ListPolicies(ctx context.Context, adom, pkg string) ([]fortinet.FirewallPolicy, error) {
	select {
	case <-m.started:
		return []fortinet.FirewallPolicy{{PolicyID: 8}}, nil
	default:
		close(m.started)
		<-m.release
		return []fortinet.FirewallPolicy{{PolicyID: 7}}, nil
	}
}

func TestPackageChangeDuringPolicyRead(t *testing.T) {
	app, base := lookupFixture(t, nil, nil, nil)
	const adom = "test-adom-primary"
	m := &changingPackageManager{base, make(chan struct{}), make(chan struct{})}
	base.packages[adom] = []fortinet.PolicyPackage{{Name: "pkg", OID: 7}}
	first := app.store.Refresh(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := app.familyPolicies(t.Context(), m, adom, "pkg", false, first.GeneratedAt)
		done <- err
	}()
	<-m.started
	base.packages[adom] = []fortinet.PolicyPackage{{Name: "pkg", OID: 8}}
	second := app.store.Refresh(t.Context())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	fresh, _, err := app.familyPolicies(ctx, m, adom, "pkg", false, second.GeneratedAt)
	close(m.release)
	oldErr := <-done
	cached, _, cacheErr := app.familyPolicies(t.Context(), m, adom, "pkg", false, second.GeneratedAt)
	if oldErr == nil || err != nil || cacheErr != nil || len(fresh) != 1 || fresh[0].PolicyID != 8 || len(cached) != 1 || cached[0].PolicyID != 8 {
		t.Fatalf("package identity crossed refresh: first=%v, new=%v/%v, cached=%v/%v", oldErr, fresh, err, cached, cacheErr)
	}
}

func TestWebFilterUsesRefreshedPackages(t *testing.T) {
	app, m := newWebFilterService(t)
	const adom = "test-adom-primary"
	before := app.webFilterLoadFor(m, m, adom, nil, "policy", app.store.Snapshot().GeneratedAt)
	<-before.done
	m.packages[adom] = []fortinet.PolicyPackage{{Name: "new-package", OID: 3}}
	m.policies[adom+"/new-package"] = []fortinet.FirewallPolicy{{PolicyID: 8}}
	after := app.webFilterLoadFor(m, m, adom, nil, "policy", app.store.Refresh(t.Context()).GeneratedAt)
	<-after.done
	if len(after.policies.packages) != 1 || after.policies.packages[0].Name != "new-package" {
		t.Fatalf("stale policy packages: %+v", after.policies.packages)
	}
}
