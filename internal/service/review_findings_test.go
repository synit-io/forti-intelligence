package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func TestFortiGateSettingAliases(t *testing.T) {
	cases := map[string]string{
		"routing-table":  "/api/v2/monitor/router/ipv4",
		"ROUTING-TABLE6": "/api/v2/monitor/router/ipv6",
		"sdwan-health":   "/api/v2/monitor/virtual-wan/health-check",
		"sessions":       "/api/v2/monitor/firewall/session",
		" interfaces ":   "/api/v2/monitor/system/interface",
	}
	for in, want := range cases {
		got := canonicalFortiGateResource(in)
		if got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
		if err := validateFortiGateReadResource(got); err != nil {
			t.Errorf("alias %q rejected: %v", in, err)
		}
	}
	if err := validateFortiGateReadResource(canonicalFortiGateResource("password")); err == nil {
		t.Fatal("unknown alias was accepted as a FortiGate resource")
	}
}

func TestInvestigateRejectsInputAndContinuesAfterStepError(t *testing.T) {
	svc := New(config.Default(), inventory.NewStore(nil, 0, 1), nil, nil)
	ctx := context.Background()
	if _, err := svc.Investigate(ctx, InvestigateInput{SourceIP: "not-an-ip", DestinationIP: "8.8.8.8"}); err == nil {
		t.Fatal("accepted a non-address source")
	}
	if _, err := svc.Investigate(ctx, InvestigateInput{SourceIP: "10.0.0.1", DestinationPort: 80}); err == nil {
		t.Fatal("accepted an empty destination")
	}
	if _, err := svc.Investigate(ctx, InvestigateInput{SourceIP: "10.0.0.1", DestinationIP: "8.8.8.8", DestinationPort: 70000}); err == nil {
		t.Fatal("accepted an out-of-range port")
	}

	output, err := svc.Investigate(ctx, InvestigateInput{
		SourceIP: "10.0.0.1", DestinationIP: "8.8.8.8", IncludeLogs: true,
	})
	if err != nil {
		t.Fatalf("Investigate() error = %v", err)
	}
	if !strings.Contains(strings.Join(output.Warnings, " "), "destination_port") {
		t.Fatalf("warnings = %#v", output.Warnings)
	}
	joined := strings.Join(output.Errors, "\n")
	if !strings.Contains(joined, "logs:") {
		t.Fatalf("errors = %#v, want the log step recorded", output.Errors)
	}
	if output.Logs != nil {
		t.Fatalf("logs = %#v, want the failed search omitted", output.Logs)
	}
}

func TestLogResultUsable(t *testing.T) {
	if logResultUsable(fortinet.LogSearchResult{}) {
		t.Fatal("empty result looked usable")
	}
	if !logResultUsable(fortinet.LogSearchResult{TaskID: float64(12)}) {
		t.Fatal("numeric task id was ignored")
	}
	if !logResultUsable(fortinet.LogSearchResult{Records: []any{map[string]any{"srcip": "10.0.0.1"}}}) {
		t.Fatal("records were ignored")
	}
	if logResultUsable(fortinet.LogSearchResult{TaskID: "", Records: []any{}}) {
		t.Fatal("empty task and records looked usable")
	}
}

func TestCacheEpochDoesNotResurrectAnalyzerRead(t *testing.T) {
	svc := New(config.Default(), inventory.NewStore(nil, 0, 1), nil, nil)
	calls := 0
	read := func() (any, error) {
		calls++
		if calls == 1 {
			svc.clearCaches()
		}
		return "fresh", nil
	}
	if _, err := svc.cachedAnalyzerRead(context.Background(), "faz", "/sys/status", nil, read); err != nil {
		t.Fatal(err)
	}
	svc.cacheMu.Lock()
	stored := len(svc.readCache)
	svc.cacheMu.Unlock()
	if stored != 0 {
		t.Fatalf("stale read was stored, cache size %d", stored)
	}
	if _, err := svc.cachedAnalyzerRead(context.Background(), "faz", "/sys/status", nil, read); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("reads = %d, want a second read after the generation bump", calls)
	}
}

func TestAnalyzerCacheSkipsLiveDevicePathsAndEvicts(t *testing.T) {
	if !cacheableAnalyzerRead("/sys/status") || !cacheableAnalyzerRead("/dvmdb/device?filter=name") || !cacheableAnalyzerRead("/dvmdb/adom/test-adom-primary/device") || !cacheableAnalyzerRead("/logview/adom/test-adom-primary/logfields") {
		t.Fatal("stable analyzer reads were treated as live")
	}
	if cacheableAnalyzerRead("/dvmdb/adom/test-adom-primary/device/edge") || cacheableAnalyzerRead("/dvmdb/adom/test-adom-primary/group") {
		t.Fatal("live dvmdb path was cached")
	}

	svc := New(config.Default(), inventory.NewStore(nil, 0, 1), nil, nil)
	calls := 0
	read := func() (any, error) {
		calls++
		return "live", nil
	}
	for range 2 {
		if _, err := svc.cachedAnalyzerRead(context.Background(), "faz", "/dvmdb/adom/test-adom-primary/device/edge", nil, read); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("live reads = %d, want 2", calls)
	}

	svc.cacheMu.Lock()
	svc.readCache["old"] = readCacheEntry{created: time.Now().Add(-time.Hour), value: "stale"}
	svc.cacheMu.Unlock()
	if _, err := svc.cachedAnalyzerRead(context.Background(), "faz", "/dvmdb/device", nil, func() (any, error) { return "devices", nil }); err != nil {
		t.Fatal(err)
	}
	svc.cacheMu.Lock()
	_, kept := svc.readCache["old"]
	svc.cacheMu.Unlock()
	if kept {
		t.Fatal("expired analyzer cache entry was kept")
	}
}

type stubResolver struct {
	addrs     []net.IPAddr
	addrErr   error
	cname     string
	cnameErr  error
	addrCalls int
	failCtx   bool
}

func (s *stubResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	s.addrCalls++
	if s.failCtx {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	return s.addrs, s.addrErr
}

func (s *stubResolver) LookupCNAME(context.Context, string) (string, error) {
	return s.cname, s.cnameErr
}

func TestDNSCacheBoundsBothRecordTypes(t *testing.T) {
	svc := New(config.Default(), nil, nil, nil)
	for i := range maxDNSCacheEntries {
		svc.dnsCache[fmt.Sprintf("%d.example", i)] = dnsCacheEntry{
			haveCNAME: true, cname: "target.example.", cnameExpiry: time.Now().Add(time.Minute),
		}
	}
	svc.storeAddresses("0.example", []net.IPAddr{{IP: net.IPv4(192, 0, 2, 1)}}, nil)
	if _, _, hit := svc.cachedCNAME("0.example"); !hit || len(svc.dnsCache) != maxDNSCacheEntries {
		t.Fatal("updating an existing host at capacity evicted a live record")
	}
	svc.storeAddresses("address.example", []net.IPAddr{{IP: net.IPv4(192, 0, 2, 2)}}, nil)
	if n := len(svc.dnsCache); n != maxDNSCacheEntries {
		t.Errorf("after address insertion: %d hosts, want %d", n, maxDNSCacheEntries)
	}
	svc.storeCNAME("alias.example", "target.example.", nil)
	if n := len(svc.dnsCache); n != maxDNSCacheEntries {
		t.Errorf("after CNAME insertion: %d hosts, want %d", n, maxDNSCacheEntries)
	}
}

func TestDNSCacheSeparatesRecordsAndNegatives(t *testing.T) {
	svc := New(config.Default(), inventory.NewStore(nil, 0, 1), nil, nil)
	resolver := &stubResolver{addrs: []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}}
	svc.resolver = resolver

	got, err := svc.lookupIPAddrWithCache(context.Background(), "copy.example")
	if err != nil || len(got) != 1 {
		t.Fatalf("lookup = %#v %v", got, err)
	}
	got[0].IP[len(got[0].IP)-1] = 9
	again, err := svc.lookupIPAddrWithCache(context.Background(), "copy.example")
	if err != nil || again[0].IP[len(again[0].IP)-1] == 9 {
		t.Fatalf("cached address was aliased: %#v %v", again, err)
	}
	if resolver.addrCalls != 1 {
		t.Fatalf("address lookups = %d, want 1", resolver.addrCalls)
	}

	svc.storeCNAME("cname-only.example", "target.example.", nil)
	if _, _, ok := svc.cachedAddresses("cname-only.example"); ok {
		t.Fatal("a CNAME entry answered an address lookup")
	}

	resolver.addrErr = errors.New("no such host")
	resolver.addrs = nil
	if _, err := svc.lookupIPAddrWithCache(context.Background(), "missing.example"); err == nil {
		t.Fatal("negative lookup returned no error")
	}
	calls := resolver.addrCalls
	if _, err := svc.lookupIPAddrWithCache(context.Background(), "missing.example"); err == nil || resolver.addrCalls != calls {
		t.Fatalf("negative result was not cached (calls %d -> %d)", calls, resolver.addrCalls)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	resolver.failCtx = true
	if _, err := svc.lookupIPAddrWithCache(cancelled, "late.example"); err == nil {
		t.Fatal("cancelled lookup succeeded")
	}
	if _, _, ok := svc.cachedAddresses("late.example"); ok {
		t.Fatal("context error was cached")
	}

	svc.dnsCacheMu.Lock()
	svc.dnsCache["old.example"] = dnsCacheEntry{
		haveAddresses: true,
		addressExpiry: time.Now().Add(-time.Second),
		addresses:     []net.IPAddr{{IP: net.IPv4(1, 2, 3, 4)}},
	}
	svc.dnsCache["mixed.example"] = dnsCacheEntry{
		haveAddresses: true,
		addressExpiry: time.Now().Add(-time.Second),
		haveCNAME:     true,
		cname:         "target.example.",
		cnameExpiry:   time.Now().Add(time.Minute),
	}
	svc.dnsCacheMu.Unlock()
	svc.storeAddresses("new.example", []net.IPAddr{{IP: net.IPv4(5, 6, 7, 8)}}, nil)
	svc.dnsCacheMu.RLock()
	_, oldKept := svc.dnsCache["old.example"]
	_, mixedKept := svc.dnsCache["mixed.example"]
	svc.dnsCacheMu.RUnlock()
	if oldKept {
		t.Fatal("expired DNS entry was kept")
	}
	if !mixedKept {
		t.Fatal("host with a live CNAME was evicted")
	}
}

// B1: a FortiManager proxy answer wraps each device's REST response, and the
// rows live inside it. Summarizers read through recordsOf, which must unwrap
// that envelope instead of returning the wrapper as a record.
func TestRecordsOfUnwrapsProxyResponseEnvelope(t *testing.T) {
	proxyData := []any{map[string]any{
		"target": "adom/test-adom-primary/device/edge",
		"status": map[string]any{"code": 0},
		"response": map[string]any{
			"http_status": 200,
			"results": []any{
				map[string]any{"name": "tunnel-a", "incoming_bytes": 10},
				map[string]any{"name": "tunnel-b", "incoming_bytes": 20},
			},
		},
	}}
	rows := recordsOf(proxyData)
	if len(rows) != 2 || rows[0]["name"] != "tunnel-a" || rows[1]["name"] != "tunnel-b" {
		t.Fatalf("recordsOf(proxy envelope) = %#v, want the two tunnel rows", rows)
	}
	// A proxy answer without rows must not surface the envelope as a record.
	empty := recordsOf([]any{map[string]any{"target": "edge", "response": map[string]any{"http_status": 404, "status": "error"}}})
	if len(empty) != 0 {
		t.Fatalf("recordsOf(error envelope) = %#v, want no rows", empty)
	}
}

// L6: a port-forwarding VIP applies only to its external port range. The
// parser stores a VIP's external address in Subnet/ExternalIP and splits it into
// StartIP/EndIP, so the fixture carries both.
func TestVIPExternalPortGatesTranslation(t *testing.T) {
	resolver := newAddressResolver([]fortinet.AddressObject{{
		Name: "vip-web", Type: "vip", Subnet: "203.0.113.10 255.255.255.255",
		StartIP: "203.0.113.10", EndIP: "203.0.113.10", ExternalIP: "203.0.113.10", MappedIP: "10.0.0.10",
		ExternalPort: "8443",
	}})
	flow := PolicyLookupInput{DestinationPort: 443, Protocol: "tcp"}
	if matched, known, _ := resolver.side([]string{"vip-web"}, false, net.ParseIP("203.0.113.10"), false, &flow); matched || !known {
		t.Fatalf("VIP destination outside forwarded port: matched=%v known=%v", matched, known)
	}
	flow.DestinationPort = 8443
	if matched, known, _ := resolver.side([]string{"vip-web"}, false, net.ParseIP("203.0.113.10"), false, &flow); !matched || !known {
		t.Fatalf("VIP destination on forwarded port: matched=%v known=%v", matched, known)
	}
	for _, tc := range []struct{ port, want int }{{8443, 1}, {443, 0}} {
		targets, uncertain := resolver.vipTargets([]string{"vip-web"}, net.ParseIP("203.0.113.10"), tc.port, "tcp")
		if uncertain || len(targets) != tc.want || len(vipEvidence(targets)) != tc.want || tc.want == 1 && targets[0].MappedIP != "10.0.0.10" {
			t.Fatalf("VIP targets for port %d: %+v, uncertain=%v", tc.port, targets, uncertain)
		}
	}
}

// L14 and L15: NTP is UDP only, and a service object that restricts the
// protocol without a port range covers every port of that protocol.
func TestServiceResolverProtocolOnlyObjects(t *testing.T) {
	if builtinProtocolPort(builtinServices["ntp"], "tcp", 123) {
		t.Fatal("NTP matched TCP; NTP is UDP only")
	}
	if !builtinProtocolPort(builtinServices["ntp"], "udp", 123) {
		t.Fatal("NTP did not match UDP 123")
	}
	resolver := newServiceResolver([]fortinet.ServiceObject{{Name: "any-tcp", Protocol: "TCP"}})
	matched, known := resolver.matchesOne("any-tcp", PolicyLookupInput{Protocol: "tcp", DestinationPort: 65000})
	if !matched || !known {
		t.Fatalf("protocol-only service = matched %v known %v, want a definitive match", matched, known)
	}
	if matched, known := resolver.matchesOne("any-tcp", PolicyLookupInput{Protocol: "udp", DestinationPort: 65000}); matched {
		t.Fatalf("protocol-only TCP service matched UDP (known %v)", known)
	}
}

// S12: the global ADOM is only read when the profile's ADOM allowlist names it,
// so an operator who restricted the profile does not get an unrequested read.
func TestGlobalADOMReadFollowsTheAllowlist(t *testing.T) {
	cfg := config.Default()
	cfg.Profiles = []config.ProfileConfig{{Name: "fmg", Product: config.ProductFortiManager, ADOMs: []string{"test-adom-primary"}}}
	svc := New(cfg, inventory.NewStore(nil, 0, 1), nil, nil)
	if svc.globalADOMAllowed("fmg") {
		t.Fatal("the global ADOM was read although the allowlist excludes it")
	}
	cfg.Profiles[0].ADOMs = []string{"test-adom-primary", "Global"}
	svc = New(cfg, inventory.NewStore(nil, 0, 1), nil, nil)
	if !svc.globalADOMAllowed("fmg") {
		t.Fatal("the global ADOM was not read although the allowlist names it")
	}
	// Without an allowlist every ADOM of the profile is readable, as before.
	cfg.Profiles[0].ADOMs = nil
	if !New(cfg, inventory.NewStore(nil, 0, 1), nil, nil).globalADOMAllowed("fmg") {
		t.Fatal("a profile without an allowlist was restricted")
	}
}
