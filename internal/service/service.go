package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type Service struct {
	cfg       config.Config
	store     *inventory.Store
	managers  map[string]fortinet.Manager
	analyzers map[string]fortinet.Analyzer
	timeout   time.Duration
	resolver  dnsResolver

	cacheMu     sync.Mutex
	objectCache map[string]objectCacheEntry
	policyCache map[string]policyCacheEntry
	// readCache holds FortiAnalyzer reads. An explicit FortiManager refresh
	// does not drop it: analyzer status and device lists are independent of
	// the FortiManager snapshot.
	readCache map[string]readCacheEntry
	// managerCache holds FortiManager /sys/status and the ADOM list.
	managerCache map[string]readCacheEntry
	// monitorCache holds short-lived FortiGate monitor GETs that stay
	// meaningful for the length of a ticket. The session table is not here.
	monitorCache     map[string]readCacheEntry
	interfaceSamples map[DeviceScope]counterSample
	// liveLookupCache holds one live policy-lookup tuple for a few seconds.
	liveLookupCache map[string]liveLookupEntry
	// objectListCache holds stripped list_policy_objects pages.
	objectListCache map[string]readCacheEntry
	// dnsCache caches DNS lookups with TTL
	dnsCacheMu sync.RWMutex
	dnsCache   map[string]dnsCacheEntry
	// flights shares concurrent cold reads of the same policies or objects.
	flights flightGroup
	// refreshMu prevents concurrent refresh_inventory calls from spawning
	// duplicate background refreshes.
	refreshMu sync.Mutex
	// background tracks refresh_inventory and web filter loads that outlive
	// the caller, so shutdown can wait for them before closing clients.
	background sync.WaitGroup
	// bgCtx bounds that detached work. It ignores the caller's cancellation,
	// which must not abort a refresh, but is cancelled at shutdown so the
	// process does not wait for a refresh it no longer needs.
	bgCtx    context.Context
	bgCancel context.CancelFunc
	// cacheEpoch increments on clearCaches. A read that started earlier
	// must not write its result back into the new maps.
	cacheEpoch atomic.Uint64
	webFilter  *webFilterCaches
	// ratingClients holds dedicated FortiManager rating accounts per profile
	// name; profiles without one rate with their own account.
	ratingClients map[string]RatingProxy
}

type dnsCacheEntry struct {
	addresses     []net.IPAddr
	addressErr    string
	addressExpiry time.Time
	haveAddresses bool
	cname         string
	cnameErr      string
	cnameExpiry   time.Time
	haveCNAME     bool
}

// RatingProxy is the part of a FortiManager client the rating lookup uses.
type RatingProxy interface {
	LookupURLRating(ctx context.Context, adom, device, vdom, target string) (fortinet.URLRating, error)
	ListFortiGateCategories(ctx context.Context, adom, device, vdom string) (map[int]string, error)
}

// SetRatingClient registers the dedicated rating account for a FortiManager
// profile (rating.api_key or rating.username/password).
func (s *Service) SetRatingClient(profile string, client RatingProxy) {
	if s.ratingClients == nil {
		s.ratingClients = make(map[string]RatingProxy)
	}
	s.ratingClients[profile] = client
}

// ratingProxyFor returns the dedicated rating account of a profile, or the
// profile's own FortiManager client.
func (s *Service) ratingProxyFor(profile string) (RatingProxy, string, error) {
	if client, ok := s.ratingClients[profile]; ok {
		return client, "dedicated rating account", nil
	}
	manager, err := s.manager(profile)
	if err != nil {
		return nil, "", err
	}
	proxy, ok := manager.(RatingProxy)
	if !ok {
		return nil, "", fmt.Errorf("FortiManager profile %q cannot proxy rating lookups", profile)
	}
	return proxy, "profile account", nil
}

// RatingDevice returns the configured rating FortiGate (rating.device), or
// "" when ratings use the FortiGate named in each request.
func (s *Service) RatingDevice() string {
	return strings.TrimSpace(s.cfg.Rating.Device)
}

func (s *Service) ResolveIPOwnership(ctx context.Context, query inventory.OwnershipQuery) (inventory.OwnershipResult, error) {
	if err := ctx.Err(); err != nil {
		return inventory.OwnershipResult{}, err
	}
	return s.store.ResolveIPOwnership(query)
}

type objectCacheEntry struct {
	created   time.Time
	addresses []fortinet.AddressObject
	services  []fortinet.ServiceObject
}

type policyCacheEntry struct {
	created     time.Time
	inventoryAt time.Time
	packageOID  int64
	policies    []fortinet.FirewallPolicy
}

type liveLookupEntry struct {
	created time.Time
	result  fortinet.ProxyResult
}

type dnsResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupCNAME(context.Context, string) (string, error)
}

func New(cfg config.Config, store *inventory.Store, managers map[string]fortinet.Manager, analyzers map[string]fortinet.Analyzer) *Service {
	service := &Service{
		cfg:             cfg,
		store:           store,
		managers:        managers,
		analyzers:       analyzers,
		timeout:         cfg.Server.RequestTimeoutDuration(),
		resolver:        net.DefaultResolver,
		objectCache:     make(map[string]objectCacheEntry),
		policyCache:     make(map[string]policyCacheEntry),
		readCache:       make(map[string]readCacheEntry),
		managerCache:    make(map[string]readCacheEntry),
		monitorCache:    make(map[string]readCacheEntry),
		liveLookupCache: make(map[string]liveLookupEntry),
		objectListCache: make(map[string]readCacheEntry),
		dnsCache:        make(map[string]dnsCacheEntry),
		webFilter:       newWebFilterCaches(),
	}
	service.bgCtx, service.bgCancel = context.WithCancel(context.Background())
	if store != nil {
		// Background refreshes re-read policy tables a tool already cached.
		// Explicit refresh_inventory clears those caches and does not use
		// this hook, so it does not warm what it just dropped.
		store.SetAfterRefresh(service.warmCachedPolicies)
	}
	return service
}

// DNS cache TTL for successful A/AAAA and CNAME lookups. Failures use a
// shorter TTL so a missing name is not queried on every call, and a name
// that appears later is not stuck for the full success interval.
const (
	dnsCacheTTL         = 5 * time.Minute
	dnsNegativeCacheTTL = 30 * time.Second
)

func (s *Service) lookupIPAddrWithCache(ctx context.Context, host string) ([]net.IPAddr, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("hostname is required")
	}
	if addresses, err, ok := s.cachedAddresses(host); ok {
		return addresses, err
	}
	shared, err := s.sharedRead(ctx, "dns-a\x00"+host, func() (any, error) {
		if addresses, cachedErr, ok := s.cachedAddresses(host); ok {
			return dnsAddrResult{addresses: addresses, err: cachedErr}, nil
		}
		addresses, lookupErr := s.resolver.LookupIPAddr(ctx, host)
		if isContextError(lookupErr) {
			return nil, lookupErr
		}
		s.storeAddresses(host, addresses, lookupErr)
		if lookupErr != nil {
			return dnsAddrResult{err: lookupErr}, nil
		}
		return dnsAddrResult{addresses: cloneIPAddrs(addresses)}, nil
	})
	if err != nil {
		return nil, err
	}
	result, _ := shared.(dnsAddrResult)
	if result.err != nil {
		return nil, result.err
	}
	return result.addresses, nil
}

type dnsAddrResult struct {
	addresses []net.IPAddr
	err       error
}

func (s *Service) lookupCNAMEWithCache(ctx context.Context, host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("hostname is required")
	}
	if cname, err, ok := s.cachedCNAME(host); ok {
		return cname, err
	}
	shared, err := s.sharedRead(ctx, "dns-c\x00"+host, func() (any, error) {
		if cname, cachedErr, ok := s.cachedCNAME(host); ok {
			return dnsNameResult{cname: cname, err: cachedErr}, nil
		}
		cname, lookupErr := s.resolver.LookupCNAME(ctx, host)
		if isContextError(lookupErr) {
			return nil, lookupErr
		}
		s.storeCNAME(host, cname, lookupErr)
		return dnsNameResult{cname: cname, err: lookupErr}, nil
	})
	if err != nil {
		return "", err
	}
	result, _ := shared.(dnsNameResult)
	if result.err != nil {
		return "", result.err
	}
	return result.cname, nil
}

type dnsNameResult struct {
	cname string
	err   error
}

func (s *Service) cachedAddresses(host string) ([]net.IPAddr, error, bool) {
	s.dnsCacheMu.RLock()
	entry, ok := s.dnsCache[host]
	s.dnsCacheMu.RUnlock()
	if !ok || !entry.haveAddresses || time.Now().After(entry.addressExpiry) {
		return nil, nil, false
	}
	if entry.addressErr != "" {
		return nil, fmt.Errorf("%s", entry.addressErr), true
	}
	return cloneIPAddrs(entry.addresses), nil, true
}

func (s *Service) cachedCNAME(host string) (string, error, bool) {
	s.dnsCacheMu.RLock()
	entry, ok := s.dnsCache[host]
	s.dnsCacheMu.RUnlock()
	if !ok || !entry.haveCNAME || time.Now().After(entry.cnameExpiry) {
		return "", nil, false
	}
	if entry.cnameErr != "" {
		return "", fmt.Errorf("%s", entry.cnameErr), true
	}
	return entry.cname, nil, true
}

func (s *Service) storeAddresses(host string, addresses []net.IPAddr, err error) {
	s.dnsCacheMu.Lock()
	defer s.dnsCacheMu.Unlock()
	s.evictDNSLocked(host)
	entry := s.dnsCache[host]
	entry.haveAddresses = true
	entry.addresses = cloneIPAddrs(addresses)
	entry.addressErr = ""
	ttl := dnsCacheTTL
	if err != nil {
		entry.addresses = nil
		entry.addressErr = err.Error()
		ttl = dnsNegativeCacheTTL
	}
	entry.addressExpiry = time.Now().Add(ttl)
	s.dnsCache[host] = entry
}

func (s *Service) storeCNAME(host, cname string, err error) {
	s.dnsCacheMu.Lock()
	defer s.dnsCacheMu.Unlock()
	s.evictDNSLocked(host)
	entry := s.dnsCache[host]
	entry.haveCNAME = true
	entry.cname = cname
	entry.cnameErr = ""
	ttl := dnsCacheTTL
	if err != nil {
		entry.cname = ""
		entry.cnameErr = err.Error()
		ttl = dnsNegativeCacheTTL
	}
	entry.cnameExpiry = time.Now().Add(ttl)
	s.dnsCache[host] = entry
}

func cloneIPAddrs(addresses []net.IPAddr) []net.IPAddr {
	if len(addresses) == 0 {
		return nil
	}
	cloned := make([]net.IPAddr, len(addresses))
	for i, address := range addresses {
		cloned[i] = address
		cloned[i].IP = append(net.IP(nil), address.IP...)
	}
	return cloned
}

// maxDNSCacheEntries bounds the DNS cache independently of the TTLs, so a
// client that resolves many distinct names cannot grow it without limit.
const maxDNSCacheEntries = 4096

func (s *Service) evictDNSLocked(incoming string) {
	now := time.Now()
	for host, entry := range s.dnsCache {
		addressesDead := !entry.haveAddresses || now.After(entry.addressExpiry)
		cnameDead := !entry.haveCNAME || now.After(entry.cnameExpiry)
		if addressesDead && cnameDead {
			delete(s.dnsCache, host)
		}
	}
	// A second record for an existing host needs no additional slot.
	if _, exists := s.dnsCache[incoming]; exists {
		return
	}
	for len(s.dnsCache) >= maxDNSCacheEntries {
		oldestHost := ""
		var oldest time.Time
		for host, entry := range s.dnsCache {
			expiry := entry.addressExpiry
			if entry.cnameExpiry.After(expiry) {
				expiry = entry.cnameExpiry
			}
			if oldestHost == "" || expiry.Before(oldest) {
				oldestHost, oldest = host, expiry
			}
		}
		if oldestHost == "" {
			return
		}
		delete(s.dnsCache, oldestHost)
	}
}

func (s *Service) InventoryStatus(q InventoryQuery, maxBytes int) (InventoryPage, error) {
	if s.store == nil {
		return InventoryPage{}, fmt.Errorf("inventory store is not configured")
	}
	return s.PageInventory(s.store.ReadOnlySnapshot(), q, maxBytes)
}

// RefreshInventory refreshes the inventory and drops cached FortiManager
// objects, policies, monitor reads, live lookups and web filter settings,
// so a caller who just changed configuration gets fresh answers on the next
// lookup. FortiAnalyzer reads keep their own TTL.
//
// The refresh runs detached from the caller: a client that stops waiting
// does not cancel it, which would publish a partial snapshot marked stale.
// Return the first inventory page, using the current generation with
// refresh_in_progress if the caller stops waiting.
func (s *Service) RefreshInventory(ctx context.Context, maxBytes int) (InventoryPage, error) {
	if s.store == nil {
		return InventoryPage{}, fmt.Errorf("inventory store is not configured")
	}
	if !s.refreshMu.TryLock() {
		return s.InventoryStatus(InventoryQuery{}, maxBytes)
	}
	done := make(chan struct{})
	s.goBackground(func() {
		defer close(done)
		// The worker still owns the refresh if its caller stops waiting.
		defer s.refreshMu.Unlock()
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("inventory refresh panicked", "panic", fmt.Sprint(recovered))
			}
		}()
		refreshCtx, cancel := context.WithTimeout(s.backgroundContext(), s.cfg.RefreshTimeoutDuration())
		defer cancel()
		s.store.Refresh(refreshCtx)
		s.clearCaches()
	})
	select {
	case <-done:
	case <-ctx.Done():
	}
	return s.InventoryStatus(InventoryQuery{}, maxBytes)
}

// WaitBackground blocks until refresh_inventory calls and web filter loads
// started with goBackground have finished.
func (s *Service) WaitBackground() {
	s.background.Wait()
}

// Shutdown cancels detached background work (a refresh_inventory that outlived
// its caller, a running web filter load) so WaitBackground returns promptly at
// shutdown instead of waiting for the whole refresh timeout.
func (s *Service) Shutdown() {
	if s != nil && s.bgCancel != nil {
		s.bgCancel()
	}
}

// backgroundContext is the parent of detached background work: it ignores the
// caller's deadline but is cancelled at shutdown.
func (s *Service) backgroundContext() context.Context {
	ctx := context.Background()
	if s != nil && s.bgCtx != nil {
		ctx = s.bgCtx
	}
	return fortinet.WithBackgroundPriority(ctx)
}

func (s *Service) goBackground(fn func()) {
	s.background.Go(func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("background task panicked", "panic", fmt.Sprint(recovered))
			}
		}()
		fn()
	})
}

func (s *Service) clearCaches() {
	s.cacheEpoch.Add(1)
	s.cacheMu.Lock()
	s.objectCache = make(map[string]objectCacheEntry)
	s.policyCache = make(map[string]policyCacheEntry)
	s.managerCache = make(map[string]readCacheEntry)
	s.monitorCache = make(map[string]readCacheEntry)
	s.interfaceSamples = nil
	s.liveLookupCache = make(map[string]liveLookupEntry)
	s.objectListCache = make(map[string]readCacheEntry)
	s.cacheMu.Unlock()
	s.webFilter.clear()
}

// cacheWriteAllowed reports whether a read that observed epoch may store
// its result. The caller holds the mutex that clearCaches takes for that map.
func (s *Service) cacheWriteAllowed(epoch uint64) bool {
	return s.cacheEpoch.Load() == epoch
}

// Return scoped metadata and read-only device references separately so
// paging can count all assignments but copy only the devices it returns.
func (s *Service) scopeInventory(snapshot inventory.Snapshot, q InventoryQuery) (inventory.Snapshot, []*fortinet.Device, error) {
	profile, adom := q.Profile, q.ADOM
	stored := snapshot
	devices := make([]*fortinet.Device, 0, len(snapshot.Devices))
	{
		filtered := snapshot
		matchingProfiles := make(map[string]struct{})
		type domain struct{ profile, adom string }
		selected := make(map[domain]bool)
		filtered.Devices = nil
		for i := range snapshot.Devices {
			device := &snapshot.Devices[i]
			if (profile == "" || device.Profile == profile) && (adom == "" || device.ADOM == adom) && (q.Device == "" || device.Name == q.Device) && s.profileAllowsADOM(device.Profile, device.ADOM) {
				devices = append(devices, device)
				matchingProfiles[device.Profile] = struct{}{}
				selected[domain{device.Profile, device.ADOM}] = true
			}
		}
		if q.Device != "" && len(selected) == 0 {
			return inventory.Snapshot{}, nil, fmt.Errorf("device %q is not inventoried in the selected scope", q.Device)
		}
		filtered.ADOMs = make([]inventory.ADOMRecord, 0, len(snapshot.ADOMs))
		for _, record := range snapshot.ADOMs {
			if profile != "" && record.Profile != profile {
				continue
			}
			if adom != "" && record.ADOM.Name != adom {
				continue
			}
			if !s.profileAllowsADOM(record.Profile, record.ADOM.Name) {
				continue
			}
			if q.Device != "" {
				if !selected[domain{record.Profile, record.ADOM.Name}] {
					continue
				}
				// Keep the device's effective targets, not other members of
				// every package in the ADOM.
				record.Packages = nil
				record.PackagesKnown = false
			}
			filtered.ADOMs = append(filtered.ADOMs, record)
			matchingProfiles[record.Profile] = struct{}{}
		}
		filtered.Profiles = make([]inventory.ProfileState, 0, len(snapshot.Profiles))
		for _, state := range snapshot.Profiles {
			if profile != "" && state.Profile != profile {
				continue
			}
			if profile == "" && (adom != "" || q.Device != "") {
				if _, ok := matchingProfiles[state.Profile]; !ok {
					continue
				}
			}
			filtered.Profiles = append(filtered.Profiles, state)
		}
		filtered.Errors = make([]inventory.RefreshError, 0, len(snapshot.Errors))
		for _, refreshError := range snapshot.Errors {
			if profile != "" && refreshError.Profile != "" && refreshError.Profile != profile {
				continue
			}
			if adom != "" && refreshError.ADOM != "" && refreshError.ADOM != adom {
				continue
			}
			if refreshError.ADOM != "" && !s.profileAllowsADOM(refreshError.Profile, refreshError.ADOM) {
				continue
			}
			if q.Device != "" && (refreshError.Device != "" && refreshError.Device != q.Device || refreshError.ADOM != "" && !selected[domain{refreshError.Profile, refreshError.ADOM}]) {
				continue
			}
			if profile == "" && (adom != "" || q.Device != "") && refreshError.ADOM == "" {
				if _, ok := matchingProfiles[refreshError.Profile]; !ok {
					continue
				}
			}
			filtered.Errors = append(filtered.Errors, refreshError)
		}
		filtered.UnavailableDevices = make([]inventory.DeviceNotice, 0, len(snapshot.UnavailableDevices))
		for _, notice := range snapshot.UnavailableDevices {
			if (q.Device == "" || q.Device == notice.Device) && (profile == "" || notice.Profile == profile) && (adom == "" || notice.ADOM == adom) && s.profileAllowsADOM(notice.Profile, notice.ADOM) {
				filtered.UnavailableDevices = append(filtered.UnavailableDevices, notice)
			}
		}
		snapshot = filtered
	}
	if profile != "" || adom != "" {
		if !scopeKnown(stored, profile, adom) {
			scope := profile
			if adom != "" {
				scope = profile + "/" + adom
			}
			return inventory.Snapshot{}, nil, fmt.Errorf("no inventory record matches %q; check the profile and ADOM names, or run refresh_inventory", scope)
		}
	}
	if !q.IncludeRaw {
		for index := range snapshot.ADOMs {
			snapshot.ADOMs[index].ADOM.Raw = nil
		}
	}
	return snapshot, devices, nil
}

func projectDevices(rows []*fortinet.Device, q InventoryQuery) []fortinet.Device {
	devices := make([]fortinet.Device, len(rows))
	for i, row := range rows {
		devices[i] = *row
		device := &devices[i]
		if !q.IncludeInterfaces {
			device.Interfaces = nil
		}
		if !q.IncludeRoutes {
			device.Routes = nil
			device.PolicyRoutes = nil
			device.SDWAN = nil
		}
		if !q.IncludeRaw {
			stripDeviceRaw(device)
		}
	}
	return devices
}

// scopeKnown reports whether the stored snapshot knows the requested profile
// and ADOM anywhere, so a filter that matches nothing can be told apart from an
// empty inventory.
func scopeKnown(snapshot inventory.Snapshot, profile, adom string) bool {
	match := func(candidateProfile, candidateADOM string) bool {
		if profile != "" && candidateProfile != profile {
			return false
		}
		return adom == "" || candidateADOM == adom
	}
	for _, record := range snapshot.ADOMs {
		if match(record.Profile, record.ADOM.Name) {
			return true
		}
	}
	for _, device := range snapshot.Devices {
		if match(device.Profile, device.ADOM) {
			return true
		}
	}
	for _, notice := range snapshot.UnavailableDevices {
		if match(notice.Profile, notice.ADOM) {
			return true
		}
	}
	for _, state := range snapshot.Profiles {
		if match(state.Profile, "") {
			return true
		}
	}
	return false
}

// stripDeviceRaw drops the appliance records that parsed fields already
// summarize. Raw payloads dominate token cost and rarely add evidence.
func stripDeviceRaw(device *fortinet.Device) {
	device.Raw = nil
	if device.Interfaces != nil {
		device.Interfaces = stripInterfaceRaw(device.Interfaces)
	}
	if device.Routes != nil {
		routes := make([]fortinet.Route, len(device.Routes))
		copy(routes, device.Routes)
		for index := range routes {
			routes[index].Raw = nil
		}
		device.Routes = routes
	}
}

func stripInterfaceRaw(interfaces []fortinet.Interface) []fortinet.Interface {
	result := make([]fortinet.Interface, len(interfaces))
	copy(result, interfaces)
	for index := range result {
		result[index].Raw = nil
	}
	return result
}

// interfaceSnapshotUsable reports whether the stored interface list itself
// was read. A zone or route failure sets DataError and must not force
// another interface read.
func interfaceSnapshotUsable(device fortinet.Device) bool {
	if len(device.Interfaces) == 0 {
		return false
	}
	for stage := range strings.SplitSeq(device.DataError, ",") {
		if strings.TrimSpace(stage) == "list_interfaces" {
			return false
		}
	}
	return true
}

// GetInterfaces returns a FortiGate's interfaces with zones. The inventory
// snapshot already holds them (refreshed on the inventory interval), so they
// are served from there without a request unless fresh is set, the device
// is not inventoried, or its last interface read failed.
func (s *Service) GetInterfaces(ctx context.Context, profile, adom, device string, vdom string, includeRaw, fresh bool) (any, error) {
	manager, adom, err := s.resolveDeviceScope(profile, adom, device)
	if err != nil {
		return nil, err
	}
	if err := s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	if !fresh && s.store != nil {
		matches := s.store.FindDevices(manager.Name(), adom, device)
		if len(matches) == 1 && interfaceSnapshotUsable(matches[0]) {
			inventoried := matches[0]
			interfaces := inventoried.Interfaces
			if !includeRaw {
				interfaces = stripInterfaceRaw(interfaces)
			}
			note := "Served from the inventory snapshot (FortiManager device database as of data_as_of); pass fresh=true to read FortiManager now."
			if inventoried.DataError != "" {
				note = "Interfaces are from the inventory snapshot (data_as_of). data_error names a zone or route read that failed on the last refresh; pass fresh=true to read FortiManager now."
			}
			result := map[string]any{
				"profile": manager.Name(), "adom": adom, "device": device, "source": "inventory_snapshot", "data_as_of": inventoried.DataAsOf,
				"note": note,
			}
			if inventoried.DataError != "" {
				result["data_error"] = inventoried.DataError
			}
			if vdom != "" {
				result["vdom"] = vdom
				interfaces = interfacesInVDOM(interfaces, vdom)
			}
			result["interfaces"] = interfaces
			return result, nil
		}
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	shared, err := s.sharedRead(ctx, "ifaces\x00"+s.deviceCachePrefix()+manager.Name()+"\x00"+adom+"\x00"+device, func() (any, error) {
		return fortinet.ReadScopedInterfaces(ctx, manager, adom, device)
	})
	// A failed zone read can still return usable interfaces. Passing its error
	// through sharedRead also lets a live waiter retry a canceled request.
	interfaces, _ := shared.([]fortinet.Interface)
	if err != nil && interfaces == nil {
		return nil, err
	}
	warnings := []inventory.RefreshError{}
	if err != nil {
		warnings = append(warnings, serviceRefreshError(manager.Name(), adom, device, "", "list_interface_zones", err))
	}
	if !includeRaw {
		interfaces = stripInterfaceRaw(interfaces)
	}
	if vdom == "" {
		return map[string]any{"profile": manager.Name(), "adom": adom, "device": device, "source": "fortimanager", "interfaces": interfaces, "errors": warnings}, nil
	}
	return map[string]any{"profile": manager.Name(), "adom": adom, "device": device, "vdom": vdom, "source": "fortimanager", "interfaces": interfacesInVDOM(interfaces, vdom), "errors": warnings}, nil
}

func interfacesInVDOM(interfaces []fortinet.Interface, vdom string) []fortinet.Interface {
	filtered := make([]fortinet.Interface, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.VDOM == vdom {
			filtered = append(filtered, iface)
		}
	}
	return filtered
}

func (s *Service) resolveDeviceScope(profile, adom, device string) (fortinet.Manager, string, error) {
	adom, err := s.scopeADOM(profile, adom, device)
	if err != nil {
		return nil, "", err
	}
	manager, err := s.managerForScope(profile, adom, device)
	return manager, adom, err
}

// scopeADOM returns adom, or the ADOM of device from inventory when adom is
// empty, so tools accept a FortiGate name alone.
func (s *Service) scopeADOM(profile, adom, device string) (string, error) {
	adom, device = strings.TrimSpace(adom), strings.TrimSpace(device)
	if adom != "" {
		return adom, nil
	}
	if device == "" || s.store == nil {
		return "", fmt.Errorf("adom is required (or pass device: its ADOM is taken from the inventory)")
	}
	var found []string
	for _, candidate := range s.store.FindDevices(profile, "", device) {
		found = append(found, candidate.ADOM)
	}
	found = uniqueStrings(found)
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return "", fmt.Errorf("device %q exists in several ADOMs (%s); pass adom", device, strings.Join(found, ", "))
	case !s.store.HasSnapshot():
		return "", fmt.Errorf("adom is required while the inventory loads: %s", inventory.NotReadyMessage(s.store.Snapshot()))
	default:
		return "", fmt.Errorf("device %q is not in the inventory; pass adom or check the name with inventory_status", device)
	}
}

// proxyTimeoutSeconds asks FortiManager to give up on a FortiGate 5 s before
// the caller's deadline, so a silent FortiGate yields a clear timeout and
// frees the request lane instead of holding it for FortiManager's 60 s.
func proxyTimeoutSeconds(ctx context.Context) int {
	seconds := 60
	if deadline, ok := ctx.Deadline(); ok {
		seconds = int(time.Until(deadline).Seconds()) - 5
	}
	return min(max(seconds, 5), 60)
}

func (s *Service) GetFortiManagerSettings(ctx context.Context, profile, adom, device, vdom, resource string) (fortinet.ProxyResult, error) {
	resource = canonicalFortiGateResource(resource)
	if err := validateFortiGateReadResource(resource); err != nil {
		return fortinet.ProxyResult{}, err
	}
	manager, adom, err := s.resolveDeviceScope(profile, adom, device)
	if err != nil {
		return fortinet.ProxyResult{}, err
	}
	if err := s.validateManagerADOM(manager, adom); err != nil {
		return fortinet.ProxyResult{}, err
	}
	return s.readProxy(ctx, manager, DeviceScope{Profile: manager.Name(), ADOM: adom, Device: device, VDOM: vdom}, resource, nil)
}

func (s *Service) readProxy(ctx context.Context, manager fortinet.Manager, scope DeviceScope, resource string, monitor *monitorReads) (fortinet.ProxyResult, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	adom, device, vdom := scope.ADOM, scope.Device, scope.VDOM
	ttl, cacheable := cacheableProxyResource(resource)
	prefix := s.deviceCachePrefix()
	if monitor != nil {
		if prefix != monitor.generation {
			return fortinet.ProxyResult{}, fmt.Errorf("inventory identity changed during monitor read")
		}
		prefix += "focused\x00"
	}
	key := prefix + strings.Join([]string{manager.Name(), adom, device, vdom, resource}, "\x00")
	epoch := s.cacheEpoch.Load()
	if cacheable {
		if value, ok := s.loadCached(&s.monitorCache, key, ttl); ok {
			if result, ok := value.(fortinet.ProxyResult); ok {
				return result, nil
			}
		}
	}
	shared, err := s.sharedRead(ctx, "proxy\x00"+key, func() (any, error) {
		if cacheable {
			if value, ok := s.loadCached(&s.monitorCache, key, ttl); ok {
				return value, nil
			}
		}
		var result fortinet.ProxyResult
		var readErr error
		if reader, ok := manager.(fortinet.ProxyTimeoutReader); ok {
			result, readErr = reader.ProxyGetTimeout(ctx, adom, device, vdom, resource, proxyTimeoutSeconds(ctx))
		} else {
			result, readErr = manager.ProxyGet(ctx, adom, device, vdom, resource)
		}
		if readErr != nil {
			return nil, readErr
		}
		if monitor != nil {
			if err := monitor.validate(resource, result); err != nil {
				return nil, err
			}
		}
		if result.ReadAt.IsZero() {
			result.ReadAt = time.Now()
		}
		if cacheable {
			s.storeCacheValue(&s.monitorCache, key, result, ttl, epoch)
		}
		return result, nil
	})
	if err != nil {
		return fortinet.ProxyResult{}, err
	}
	result, _ := shared.(fortinet.ProxyResult)
	return result, nil
}

func (s *Service) GetFortiManagerRead(ctx context.Context, profile, resource string, data map[string]any) (any, error) {
	resource, err := validateFortiManagerReadResource(resource)
	if err != nil {
		return nil, err
	}
	manager, err := s.manager(profile)
	if err != nil {
		return nil, err
	}
	configured, _ := s.cfg.Profile(manager.Name(), config.ProductFortiManager)
	if err := fortinet.ValidateReadScope(resource, len(configured.ADOMs) > 0, func(adom string) error {
		return s.validateManagerADOM(manager, adom)
	}); err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	encoded, _ := json.Marshal(data)
	key := manager.Name() + "\x00" + resource + "\x00" + string(encoded)
	cacheable := cacheableManagerRead(resource)
	epoch := s.cacheEpoch.Load()
	if cacheable {
		if value, ok := s.loadCached(&s.managerCache, key, managerMetaCacheTTL); ok {
			return value, nil
		}
	}
	return s.sharedRead(ctx, "fmg\x00"+key, func() (any, error) {
		if cacheable {
			if value, ok := s.loadCached(&s.managerCache, key, managerMetaCacheTTL); ok {
				return value, nil
			}
		}
		value, err := manager.Read(ctx, resource, data)
		if err != nil {
			return nil, err
		}
		if cacheable {
			s.storeCacheValue(&s.managerCache, key, value, managerMetaCacheTTL, epoch)
		}
		return value, nil
	})
}

// PolicyListInput selects firewall policies for list_firewall_policies.
type PolicyListInput struct {
	Profile    string `json:"profile,omitempty" jsonschema:"FortiManager profile. Omit only when the ADOM and any device supplied identify one manager."`
	ADOM       string `json:"adom,omitempty" jsonschema:"ADOM containing the policy package; taken from the inventory when device is given"`
	Package    string `json:"package,omitempty" jsonschema:"Policy package name or nested path such as folder/package; all packages of the ADOM (or of the device) when omitted"`
	Device     string `json:"device,omitempty" jsonschema:"Limit to packages assigned to this managed FortiGate"`
	IPVersion  string `json:"ip_version,omitempty" jsonschema:"ipv4 (default) or ipv6; FortiOS 6.4+ keeps both in one policy table and each policy is listed for the families it has addresses for"`
	PolicyID   *int   `json:"policy_id,omitempty" jsonschema:"Return only this policy ID (for example one reported by lookup_firewall_policy)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"Maximum policies to return across packages, default 100, at most 1000"`
	Offset     int    `json:"offset,omitempty" jsonschema:"Number of matching policies to skip, for paging"`
	IncludeRaw bool   `json:"include_raw,omitempty" jsonschema:"Include the raw appliance records (large). Parsed fields already carry the evidence; leave false unless a field is missing."`
}

const (
	defaultPolicyListLimit = 100
	maxPolicyListLimit     = 1000
	defaultObjectListLimit = 100
	maxObjectListLimit     = 1000
)

func validatePolicyID(id *int) error {
	if id != nil && *id <= 0 {
		return fmt.Errorf("policy_id must be positive. Omit it for all policies. For implicit deny (ID 0), check traffic logs with search_fortianalyzer_logs")
	}
	return nil
}

// ListPolicies lists firewall policies through the shared policy cache, so
// lookups and listings of the same package read it once. With device the
// packages come from the inventory's package targets; FortiManager is asked
// for the package list only when those are unknown or unverified.
func (s *Service) ListPolicies(ctx context.Context, input PolicyListInput) (any, error) {
	if err := validatePolicyID(input.PolicyID); err != nil {
		return nil, err
	}
	packageName, device := strings.TrimSpace(input.Package), strings.TrimSpace(input.Device)
	manager, adom, err := s.resolveDeviceScope(input.Profile, input.ADOM, device)
	if err != nil {
		return nil, err
	}
	if err := s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	ipv6 := false
	selectedIPVersion := "ipv4"
	switch strings.ToLower(strings.TrimSpace(input.IPVersion)) {
	case "", "4", "ipv4":
	case "6", "ipv6":
		ipv6, selectedIPVersion = true, "ipv6"
	default:
		return nil, fmt.Errorf("ip_version must be ipv4 or ipv6")
	}
	limit := input.Limit
	if limit <= 0 {
		limit = defaultPolicyListLimit
	}
	limit = min(limit, maxPolicyListLimit)
	if input.Offset < 0 {
		return nil, fmt.Errorf("offset must not be negative")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	var snapshot inventory.Snapshot
	if s.store != nil {
		snapshot = s.store.Snapshot()
	}
	packages := []string{packageName}
	targetDevice := fortinet.Device{Name: device}
	scopeWarnings := make([]string, 0)
	scopeErrors := make([]inventory.RefreshError, 0)
	packageMissing := false
	scopeUnavailable := packageScopeUnavailable(snapshot, manager.Name(), adom)
	scopeVerified := device == ""
	if device != "" && s.store != nil {
		if matches := s.store.FindDevices(manager.Name(), adom, device); len(matches) > 0 {
			targetDevice = matches[0]
		}
		scopeVerified = !scopeUnavailable && targetDevice.ADOM == adom && (len(targetDevice.VDOMs) > 0 || len(targetDevice.Packages) > 0)
	}
	listedPackages, havePackageList := s.snapshotPackages(manager.Name(), adom)
	switch {
	case packageName == "" && device != "" && scopeVerified && len(targetDevice.Packages) > 0:
		// The inventory already maps this device to its packages.
		packages = append([]string(nil), targetDevice.Packages...)
	case packageName == "":
		listed, listErr := s.policyPackageList(ctx, manager, adom, listedPackages, havePackageList)
		if listErr != nil {
			if device == "" || len(targetDevice.Packages) == 0 {
				return nil, listErr
			}
			scopeVerified = false
			scopeWarnings = append(scopeWarnings, fmt.Sprintf("Could not refresh policy packages for %s/%s: %v; using last-known-good package associations.", adom, device, listErr))
			scopeErrors = append(scopeErrors, serviceRefreshError(manager.Name(), adom, device, "", "list_policy_packages", listErr))
			packages = append([]string(nil), targetDevice.Packages...)
		} else {
			packages = make([]string, 0, len(listed))
			for _, pkg := range listed {
				if device == "" || policyScopeIncludes(pkg.Members, targetDevice, "") {
					packages = append(packages, pkg.Name)
				}
			}
		}
	case device != "" && scopeVerified && slices.Contains(targetDevice.Packages, packageName):
		// The inventory confirms the package is assigned to the device.
	case device != "":
		listed, listErr := s.policyPackageList(ctx, manager, adom, listedPackages, havePackageList)
		if listErr != nil {
			scopeVerified = false
			scopeWarnings = append(scopeWarnings, fmt.Sprintf("Could not verify policy package %q scope for %s/%s: %v", packageName, adom, device, listErr))
			scopeErrors = append(scopeErrors, serviceRefreshError(manager.Name(), adom, device, packageName, "list_policy_packages", listErr))
		} else {
			found := false
			for _, pkg := range listed {
				if pkg.Name != packageName {
					continue
				}
				found = true
				if !policyScopeIncludes(pkg.Members, targetDevice, "") {
					scopeVerified = false
					scopeWarnings = append(scopeWarnings, fmt.Sprintf("Policy package %q is not assigned to %s/%s; package scope is unverified.", packageName, adom, device))
				}
				break
			}
			if !found {
				packageMissing = true
				scopeVerified = false
				scopeWarnings = append(scopeWarnings, fmt.Sprintf("Policy package %q was not found in ADOM %q; package scope is unverified.", packageName, adom))
				scopeErrors = append(scopeErrors, serviceRefreshError(manager.Name(), adom, device, packageName, "list_policy_packages", fmt.Errorf("policy package %q was not found in ADOM %q", packageName, adom)))
			}
		}
	}
	packages = uniqueStrings(packages)
	result := map[string]any{"profile": manager.Name(), "adom": adom, "ip_version": selectedIPVersion, "packages": map[string]any{}}
	if device != "" {
		result["device"] = device
		result["package_scope_verified"] = scopeVerified
		if len(targetDevice.VDOMs) > 0 {
			result["vdoms"] = append([]string(nil), targetDevice.VDOMs...)
		}
		if len(targetDevice.PackageTargets) > 0 {
			result["package_targets"] = append([]fortinet.PackageTarget(nil), targetDevice.PackageTargets...)
		}
	}
	warnings := append([]string(nil), scopeWarnings...)
	if scopeUnavailable && device != "" {
		warnings = append(warnings, "Package assignments could not be verified. Device-group assignments may be missing.")
	}
	packageResults := result["packages"].(map[string]any)
	total, skipped, returned := 0, 0, 0
	for _, pkg := range packages {
		if packageMissing && pkg == packageName {
			packageResults[pkg] = structuredServiceError(fmt.Errorf("policy package %q was not found in ADOM %q", pkg, adom))
			continue
		}
		policies, legacyStart, policyErr := s.familyPolicies(ctx, manager, adom, pkg, ipv6, snapshot.GeneratedAt)
		if policyErr != nil {
			scopeErrors = append(scopeErrors, serviceRefreshError(manager.Name(), adom, device, pkg, "list_policies", policyErr))
			if len(policies) == 0 {
				packageResults[pkg] = structuredServiceError(policyErr)
				continue
			}
		}
		selected := make([]fortinet.FirewallPolicy, 0, len(policies))
		for index, policy := range policies {
			if input.PolicyID != nil && policy.PolicyID != *input.PolicyID {
				continue
			}
			if !policyHasFamily(policy, ipv6) {
				continue
			}
			total++
			if skipped < input.Offset {
				skipped++
				continue
			}
			if returned >= limit {
				continue
			}
			returned++
			// Copy: the cached policies are shared with other calls.
			policy.Table = "policy"
			if index >= legacyStart {
				policy.Table = "policy6"
			}
			if device != "" && scopeVerified && policy.Device == "" {
				policy.Device = device
			}
			if !input.IncludeRaw {
				policy.Raw = nil
			}
			selected = append(selected, policy)
		}
		packageResults[pkg] = selected
	}
	result["total"], result["returned"], result["offset"], result["limit"] = total, returned, input.Offset, limit
	if input.Offset+returned < total {
		result["truncated"] = true
		warnings = append(warnings, fmt.Sprintf("%d of %d matching policies returned; continue with offset=%d, or narrow with package, device or policy_id.", returned, total, input.Offset+returned))
	}
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	if len(scopeErrors) > 0 {
		result["errors"] = scopeErrors
	}
	return result, nil
}

// policyHasFamily reports whether a policy can match flows of one IP
// family: FortiOS 6.4+ keeps IPv4 and IPv6 addresses in separate columns,
// and a policy with addresses of one family only applies to that family.
func policyHasFamily(policy fortinet.FirewallPolicy, ipv6 bool) bool {
	v4 := len(policy.SourceAddresses) > 0 || len(policy.DestinationAddresses) > 0 || policy.SourceInternetService || policy.DestinationInternetService
	v6 := len(policy.SourceAddresses6) > 0 || len(policy.DestinationAddresses6) > 0 || policy.SourceInternetService6 || policy.DestinationInternetService6
	if !v4 && !v6 {
		// Neither column was read; keep the policy rather than hide it.
		return true
	}
	if ipv6 {
		return v6
	}
	return v4
}

// ObjectListInput selects firewall objects for list_policy_objects.
type ObjectListInput struct {
	Profile                string `json:"profile,omitempty" jsonschema:"FortiManager profile. Omit only when the ADOM identifies one manager. A device can supply the ADOM."`
	ADOM                   string `json:"adom,omitempty" jsonschema:"ADOM containing the objects; taken from the inventory when device is given"`
	Device                 string `json:"device,omitempty" jsonschema:"A managed FortiGate name, used only to find the ADOM when adom is omitted"`
	ObjectType             string `json:"object_type" jsonschema:"Object path after /obj/, must start with firewall/: firewall/address, firewall/addrgrp, firewall/vip, firewall/service/custom, firewall/service/group, firewall/ippool"`
	Name                   string `json:"name,omitempty" jsonschema:"Read one object by exact name instead of the whole table"`
	Limit                  int    `json:"limit,omitempty" jsonschema:"Maximum objects per page, default 100, at most 1000; FortiManager returns only this page"`
	Offset                 int    `json:"offset,omitempty" jsonschema:"Number of objects to skip, for paging"`
	IncludeDynamicMappings bool   `json:"include_dynamic_mapping,omitempty" jsonschema:"Include per-device mappings (dynamic_mapping), which can be large"`
}

// ListObjects reads one ADOM object table (or one object by name). The page
// is cut by FortiManager (range), not after downloading the whole table,
// and per-device mappings are left out unless requested.
func (s *Service) ListObjects(ctx context.Context, input ObjectListInput) (any, error) {
	objectType := strings.TrimSpace(input.ObjectType)
	if err := validateObjectType(objectType); err != nil {
		return nil, err
	}
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, "")
	if err != nil {
		return nil, err
	}
	if err := s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	limit := input.Limit
	if limit <= 0 {
		limit = defaultObjectListLimit
	}
	limit = min(limit, maxObjectListLimit)
	if input.Offset < 0 {
		return nil, fmt.Errorf("offset must not be negative")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	resource := "/pm/config/adom/" + escapeSegment(adom) + "/obj/" + objectType
	data := map[string]any{}
	if input.Name != "" {
		resource += "/" + escapeSegment(input.Name)
	} else {
		data["range"] = []int{input.Offset, limit}
	}
	// The stripped page is safe to reuse. Dynamic mappings are large and stay live.
	cacheList := !input.IncludeDynamicMappings
	listKey := strings.Join([]string{manager.Name(), adom, objectType, input.Name, strconv.Itoa(input.Offset), strconv.Itoa(limit)}, "\x00")
	var objects any
	if cacheList {
		if value, ok := s.loadCached(&s.objectListCache, listKey, objectCacheTTL); ok {
			objects = value
		}
	}
	if objects == nil {
		epoch := s.cacheEpoch.Load()
		shared, err := s.sharedRead(ctx, "objlist\x00"+listKey+"\x00"+strconv.FormatBool(input.IncludeDynamicMappings), func() (any, error) {
			if cacheList {
				if value, ok := s.loadCached(&s.objectListCache, listKey, objectCacheTTL); ok {
					return value, nil
				}
			}
			read, readErr := manager.Read(ctx, resource, data)
			if readErr != nil {
				return nil, readErr
			}
			if cacheList {
				read = withoutDynamicMappings(read)
				s.storeCacheValue(&s.objectListCache, listKey, read, objectCacheTTL, epoch)
			}
			return read, nil
		})
		if err != nil {
			return nil, err
		}
		objects = shared
	}
	if rows, ok := objects.([]any); cacheList && ok {
		// Callers own the page slots. The cached records are already stripped.
		objects = slices.Clone(rows)
	}
	result := map[string]any{"profile": manager.Name(), "adom": adom, "object_type": objectType, "objects": limitAny(objects, limit)}
	if input.Name == "" {
		result["offset"], result["limit"] = input.Offset, limit
		if records, ok := objects.([]any); ok && len(records) >= limit {
			result["truncated"] = true
			result["hint"] = fmt.Sprintf("The page is full; more objects may exist. Continue with offset=%d, or read one object by name.", input.Offset+limit)
		}
	}
	return result, nil
}

// withoutDynamicMappings drops the per-device mappings of object records,
// which can be many times larger than the object itself.
func withoutDynamicMappings(value any) any {
	strip := func(record map[string]any) map[string]any {
		mapping, ok := fieldValue(record, "dynamic_mapping", "dynamic-mapping")
		if !ok {
			return record
		}
		copied := make(map[string]any, len(record))
		for key, field := range record {
			if !strings.EqualFold(key, "dynamic_mapping") && !strings.EqualFold(key, "dynamic-mapping") {
				copied[key] = field
			}
		}
		if rows, ok := mapping.([]any); mapping != nil && (!ok || len(rows) > 0) {
			copied["dynamic_mapping_omitted"] = true
		}
		return copied
	}
	switch typed := value.(type) {
	case []any:
		records := make([]any, len(typed))
		for index, item := range typed {
			if record, ok := item.(map[string]any); ok {
				records[index] = strip(record)
			} else {
				records[index] = item
			}
		}
		return records
	case map[string]any:
		return strip(typed)
	}
	return value
}

func serviceRefreshError(profile, adom, device, packageName, stage string, err error) inventory.RefreshError {
	info := fortinet.DescribeError(err)
	return inventory.RefreshError{
		Profile:    profile,
		ADOM:       adom,
		Device:     device,
		Package:    packageName,
		Stage:      stage,
		Kind:       info.Kind,
		Operation:  info.Operation,
		Code:       info.Code,
		HTTPStatus: info.HTTPStatus,
		Resource:   info.Resource,
		Retryable:  info.Retryable,
		Message:    err.Error(),
		Hint:       info.Hint,
	}
}

func structuredServiceError(err error) map[string]any {
	return map[string]any{
		"error":         err.Error(),
		"error_details": fortinet.DescribeError(err),
	}
}

func (s *Service) FortiAnalyzerStatus(ctx context.Context, profile string) (any, error) {
	analyzer, err := s.analyzer(profile)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	status, err := s.cachedAnalyzerRead(ctx, analyzer.Name(), "/sys/status", nil, func() (any, error) { return analyzer.Status(ctx) })
	if err != nil {
		return nil, err
	}
	return map[string]any{"profile": analyzer.Name(), "status": status.value}, nil
}

func (s *Service) SearchLogs(ctx context.Context, profile string, request fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
	analyzer, err := s.analyzer(profile)
	if err != nil {
		return fortinet.LogSearchResult{}, err
	}
	if request.ADOM == "" {
		if configured, configErr := s.cfg.Profile(analyzer.Name(), config.ProductFortiAnalyzer); configErr == nil && len(configured.ADOMs) == 1 {
			request.ADOM = configured.ADOMs[0]
		}
	}
	if request.ADOM != "" {
		if err := s.validateAnalyzerADOM(analyzer, request.ADOM); err != nil {
			return fortinet.LogSearchResult{}, err
		}
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	result, err := analyzer.SearchLogs(ctx, request)
	if result.Profile != "" && result.Profile != analyzer.Name() ||
		result.ADOM != "" && request.ADOM != "" && result.ADOM != request.ADOM ||
		result.Device != "" && request.Device != "" && result.Device != request.Device {
		return fortinet.LogSearchResult{}, fmt.Errorf("log search response conflicts with requested analyzer scope")
	}
	if err != nil {
		if LogResultUsable(result) {
			details := fortinet.DescribeError(err)
			result.ErrorDetails = &details
			switch details.Kind {
			case fortinet.ErrorKindPermission, fortinet.ErrorKindAuth, fortinet.ErrorKindInvalid:
				result.NextAction = &fortinet.LogNextAction{Kind: "correct_request", Reason: "Correct scope, input or appliance permissions before retrying. " + details.Hint}
				result.RecoveryAction = result.NextAction
			case fortinet.ErrorKindNotFound:
				if result.RecoveryAction != nil && result.RecoveryAction.Arguments != nil {
					args := *result.RecoveryAction.Arguments
					args.TaskID = ""
					result.NextAction = &fortinet.LogNextAction{Kind: "new_search", Tool: "search_fortianalyzer_logs", Arguments: &args, Reason: "The task is unavailable; repeat the original absolute window. Separate searches need not share a snapshot."}
					result.RecoveryAction = result.NextAction
				}
			}
			if result.NextAction != nil {
				result.Hint = result.NextAction.Reason
				if result.Hint == "" {
					result.Hint = "The page fetch failed; inspect error_details and follow next_action without assuming missing records are absent."
				}
			}
		}
		return result, err
	}
	knownScope := result.NextAction == nil || result.NextAction.Kind != "recover_scope"
	if knownScope && !result.HasMore && result.Complete && result.PageReadable && !result.TimedOut && result.Count == 0 && result.Offset == 0 && result.ADOM != "" {
		stats, statsErr := s.logReceipt(ctx, LogReceiptQuery{Profile: analyzer.Name(), ADOM: result.ADOM, Device: result.Device}, true)
		if statsErr != nil {
			result.Warnings = append(result.Warnings, "Log receipt could not be read: "+statsErr.Error())
		} else {
			result.LogReceipt = stats
		}
	}
	return result, nil
}

func (s *Service) FortiAnalyzerRead(ctx context.Context, profile, resource string, data map[string]any) (any, error) {
	entry, err := s.analyzerRead(ctx, profile, resource, data)
	return entry.value, err
}

func (s *Service) analyzerRead(ctx context.Context, profile, resource string, data map[string]any) (readCacheEntry, error) {
	resource, err := validateFortiAnalyzerReadResource(resource)
	if err != nil {
		return readCacheEntry{}, err
	}
	analyzer, err := s.analyzer(profile)
	if err != nil {
		return readCacheEntry{}, err
	}
	configured, _ := s.cfg.Profile(analyzer.Name(), config.ProductFortiAnalyzer)
	var selectedADOM string
	if err := fortinet.ValidateReadScope(resource, len(configured.ADOMs) > 0, func(adom string) error {
		selectedADOM = adom
		return s.validateAnalyzerADOM(analyzer, adom)
	}); err != nil {
		return readCacheEntry{}, err
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.cachedAnalyzerRead(ctx, analyzer.Name(), resource, data, func() (any, error) {
		value, err := analyzer.Read(ctx, resource, data)
		path, _, _ := strings.Cut(strings.ToLower(resource), "?")
		if err == nil && selectedADOM != "" && (strings.HasSuffix(path, "/logstats") || strings.HasSuffix(path, "/device")) {
			for _, row := range recordsOf(value) {
				if !analyzerADOMMatches(row, selectedADOM) {
					return nil, fmt.Errorf("unverified FortiAnalyzer ADOM on device or log receipt data")
				}
			}
		}
		return value, err
	})
}

const (
	// analyzerCacheTTL bounds how long FortiAnalyzer reads that change rarely
	// (system status, device lists, Log View field lists, log receipt) are reused.
	analyzerCacheTTL = 5 * time.Minute
	// managerMetaCacheTTL matches the analyzer status cache.
	managerMetaCacheTTL = 5 * time.Minute
	// monitorCacheTTL is long enough that one investigation does not proxy
	// the same routing table or HA peer twice, and short enough that a
	// failover is not hidden.
	monitorCacheTTL = 30 * time.Second
	// liveLookupTTL bounds reuse of one live policy-lookup tuple.
	liveLookupTTL        = 30 * time.Second
	maxLiveLookupEntries = 1024
)

type readCacheEntry struct {
	created time.Time
	value   any
}

// cacheableAnalyzerRead names FortiAnalyzer reads whose answers change
// rarely: system status, the device list, and Log View field lists.
// Other /dvmdb paths (groups, tasks, a single device record) stay live.
func cacheableAnalyzerRead(resource string) bool {
	lower := strings.ToLower(strings.TrimSpace(resource))
	pathPart, _, _ := strings.Cut(lower, "?")
	if pathPart == "/sys/status" || pathPart == "/dvmdb/device" || strings.HasSuffix(pathPart, "/logfields") || strings.HasSuffix(pathPart, "/logstats") {
		return true
	}
	parts := strings.Split(strings.Trim(pathPart, "/"), "/")
	return len(parts) == 4 && parts[0] == "dvmdb" && parts[1] == "adom" && parts[3] == "device"
}

// Preserve the original read timestamp across cache hits and concurrent callers.
func (s *Service) cachedAnalyzerRead(ctx context.Context, profile, resource string, data map[string]any, read func() (any, error)) (readCacheEntry, error) {
	if !cacheableAnalyzerRead(resource) {
		v, err := read()
		return readCacheEntry{created: time.Now(), value: v}, err
	}
	encoded, _ := json.Marshal(data)
	key := profile + "\x00" + resource + "\x00" + string(encoded)
	epoch := s.cacheEpoch.Load()
	cached := func() (readCacheEntry, bool) {
		s.cacheMu.Lock()
		defer s.cacheMu.Unlock()
		entry, ok := s.readCache[key]
		return entry, ok && time.Since(entry.created) < analyzerCacheTTL
	}
	if entry, ok := cached(); ok {
		return entry, nil
	}
	value, err := s.sharedRead(ctx, "faz\x00"+key, func() (any, error) {
		if entry, ok := cached(); ok {
			return entry, nil
		}
		v, err := read()
		if err != nil {
			return nil, err
		}
		return s.storeCacheValue(&s.readCache, key, v, analyzerCacheTTL, epoch), nil
	})
	if err != nil {
		return readCacheEntry{}, err
	}
	return value.(readCacheEntry), nil
}

func (s *Service) loadCached(cache *map[string]readCacheEntry, key string, ttl time.Duration) (any, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry, ok := (*cache)[key]
	if !ok || time.Since(entry.created) >= ttl {
		return nil, false
	}
	return entry.value, true
}

func (s *Service) storeCacheValue(cache *map[string]readCacheEntry, key string, value any, ttl time.Duration, epoch uint64) readCacheEntry {
	entry := readCacheEntry{created: time.Now(), value: value}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if !s.cacheWriteAllowed(epoch) {
		return entry
	}
	evictOlderThan(*cache, ttl, func(entry readCacheEntry) time.Time { return entry.created })
	(*cache)[key] = entry
	return entry
}

// snapshotPackages returns the package list inventory already read for this
// ADOM. A failed package stage keeps the previous list only when
// PackagesKnown is still set; otherwise the caller reads FortiManager.
func (s *Service) snapshotPackages(profile, adom string) ([]fortinet.PolicyPackage, bool) {
	if s.store == nil {
		return nil, false
	}
	snapshot := s.store.Snapshot()
	if packageScopeUnavailable(snapshot, profile, adom) {
		return nil, false
	}
	for _, record := range snapshot.ADOMs {
		if record.Profile == profile && record.ADOM.Name == adom && record.PackagesKnown {
			return record.Packages, true
		}
	}
	return nil, false
}

// policyPackageList prefers the snapshot and falls back to one FortiManager
// read, shared with any concurrent caller for the same ADOM.
func (s *Service) policyPackageList(ctx context.Context, manager fortinet.Manager, adom string, listed []fortinet.PolicyPackage, known bool) ([]fortinet.PolicyPackage, error) {
	if known {
		return listed, nil
	}
	value, err := s.sharedRead(ctx, "packages\x00"+manager.Name()+"\x00"+adom, func() (any, error) {
		return manager.ListPolicyPackages(ctx, adom)
	})
	if err != nil {
		return nil, err
	}
	packages, _ := value.([]fortinet.PolicyPackage)
	return packages, nil
}

func cacheableManagerRead(resource string) bool {
	pathPart, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(resource)), "?")
	return pathPart == "/sys/status" || pathPart == "/dvmdb/adom"
}

func (s *Service) deviceCachePrefix() string {
	if s.store == nil {
		return ""
	}
	return strconv.FormatUint(s.store.IdentityGeneration(), 10) + "\x00"
}

func cacheableProxyResource(resource string) (time.Duration, bool) {
	pathPart, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(resource)), "?")
	switch pathPart {
	case "/api/v2/monitor/router/ipv4",
		"/api/v2/monitor/router/ipv6",
		"/api/v2/monitor/system/interface",
		"/api/v2/monitor/system/ha-peer",
		"/api/v2/monitor/system/ha-checksums",
		"/api/v2/monitor/vpn/ipsec",
		"/api/v2/monitor/vpn/ssl",
		"/api/v2/monitor/license/status",
		"/api/v2/monitor/system/fortiguard/server-info",
		"/api/v2/monitor/virtual-wan/sla-log",
		"/api/v2/monitor/router/bgp/neighbors",
		"/api/v2/monitor/router/bgp/neighbors6",
		"/api/v2/monitor/router/bgp/paths",
		"/api/v2/monitor/router/bgp/paths6",
		"/api/v2/monitor/router/ospf/neighbors",
		"/api/v2/cmdb/system/ha":
		return monitorCacheTTL, true
	default:
		return 0, false
	}
}

func evictOlderThan[K comparable, V any](entries map[K]V, ttl time.Duration, created func(V) time.Time) {
	now := time.Now()
	for key, entry := range entries {
		if now.Sub(created(entry)) >= ttl {
			delete(entries, key)
		}
	}
}

func (s *Service) manager(profile string) (fortinet.Manager, error) {
	if profile != "" {
		manager, ok := s.managers[profile]
		if !ok {
			return nil, fmt.Errorf("FortiManager profile %q not found; configured FortiManager profiles: %s", profile, s.profileNames(config.ProductFortiManager))
		}
		return manager, nil
	}
	for _, configured := range s.cfg.Profiles {
		if configured.Product == config.ProductFortiManager && configured.Default {
			if manager, ok := s.managers[configured.Name]; ok {
				return manager, nil
			}
		}
	}
	for _, configured := range s.cfg.Profiles {
		if configured.Product == config.ProductFortiManager {
			if manager, ok := s.managers[configured.Name]; ok {
				return manager, nil
			}
		}
	}
	return nil, fmt.Errorf("no FortiManager profile configured")
}

func (s *Service) managerForScope(profile, adom, device string) (fortinet.Manager, error) {
	if strings.TrimSpace(profile) != "" || (strings.TrimSpace(adom) == "" && strings.TrimSpace(device) == "") {
		return s.manager(profile)
	}

	names := make(map[string]struct{})
	if s.store != nil && device != "" {
		for _, candidate := range s.store.FindDevices(profile, adom, device) {
			names[candidate.Profile] = struct{}{}
		}
	} else if s.store != nil {
		for _, record := range s.store.Snapshot().ADOMs {
			if adom == "" || record.ADOM.Name == adom {
				names[record.Profile] = struct{}{}
			}
		}
	}
	if len(names) == 1 {
		for name := range names {
			return s.manager(name)
		}
	}
	if len(names) > 1 {
		return nil, fmt.Errorf("scope %s/%s belongs to multiple FortiManager profiles; specify profile explicitly", adom, device)
	}

	configured := make([]string, 0)
	for _, profileConfig := range s.cfg.Profiles {
		if profileConfig.Product == config.ProductFortiManager {
			configured = append(configured, profileConfig.Name)
		}
	}
	if len(configured) == 1 {
		return s.manager(configured[0])
	}
	if s.store == nil {
		return nil, fmt.Errorf("inventory store is not configured; specify profile explicitly")
	}
	if !s.store.HasSnapshot() {
		return nil, fmt.Errorf("could not resolve FortiManager profile for scope %s/%s: %s Alternatively specify profile explicitly (configured: %s)", adom, device, inventory.NotReadyMessage(s.store.Snapshot()), s.profileNames(config.ProductFortiManager))
	}
	return nil, fmt.Errorf("could not resolve FortiManager profile for scope %s/%s; no inventoried ADOM or device has that name. Specify profile explicitly (configured: %s) or check names with inventory_status", adom, device, s.profileNames(config.ProductFortiManager))
}

func (s *Service) analyzer(profile string) (fortinet.Analyzer, error) {
	if profile != "" {
		analyzer, ok := s.analyzers[profile]
		if !ok {
			return nil, fmt.Errorf("FortiAnalyzer profile %q not found; configured FortiAnalyzer profiles: %s", profile, s.profileNames(config.ProductFortiAnalyzer))
		}
		return analyzer, nil
	}
	for _, configured := range s.cfg.Profiles {
		if configured.Product == config.ProductFortiAnalyzer && configured.Default {
			if analyzer, ok := s.analyzers[configured.Name]; ok {
				return analyzer, nil
			}
		}
	}
	for _, configured := range s.cfg.Profiles {
		if configured.Product == config.ProductFortiAnalyzer {
			if analyzer, ok := s.analyzers[configured.Name]; ok {
				return analyzer, nil
			}
		}
	}
	return nil, fmt.Errorf("no FortiAnalyzer profile configured")
}

func (s *Service) profileNames(product string) string {
	names := make([]string, 0, len(s.cfg.Profiles))
	for _, configured := range s.cfg.Profiles {
		if configured.Product == product {
			names = append(names, configured.Name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func (s *Service) profileAllowsADOM(profile, adom string) bool {
	for _, configured := range s.cfg.Profiles {
		if configured.Name == profile && configured.Product == config.ProductFortiManager {
			return configured.AllowsADOM(adom)
		}
	}
	return true
}

func (s *Service) validateManagerADOM(manager fortinet.Manager, adom string) error {
	if !s.profileAllowsADOM(manager.Name(), adom) {
		return fmt.Errorf("ADOM %q is not configured for FortiManager profile %q", adom, manager.Name())
	}
	if allowlist, ok := manager.(fortinet.ADOMAllowlist); ok && !allowlist.AllowsADOM(adom) {
		return fmt.Errorf("ADOM %q is not configured for FortiManager profile %q", adom, manager.Name())
	}
	return nil
}

func (s *Service) validateAnalyzerADOM(analyzer fortinet.Analyzer, adom string) error {
	for _, configured := range s.cfg.Profiles {
		if configured.Name == analyzer.Name() && configured.Product == config.ProductFortiAnalyzer && !configured.AllowsADOM(adom) {
			return fmt.Errorf("ADOM %q is not configured for FortiAnalyzer profile %q; configured ADOMs: %s. FortiAnalyzer ADOM names differ from FortiManager ADOM names; omit adom to use the configured default", adom, analyzer.Name(), strings.Join(configured.ADOMs, ", "))
		}
	}
	if allowlist, ok := analyzer.(fortinet.ADOMAllowlist); ok && !allowlist.AllowsADOM(adom) {
		return fmt.Errorf("ADOM %q is not configured for FortiAnalyzer profile %q", adom, analyzer.Name())
	}
	return nil
}

func (s *Service) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= s.timeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, s.timeout)
}

func policyScopeIncludes(scope []fortinet.PackageMember, device fortinet.Device, vdom string) bool {
	for _, member := range scope {
		for _, assigned := range inventory.MemberVDOMs(device, member) {
			if assigned == "" || vdom == "" || assigned == vdom {
				return true
			}
		}
	}
	return false
}

func packageScopeUnavailable(snapshot inventory.Snapshot, profile, adom string) bool {
	for _, refreshError := range snapshot.Errors {
		if refreshError.Profile != profile {
			continue
		}
		if refreshError.ADOM != "" && refreshError.ADOM != adom {
			continue
		}
		if refreshError.Stage == "list_adoms" || refreshError.Stage == "refresh" || refreshError.Stage == "list_device_groups" || refreshError.Stage == "list_policy_packages" || refreshError.Stage == "list_devices" {
			return true
		}
	}
	for _, state := range snapshot.Profiles {
		if state.Profile == profile && state.Stale && state.Error != "" {
			return true
		}
	}
	return false
}

// canonicalFortiGateResource maps short aliases onto FortiOS monitor paths.
func canonicalFortiGateResource(resource string) string {
	switch strings.ToLower(strings.TrimSpace(resource)) {
	case "routing-table":
		return "/api/v2/monitor/router/ipv4"
	case "routing-table6":
		return "/api/v2/monitor/router/ipv6"
	case "sdwan-health":
		return "/api/v2/monitor/virtual-wan/health-check"
	case "sessions":
		return "/api/v2/monitor/firewall/session"
	case "interfaces":
		return "/api/v2/monitor/system/interface"
	case "ha-peer":
		return "/api/v2/monitor/system/ha-peer"
	case "ha-checksums", "ha-checksum":
		return "/api/v2/monitor/system/ha-checksums"
	case "ipsec":
		return "/api/v2/monitor/vpn/ipsec"
	case "ssl-vpn", "sslvpn":
		return "/api/v2/monitor/vpn/ssl"
	case "bgp-neighbors":
		return "/api/v2/monitor/router/bgp/neighbors"
	case "ospf-neighbors":
		return "/api/v2/monitor/router/ospf/neighbors"
	case "sdwan-sla":
		return "/api/v2/monitor/virtual-wan/sla-log"
	case "license":
		return "/api/v2/monitor/license/status"
	default:
		return strings.TrimSpace(resource)
	}
}

// warmCachedPolicies re-reads policy tables already present in the cache so
// they match the snapshot just published. Packages that no tool has read
// are left alone.
func (s *Service) warmCachedPolicies(ctx context.Context, snapshot inventory.Snapshot) {
	if !s.cfg.Server.PrefetchCachedPolicies || snapshot.GeneratedAt.IsZero() || ctx.Err() != nil {
		return
	}
	type packageKey struct{ manager, adom, pkg string }
	// Reuse the foreground cache check per table. Even a matching OID
	// cannot establish the age of another table from the same package.
	cached := make(map[packageKey][]string)
	s.cacheMu.Lock()
	for key := range s.policyCache {
		parts := strings.Split(key, "\x00")
		if len(parts) == 4 {
			k := packageKey{parts[0], parts[1], parts[2]}
			cached[k] = append(cached[k], parts[3])
		}
	}
	s.cacheMu.Unlock()
	for key, tables := range cached {
		if ctx.Err() != nil {
			return
		}
		manager, err := s.manager(key.manager)
		if err != nil {
			continue
		}
		slices.Sort(tables)
		_, _ = s.packagePolicies(ctx, manager, key.adom, key.pkg, tables, snapshot.GeneratedAt)
	}
}

func validateFortiGateReadResource(resource string) error {
	resource = strings.TrimSpace(resource)
	parsed, err := url.Parse(resource)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Path == "" {
		return fmt.Errorf("invalid FortiGate resource")
	}
	if !strings.HasPrefix(parsed.Path, "/api/v2/monitor/") && !strings.HasPrefix(parsed.Path, "/api/v2/cmdb/") {
		return fmt.Errorf("FortiGate resource must use /api/v2/monitor/* or /api/v2/cmdb/*")
	}
	if strings.Contains(parsed.Path, "..") || strings.ContainsAny(resource, "\r\n") {
		return fmt.Errorf("invalid FortiGate resource")
	}
	return nil
}

var (
	fortiManagerReadPrefixes  = []string{"/sys/", "/dvmdb/", "/pm/", "/task/", "/securityconsole/"}
	fortiAnalyzerReadPrefixes = []string{"/sys/", "/dvmdb/", "/task/", "/logview/", "/fortiview/", "/report/", "/event/", "/eventmgmt/", "/incidents/"}
)

// normalizeReadResource accepts the forms agents actually send (with or
// without a leading slash, with surrounding spaces) and rejects traversal.
func normalizeReadResource(resource string) (string, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return "", fmt.Errorf("resource is required")
	}
	if strings.Contains(resource, "..") || strings.ContainsAny(resource, "\r\n") {
		return "", fmt.Errorf("invalid resource: traversal and control characters are not allowed")
	}
	pathPart, query, hasQuery := strings.Cut(resource, "?")
	if !strings.HasPrefix(pathPart, "/") {
		pathPart = "/" + pathPart
	}
	pathPart = path.Clean(pathPart)
	if hasQuery {
		return pathPart + "?" + query, nil
	}
	return pathPart, nil
}

func validateReadResource(product, resource string, prefixes []string, example string) (string, error) {
	normalized, err := normalizeReadResource(resource)
	if err != nil {
		return "", fmt.Errorf("%s read: %w", product, err)
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(normalized+"/", prefix) {
			return normalized, nil
		}
	}
	return "", fmt.Errorf("%s read resource is not a permitted read-only path; use a path under %s (for example %s)", product, strings.Join(prefixes, ", "), example)
}

func validateFortiManagerReadResource(resource string) (string, error) {
	return validateReadResource("FortiManager", resource, fortiManagerReadPrefixes, "/dvmdb/adom/<adom>/device or /task/task/<id>")
}

func validateFortiAnalyzerReadResource(resource string) (string, error) {
	return validateReadResource("FortiAnalyzer", resource, fortiAnalyzerReadPrefixes, "/dvmdb/adom/<adom>/device, /logview/adom/<adom>/logfields or /logview/adom/<adom>/logsearch/<task_id>")
}

func validateObjectType(objectType string) error {
	objectType = strings.TrimSpace(objectType)
	if objectType == "" {
		return fmt.Errorf("object_type is required")
	}
	if !strings.HasPrefix(objectType, "firewall/") || strings.Contains(objectType, "..") || strings.ContainsAny(objectType, "\r\n?#") {
		return fmt.Errorf("unsupported object_type %q; use a firewall/... read-only object path such as firewall/address, firewall/addrgrp, firewall/vip, firewall/service/custom, firewall/service/group, or firewall/ippool", objectType)
	}
	for segment := range strings.SplitSeq(objectType, "/") {
		if segment == "" {
			return fmt.Errorf("unsupported object_type %q; empty path segment", objectType)
		}
		for _, character := range segment {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '_' && character != '-' && character != '.' {
				return fmt.Errorf("unsupported object_type %q; invalid path character", objectType)
			}
		}
	}
	return nil
}

func escapeSegment(value string) string {
	return strings.ReplaceAll(url.PathEscape(strings.Trim(value, "/")), "%20", " ")
}

func limitAny(value any, limit int) any {
	if records, ok := value.([]any); ok && len(records) > limit {
		return records[:limit]
	}
	if records, ok := value.([]map[string]any); ok && len(records) > limit {
		return records[:limit]
	}
	return value
}

func parseIP(value string) (net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address %q", value)
	}
	return ip, nil
}
