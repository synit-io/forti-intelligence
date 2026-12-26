package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestDeviceReadFailureIsDeviceLevelNotProfileStale(t *testing.T) {
	t.Parallel()
	manager := &refreshTestManager{interfaceErr: errors.New("interface endpoint unavailable")}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	snapshot := store.Refresh(context.Background())

	if len(snapshot.Profiles) != 1 || snapshot.Profiles[0].Stale || snapshot.Profiles[0].Error != "" || snapshot.Profiles[0].DeviceReadErrors != 1 {
		t.Fatalf("profiles = %#v, want fresh profile with one device read error", snapshot.Profiles)
	}
	if len(snapshot.Errors) != 1 || snapshot.Errors[0].Stage != "list_interfaces" {
		t.Fatalf("errors = %#v, want visible interface error", snapshot.Errors)
	}
	if len(snapshot.Devices) != 1 || snapshot.Devices[0].DataError != "list_interfaces" {
		t.Fatalf("devices = %#v, want data_error on the device", snapshot.Devices)
	}
}

func TestADOMLevelFailureStillMarksProfileStale(t *testing.T) {
	manager := &adomLevelFailureManager{refreshTestManager: refreshTestManager{}}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	snapshot := store.Refresh(context.Background())
	if len(snapshot.Profiles) != 1 || !snapshot.Profiles[0].Stale || snapshot.Profiles[0].Error == "" {
		t.Fatalf("profiles = %#v, want stale profile after package read failure", snapshot.Profiles)
	}
	if !store.Usable() {
		t.Fatal("package read failure hid available device inventory")
	}
}

func TestFailedGroupMemberReadRetainsMembership(t *testing.T) {
	manager := &groupRefreshManager{group: fortinet.DeviceGroup{
		Name: "branches", Members: []fortinet.PackageMember{{Device: "fgt-1"}},
	}}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	store.Refresh(context.Background())
	manager.group.Members = nil
	manager.group.MemberError = "group members unavailable"

	snapshot := store.Refresh(context.Background())
	if len(snapshot.Devices) != 1 || !reflect.DeepEqual(snapshot.Devices[0].Groups, []string{"branches"}) {
		t.Fatalf("devices = %#v, want last successful membership", snapshot.Devices)
	}
	if len(snapshot.Errors) != 1 || snapshot.Errors[0].Stage != "list_device_groups" || !snapshot.Profiles[0].Stale {
		t.Fatalf("errors = %#v, profiles = %#v", snapshot.Errors, snapshot.Profiles)
	}
}

type groupRefreshManager struct {
	refreshTestManager
	group fortinet.DeviceGroup
}

func (m *groupRefreshManager) ListDeviceGroups(context.Context, string) ([]fortinet.DeviceGroup, error) {
	return []fortinet.DeviceGroup{m.group}, nil
}

type adomLevelFailureManager struct {
	refreshTestManager
}

func (m *adomLevelFailureManager) ListPolicyPackages(context.Context, string) ([]fortinet.PolicyPackage, error) {
	return nil, errors.New("fmg API result: code -11: No permission for the resource")
}

func TestRefreshLogsUnderlyingApplianceError(t *testing.T) {
	var logs bytes.Buffer
	manager := &refreshTestManager{adomErr: errors.New("fmg API result: code -11: No permission for the resource")}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	store.SetLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError})))

	snapshot := store.Refresh(context.Background())
	if len(snapshot.Errors) != 1 || snapshot.Errors[0].Stage != "list_adoms" {
		t.Fatalf("errors = %#v, want list_adoms error", snapshot.Errors)
	}
	if store.Usable() {
		t.Fatal("snapshot with only a failed profile reported ready")
	}
	output := logs.String()
	for _, want := range []string{"inventory refresh stage failed", "profile=fmg", "stage=list_adoms", "code -11", "No permission for the resource"} {
		if !strings.Contains(output, want) {
			t.Errorf("logs = %q, missing %q", output, want)
		}
	}
}

func TestRefreshRetainsLastKnownGoodDeviceDataAfterLaterFailure(t *testing.T) {
	t.Parallel()
	manager := &refreshTestManager{}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	first := store.Refresh(context.Background())
	if len(first.Devices) != 1 || len(first.Devices[0].Interfaces) != 1 {
		t.Fatalf("first snapshot = %#v, want inventoried interface", first)
	}

	manager.interfaceErr = errors.New("interface endpoint unavailable")
	second := store.Refresh(context.Background())
	if len(second.Devices) != 1 || len(second.Devices[0].Interfaces) != 1 || second.Devices[0].Interfaces[0].Name != "port1" {
		t.Fatalf("second snapshot = %#v, want last-known-good interface retained", second)
	}
	if second.Profiles[0].Stale || second.Profiles[0].DeviceReadErrors != 1 || !second.Devices[0].DataAsOf.Equal(first.Devices[0].DataAsOf) || second.Devices[0].DataError != "list_interfaces" {
		t.Fatalf("profile state = %#v device = %#v, want device-level retention with data_as_of from the first refresh", second.Profiles[0], second.Devices[0])
	}
	if len(second.Errors) != 1 || second.Errors[0].Stage != "list_interfaces" {
		t.Fatalf("errors = %#v, want current refresh error", second.Errors)
	}
}

func TestIndexedPackageTargets(t *testing.T) {
	parents := groupParents([]fortinet.DeviceGroup{
		{Name: "branches/east", Members: []fortinet.PackageMember{{Device: "edge", VDOM: "blue"}, {Device: "edge", VDOM: "red"}}},
		{Name: "all-branches", Members: []fortinet.PackageMember{{Device: "branches/east", VDOM: "blue"}}},
	})
	targets := packageTargetsByMember([]fortinet.PolicyPackage{
		{Name: "shared", Members: []fortinet.PackageMember{{Device: "branches/east"}, {Device: "edge", VDOM: "red"}}},
		{Name: "regional", Members: []fortinet.PackageMember{{Device: "all-branches"}}},
		{Name: "excluded", Members: []fortinet.PackageMember{{Device: "all-branches", VDOM: "red"}, {Device: "other"}}},
		{Name: "unassigned"},
	})
	device := fortinet.Device{Name: "edge"}
	device.Groups, device.GroupScopes = groupsForDevice(parents, device.Name)
	if !reflect.DeepEqual(device.Groups, []string{"all-branches", "branches/east"}) {
		t.Fatalf("nested groups = %v", device.Groups)
	}
	want := []fortinet.PackageTarget{{Package: "regional", VDOM: "blue"}, {Package: "shared", VDOM: "blue"}, {Package: "shared", VDOM: "red"}}
	got := packageTargetsForDevice(targets, device)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets = %+v, want %+v", got, want)
	}
	if names := packageNamesForTargets(got); !reflect.DeepEqual(names, []string{"regional", "shared"}) {
		t.Fatalf("package names across VDOMs = %v", names)
	}
	// Older retained data may only have group names.
	legacy := fortinet.Device{Name: "other-edge", Groups: []string{"branches/east"}}
	if got := packageTargetsForDevice(targets, legacy); !reflect.DeepEqual(got, []fortinet.PackageTarget{{Package: "shared"}}) {
		t.Fatalf("legacy targets = %+v", got)
	}
}

func TestPreviousDeviceWithinRepeatedNames(t *testing.T) {
	previous := Snapshot{Devices: []fortinet.Device{
		{Profile: "a", ADOM: "test-adom-one", Name: "edge", Serial: "unit-2"},
		{Profile: "b", ADOM: "test-adom-one", Name: "edge", Serial: "unit-1"},
		{Profile: "b", ADOM: "test-adom-one", Name: "edge", Serial: "unit-2"},
		{Profile: "b", ADOM: "test-adom-two", Name: "edge", Serial: "unit-3"},
	}}
	current := previous.Devices[2]
	if got, ok := previousDevice(previous, current); !ok || !reflect.DeepEqual(got, current) {
		t.Fatalf("previous device = %+v, found = %v", got, ok)
	}
	current.Serial = "unit-3"
	if _, ok := previousDevice(previous, current); ok {
		t.Fatal("retained a device from a different ADOM")
	}
}

func TestStartRefreshesImmediatelyAndOnTicker(t *testing.T) {
	var adomCalls atomic.Int32
	manager := &refreshTestManager{adomCalls: &adomCalls}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 5*time.Millisecond, 1)
	ctx := t.Context()
	defer store.Stop()

	started := time.Now()
	store.Start(ctx)
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("Start must not block on the first refresh")
	}
	select {
	case <-store.Ready():
	case <-time.After(time.Second):
		t.Fatal("first background refresh did not publish a snapshot")
	}
	if snapshot := store.Snapshot(); snapshot.GeneratedAt.IsZero() || len(snapshot.Devices) != 1 {
		t.Fatalf("first background snapshot = %+v", snapshot)
	}
	ownership, err := store.ResolveIPOwnership(OwnershipQuery{IP: "10.0.0.1"})
	if err != nil || !ownership.Ready {
		t.Fatalf("startup ownership index not ready: %+v, %v", ownership, err)
	}
	deadline := time.NewTimer(500 * time.Millisecond)
	defer deadline.Stop()
	for adomCalls.Load() < 2 {
		select {
		case <-deadline.C:
			t.Fatalf("startup/ticker refreshes = %d, want at least 2", adomCalls.Load())
		case <-time.After(time.Millisecond):
		}
	}
}

func TestStartPublishesFailureAndReturnsWithinDeadline(t *testing.T) {
	manager := &refreshTestManager{deviceDelay: time.Second}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, time.Hour, 1)
	store.SetRefreshTimeout(20 * time.Millisecond)
	defer store.Stop()
	store.Start(context.Background())
	select {
	case <-store.Ready():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("background refresh did not respect the refresh timeout")
	}
	if snapshot := store.Snapshot(); snapshot.GeneratedAt.IsZero() || len(snapshot.Errors) == 0 {
		t.Fatalf("startup failure not published: %+v", snapshot)
	}
}

func TestRefreshProcessesADOMsWithinRefreshDeadline(t *testing.T) {
	manager := &refreshTestManager{
		adoms:       []fortinet.ADOM{{Name: "test-adom-a"}, {Name: "test-adom-b"}, {Name: "test-adom-c"}},
		deviceDelay: 100 * time.Millisecond,
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	snapshot := store.Refresh(ctx)
	if len(snapshot.Devices) != 3 {
		t.Fatalf("devices = %d, want all 3 ADOM devices; errors = %#v", len(snapshot.Devices), snapshot.Errors)
	}
	for _, refreshError := range snapshot.Errors {
		if refreshError.Stage == "list_devices" || refreshError.Stage == "refresh" {
			t.Fatalf("refresh error = %#v, want no deadline failure", refreshError)
		}
	}
}

func TestRefreshSerializesRequestsPerManager(t *testing.T) {
	var active, maxActive atomic.Int32
	manager := &refreshTestManager{
		adoms:     []fortinet.ADOM{{Name: "test-adom-a"}, {Name: "test-adom-b"}, {Name: "test-adom-c"}},
		active:    &active,
		maxActive: &maxActive,
		callDelay: time.Millisecond,
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 8)

	snapshot := store.Refresh(context.Background())
	if len(snapshot.Errors) != 0 {
		t.Fatalf("refresh errors = %#v, want none", snapshot.Errors)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("maximum concurrent manager calls = %d, want 1", got)
	}

	// Both adapters return devices labelled fmg, even for the other profile.
	maxActive.Store(0)
	other := &refreshTestManager{active: &active, maxActive: &maxActive, callDelay: time.Millisecond}
	store = NewStore(map[string]fortinet.Manager{"fmg": manager, "other": other}, 0, 1)
	snapshot = store.Refresh(t.Context())
	if len(snapshot.Errors) != 0 || maxActive.Load() != 1 {
		t.Fatalf("global limit: peak=%d errors=%v", maxActive.Load(), snapshot.Errors)
	}
	if len(snapshot.Profiles) != 2 || snapshot.Profiles[0].ADOMCount != 3 || snapshot.Profiles[0].DeviceCount != 3 ||
		snapshot.Profiles[1].ADOMCount != 1 || snapshot.Profiles[1].DeviceCount != 0 {
		t.Fatalf("profile counts = %+v", snapshot.Profiles)
	}
}

func TestRefreshBatchesRetriesAndSkipsOfflineDevices(t *testing.T) {
	devices := make([]fortinet.Device, 0, 10)
	for index := range 9 {
		devices = append(devices, fortinet.Device{Name: fmt.Sprintf("fgt-%d", index), ConnectionStatus: "up"})
	}
	devices = append(devices, fortinet.Device{Name: "fgt-offline", ConnectionStatus: "down"})
	manager := &batchRefreshManager{
		devices:        devices,
		failFirstBatch: true,
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)

	snapshot := store.Refresh(context.Background())
	if len(snapshot.Devices) != len(devices) {
		t.Fatalf("devices = %d, want %d; errors = %#v", len(snapshot.Devices), len(devices), snapshot.Errors)
	}
	manager.mu.Lock()
	gotCalls := manager.batchCalls
	gotSizes := append([]int(nil), manager.batchSizes...)
	manager.mu.Unlock()
	if gotCalls != 3 || !reflect.DeepEqual(gotSizes, []int{8, 8, 2}) {
		t.Fatalf("batch calls=%d sizes=%v, want retry of first batch then 8+2 (offline devices are read from the FortiManager database too)", gotCalls, gotSizes)
	}
	for _, refreshError := range snapshot.Errors {
		if refreshError.Device == "fgt-offline" {
			t.Fatalf("offline device produced a refresh error: %#v", refreshError)
		}
	}
	if len(snapshot.UnavailableDevices) != 1 || snapshot.UnavailableDevices[0].Device != "fgt-offline" || snapshot.UnavailableDevices[0].DataSource != "fortimanager_database" || snapshot.UnavailableDevices[0].DataAsOf.IsZero() {
		t.Fatalf("unavailable devices = %#v", snapshot.UnavailableDevices)
	}
	if len(snapshot.Profiles) != 1 || snapshot.Profiles[0].Stale || snapshot.Profiles[0].Error != "" || snapshot.Profiles[0].UnavailableDevices != 1 || snapshot.Profiles[0].LastSuccess.IsZero() {
		t.Fatalf("profile state = %#v, want fresh profile with one unavailable device", snapshot.Profiles)
	}
	for _, device := range snapshot.Devices {
		if len(device.Interfaces) != 1 || device.DataAsOf.IsZero() {
			t.Fatalf("device %#v has interfaces=%#v, want complete batch result", device.Name, device.Interfaces)
		}
	}
}

type refreshTestManager struct {
	adomCalls    *atomic.Int32
	active       *atomic.Int32
	maxActive    *atomic.Int32
	adomErr      error
	interfaceErr error
	adoms        []fortinet.ADOM
	deviceDelay  time.Duration
	callDelay    time.Duration
}

type batchRefreshManager struct {
	refreshTestManager
	devices        []fortinet.Device
	failFirstBatch bool

	mu         sync.Mutex
	batchCalls int
	batchSizes []int
}

func (m *batchRefreshManager) ListDevices(_ context.Context, adom string) ([]fortinet.Device, error) {
	devices := make([]fortinet.Device, len(m.devices))
	copy(devices, m.devices)
	for index := range devices {
		if devices[index].ADOM == "" {
			devices[index].ADOM = adom
		}
		if devices[index].Profile == "" {
			devices[index].Profile = "fmg"
		}
	}
	return devices, nil
}

func (m *batchRefreshManager) ListInterfacesBatch(ctx context.Context, _ string, devices []string) (map[string]fortinet.InterfaceBatchResult, error) {
	m.mu.Lock()
	m.batchCalls++
	call := m.batchCalls
	m.batchSizes = append(m.batchSizes, len(devices))
	m.mu.Unlock()
	if m.failFirstBatch && call == 1 {
		return nil, errors.New("connection refused by FortiManager")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	results := make(map[string]fortinet.InterfaceBatchResult, len(devices))
	for _, device := range devices {
		results[device] = fortinet.InterfaceBatchResult{Interfaces: []fortinet.Interface{{Name: device + "-wan", IP: "10.0.0.1", Netmask: "255.255.255.0", Network: "10.0.0.0/24", VDOM: "root"}}}
	}
	return results, nil
}

func (m *refreshTestManager) Name() string { return "fmg" }
func (m *refreshTestManager) ListADOMs(ctx context.Context) ([]fortinet.ADOM, error) {
	defer m.trackCall(ctx)()
	if m.adomCalls != nil {
		m.adomCalls.Add(1)
	}
	if m.adomErr != nil {
		return nil, m.adomErr
	}
	if m.adoms != nil {
		return m.adoms, nil
	}
	return []fortinet.ADOM{{Name: "test-adom-primary"}}, nil
}
func (m *refreshTestManager) ListDevices(ctx context.Context, adom string) ([]fortinet.Device, error) {
	defer m.trackCall(ctx)()
	if m.deviceDelay > 0 {
		timer := time.NewTimer(m.deviceDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []fortinet.Device{{Profile: "fmg", ADOM: adom, Name: "fgt-1", Serial: "unit-a", VDOMs: []string{"root"}}}, nil
}
func (m *refreshTestManager) ListDeviceGroups(ctx context.Context, _ string) ([]fortinet.DeviceGroup, error) {
	defer m.trackCall(ctx)()
	return nil, nil
}
func (m *refreshTestManager) ListPolicyPackages(ctx context.Context, _ string) ([]fortinet.PolicyPackage, error) {
	defer m.trackCall(ctx)()
	return nil, nil
}
func (m *refreshTestManager) ListPolicies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return nil, nil
}
func (m *refreshTestManager) ListIPv6Policies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return nil, nil
}
func (m *refreshTestManager) ListAddresses(context.Context, string) ([]fortinet.AddressObject, error) {
	return nil, nil
}
func (m *refreshTestManager) ListServices(context.Context, string) ([]fortinet.ServiceObject, error) {
	return nil, nil
}
func (m *refreshTestManager) ListInterfaces(ctx context.Context, _ string, _ string) ([]fortinet.Interface, error) {
	defer m.trackCall(ctx)()
	if m.interfaceErr != nil {
		return nil, m.interfaceErr
	}
	return []fortinet.Interface{{Name: "port1", VDOM: "root"}}, nil
}
func (m *refreshTestManager) ProxyGet(context.Context, string, string, string, string) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{}, nil
}
func (m *refreshTestManager) PolicyLookup(context.Context, string, string, string, fortinet.PolicyLookupRequest) (fortinet.ProxyResult, error) {
	return fortinet.ProxyResult{}, nil
}
func (m *refreshTestManager) Read(context.Context, string, map[string]any) (any, error) {
	return nil, nil
}
func (m *refreshTestManager) Close() error { return nil }

func (m *refreshTestManager) trackCall(ctx context.Context) func() {
	if m.active == nil || m.maxActive == nil {
		return func() {}
	}
	current := m.active.Add(1)
	for {
		previous := m.maxActive.Load()
		if current <= previous || m.maxActive.CompareAndSwap(previous, current) {
			break
		}
	}
	if m.callDelay > 0 {
		timer := time.NewTimer(m.callDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
		}
	}
	return func() { m.active.Add(-1) }
}

type deniedDeviceListManager struct {
	refreshTestManager
}

func (m *deniedDeviceListManager) ListADOMs(context.Context) ([]fortinet.ADOM, error) {
	return []fortinet.ADOM{{Name: "test-adom-primary"}, {Name: "test-adom-secondary"}}, nil
}

func (m *deniedDeviceListManager) ListDevices(context.Context, string) ([]fortinet.Device, error) {
	return nil, errors.New("fmg API result: code -11: No permission for the resource")
}

func TestEveryDeviceListDeniedLeavesCauseOpen(t *testing.T) {
	store := NewStore(map[string]fortinet.Manager{"fmg": &deniedDeviceListManager{}}, 0, 1)
	snapshot := store.Refresh(context.Background())
	if len(snapshot.Profiles) != 1 || !snapshot.Profiles[0].Stale || !strings.Contains(snapshot.Profiles[0].Error, "every ADOM") || strings.Contains(snapshot.Profiles[0].Error, "account itself is refused") {
		t.Fatalf("profile = %#v", snapshot.Profiles)
	}
}

func TestEveryDeviceListForbiddenReportsHTTPStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	manager, err := fortinet.NewFortiManager(config.ProfileConfig{
		Name: "fmg", URL: server.URL, Product: config.ProductFortiManager, APIKey: "test",
		AllowInsecureHTTP: true, ADOMs: []string{"test-adom-primary", "test-adom-secondary"},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": manager}, 0, 1)
	var logs bytes.Buffer
	store.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	snapshot := store.Refresh(t.Context())
	if len(snapshot.Errors) != 2 || len(snapshot.Profiles) != 1 || !snapshot.Profiles[0].Stale {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	for _, failure := range snapshot.Errors {
		if failure.Stage != "list_devices" || failure.Kind != fortinet.ErrorKindPermission || failure.HTTPStatus != http.StatusForbidden || failure.Code != 0 {
			t.Fatalf("device list failure = %+v", failure)
		}
	}
	summary := snapshot.Profiles[0].Error
	if !strings.Contains(summary, "HTTP 403") || strings.Contains(summary, "-11") || strings.Contains(summary, "account itself is refused") || strings.Contains(logs.String(), "account denied") {
		t.Fatalf("misleading permission denial: %s", summary)
	}
}

type cancelDeviceManager struct {
	refreshTestManager
	cancel context.CancelFunc
}

func (m *cancelDeviceManager) ListDevices(ctx context.Context, adom string) ([]fortinet.Device, error) {
	if adom == "test-adom-b" {
		m.cancel()
		return nil, ctx.Err()
	}
	return nil, nil
}

func TestRefreshPreservesDeletions(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := &cancelDeviceManager{cancel: cancel}
	var previous Snapshot
	for _, adom := range []string{"test-adom-a", "test-adom-b", "test-adom-c", "test-adom-removed"} {
		if adom != "test-adom-removed" {
			m.adoms = append(m.adoms, fortinet.ADOM{Name: adom})
		}
		previous.ADOMs = append(previous.ADOMs, ADOMRecord{Profile: "fmg", ADOM: fortinet.ADOM{Name: adom}})
		previous.Devices = append(previous.Devices, fortinet.Device{Profile: "fmg", ADOM: adom, Name: "edge"})
	}
	store := NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
	store.setSnapshot(previous)
	out := store.Refresh(ctx)
	if len(out.ADOMs) != 3 || len(out.Devices) != 2 || len(store.FindDevices("fmg", "test-adom-b", "edge")) != 1 || len(store.FindDevices("fmg", "test-adom-c", "edge")) != 1 {
		t.Fatalf("ADOMs=%d devices=%d errors=%v", len(out.ADOMs), len(out.Devices), out.Errors)
	}
}

func TestAnalyzerOnlyInventoryReadyWithoutRefreshError(t *testing.T) {
	store := NewStore(nil, 0, 1)
	snapshot := store.Refresh(t.Context())
	if !snapshot.Usable() || len(snapshot.Errors) != 0 {
		t.Errorf("analyzer-only snapshot=%+v", snapshot)
	}
}
