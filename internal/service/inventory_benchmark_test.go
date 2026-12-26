package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

// Refresh uses direct and group assignments. Page and timestamp measurements
// start with a published snapshot and exclude appliance and transport time.
func BenchmarkFleet(b *testing.B) {
	const adom = "test-adom-fleet"
	for _, size := range []int{10, 1200} {
		devices := make([]fortinet.Device, size)
		members := make([]fortinet.PackageMember, size)
		for i := range devices {
			name := fmt.Sprintf("edge-%04d", i)
			devices[i] = fortinet.Device{Name: name, Serial: "unit-" + name}
			members[i] = fortinet.PackageMember{Device: name, VDOM: "root"}
		}
		m := &fakeManager{
			name:    "fmg",
			adoms:   []fortinet.ADOM{{Name: adom}},
			devices: map[string][]fortinet.Device{adom: devices},
			groups:  map[string][]fortinet.DeviceGroup{adom: {{Name: "branches", Members: members}}},
			packages: map[string][]fortinet.PolicyPackage{adom: {
				{Name: "direct", Members: members},
				{Name: "shared", Members: []fortinet.PackageMember{{Device: "branches"}}},
			}},
		}
		store := inventory.NewStore(map[string]fortinet.Manager{"fmg": m}, 0, 1)
		snap := store.Refresh(b.Context())
		if len(snap.Devices) != size || len(snap.Devices[0].PackageTargets) != 2 {
			b.Fatal("invalid fixture")
		}
		b.Run(fmt.Sprintf("Refresh/%d", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if len(store.Refresh(b.Context()).Devices) != size {
					b.Fatal("missing devices")
				}
			}
		})
		if size == 10 {
			continue
		}
		app := &Service{store: store}
		b.Run("Timestamp", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if app.snapshotGeneratedAt().IsZero() {
					b.Fatal("no timestamp")
				}
			}
		})
		for i := range snap.Devices {
			snap.Devices[i].Interfaces = make([]fortinet.Interface, 16)
			snap.Devices[i].Routes = make([]fortinet.Route, 16)
		}
		for _, q := range []InventoryQuery{
			{Limit: 50},
			{Limit: 50, IncludeInterfaces: true, IncludeRoutes: true},
			{Limit: 50, Offset: size * 3, SnapshotAt: snap.GeneratedAt.Format(time.RFC3339Nano)},
		} {
			b.Run(fmt.Sprintf("Page/expand=%t/offset=%d", q.IncludeRoutes, q.Offset), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					page, err := app.PageInventory(snap, q, 512<<10)
					if err != nil || page.RestartRequired || len(page.Assignments) == 0 {
						b.Fatal("bad page", err)
					}
				}
			})
		}
	}
}
