package service

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

type InventoryQuery struct {
	View              string   `json:"view,omitempty" jsonschema:"inventory (default) or exceptions. Exceptions use the snapshot and safe profile details. No extra reads unless checks are selected."`
	Checks            []string `json:"checks,omitempty" jsonschema:"Exceptions only. Explicit additional reads for packages, ha, logging, support, certificates or monitor. Requires one manager profile and adom. At most five devices per page."`
	LogProfile        string   `json:"log_profile,omitempty" jsonschema:"Explicit FortiAnalyzer profile for the logging check"`
	LogADOM           string   `json:"log_adom,omitempty" jsonschema:"Explicit FortiAnalyzer ADOM for the logging check"`
	ReceiptMinutes    int      `json:"receipt_minutes,omitempty" jsonschema:"Flag a last receipt older than this many minutes, 1..10080. Default 60."`
	ExpiryDays        int      `json:"expiry_days,omitempty" jsonschema:"Flag support or public certificate expiry within 1..365 days. Default 30."`
	CertificateVDOM   string   `json:"certificate_vdom,omitempty" jsonschema:"One inventoried VDOM for public certificate metadata. Default root."`
	Profile           string   `json:"profile,omitempty" jsonschema:"One FortiManager profile. The exceptions view also lists FortiAnalyzer profile metadata."`
	ADOM              string   `json:"adom,omitempty" jsonschema:"Limit to one ADOM name"`
	Device            string   `json:"device,omitempty" jsonschema:"Exact device name. Use profile and adom to distinguish duplicates."`
	Limit             int      `json:"limit,omitempty" jsonschema:"Maximum rows per collection. Default 50, maximum 100. Pages can shrink to fit the result limit."`
	Offset            int      `json:"offset,omitempty" jsonschema:"Use the offset from next with its snapshot_at and original filters."`
	SnapshotAt        string   `json:"snapshot_at,omitempty" jsonschema:"Exact generation timestamp returned in next. Required for a nonzero offset."`
	IncludeInterfaces bool     `json:"include_interfaces,omitempty" jsonschema:"Include every device's interface list (large). Prefer resolve_ip_ownership or get_fortigate_interfaces for one device."`
	IncludeRoutes     bool     `json:"include_routes,omitempty" jsonschema:"Include every device's configured static routes (large). Prefer resolve_route for one destination."`
	IncludeRaw        bool     `json:"include_raw,omitempty" jsonschema:"Include the raw appliance records (large). Parsed fields already carry the evidence; leave false unless a field is missing."`
}

type InventoryPage struct {
	inventory.Snapshot
	Totals           map[string]int        `json:"totals,omitempty"`
	Offset           int                   `json:"offset"`
	Limit            int                   `json:"limit"`
	Returned         int                   `json:"returned"`
	AssignmentsPaged bool                  `json:"assignments_paged,omitempty"`
	Assignments      []inventoryAssignment `json:"assignments,omitempty"`
	Next             *InventoryQuery       `json:"next,omitempty"`
	RestartRequired  bool                  `json:"restart_required,omitempty"`
	RestartReason    string                `json:"restart_reason,omitempty"`
}

type inventoryAssignment struct {
	Profile string `json:"profile"`
	ADOM    string `json:"adom"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Device  string `json:"device,omitempty"`
	VDOM    string `json:"vdom,omitempty"`
	Member  string `json:"member,omitempty"`
	Type    string `json:"type,omitempty"`
	OID     int64  `json:"oid,omitempty"`
}

func (q *InventoryQuery) normalizePage() error {
	if q.Offset < 0 || q.Limit < 0 {
		return fmt.Errorf("offset and limit must not be negative")
	}
	if q.Offset > 0 && q.SnapshotAt == "" {
		return fmt.Errorf("a nonzero offset requires snapshot_at. Start at offset 0 and follow next")
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	q.Limit = min(q.Limit, 100)
	return nil
}

// PageInventory uses the same published view for every collection. The
// store orders the top-level rows and freezes nested lists at publication.
func (s *Service) PageInventory(snapshot inventory.Snapshot, q InventoryQuery, maxBytes int) (InventoryPage, error) {
	if q.View != "" && q.View != "inventory" || q.Checks != nil || q.LogProfile != "" || q.LogADOM != "" || q.ReceiptMinutes != 0 || q.ExpiryDays != 0 || q.CertificateVDOM != "" {
		return InventoryPage{}, fmt.Errorf("use view=exceptions for optional maintenance checks")
	}
	if err := q.normalizePage(); err != nil {
		return InventoryPage{}, err
	}
	stamp := snapshot.GeneratedAt.Format(time.RFC3339Nano)
	if q.SnapshotAt != "" && q.SnapshotAt != stamp {
		q.SnapshotAt, q.Offset = "", 0
		return InventoryPage{Snapshot: inventory.Snapshot{GeneratedAt: snapshot.GeneratedAt}, RestartRequired: true, RestartReason: "The requested inventory snapshot is no longer current. Discard earlier pages and restart with next.", Next: &q}, nil
	}
	view, selected, err := s.scopeInventory(snapshot, q)
	if err != nil {
		return InventoryPage{}, err
	}
	totals := map[string]int{"devices": len(selected), "profiles": len(view.Profiles), "adoms": len(view.ADOMs), "errors": len(view.Errors), "unavailable_devices": len(view.UnavailableDevices)}
	rows := 0
	for _, n := range totals {
		rows = max(rows, n)
	}
	assignments, total := pageAssignments(&view, selected, q.Offset, q.Limit)
	totals["assignments"] = total
	split := total > q.Limit
	if split {
		rows = max(rows, total)
	}
	if q.Offset > rows {
		return InventoryPage{}, fmt.Errorf("offset exceeds the scoped inventory. Restart at offset 0")
	}
	// Smaller retries are prefixes of this window. Strip raw data only once
	// and avoid copying interfaces and routes from devices on other pages.
	devices := projectDevices(inventoryWindow(selected, q.Offset, q.Limit), q)
	if split {
		for i := range devices {
			devices[i].Groups = nil
			devices[i].Packages = nil
			devices[i].PackageTargets = nil
		}
	}
	for limit := q.Limit; ; limit = max(1, limit/2) {
		page := InventoryPage{Snapshot: view, Totals: totals, Limit: limit, Offset: q.Offset, AssignmentsPaged: split}
		page.Devices = inventoryWindow(devices, 0, limit)
		page.Returned = len(page.Devices)
		page.ADOMs = inventoryWindow(view.ADOMs, q.Offset, limit)
		page.Profiles = inventoryWindow(view.Profiles, q.Offset, limit)
		page.Errors = inventoryWindow(view.Errors, q.Offset, limit)
		page.UnavailableDevices = inventoryWindow(view.UnavailableDevices, q.Offset, limit)
		page.Assignments = inventoryWindow(assignments, 0, limit)
		if rows-q.Offset > limit {
			next := q
			next.Offset += limit
			next.SnapshotAt = stamp
			page.Next = &next
		}
		if maxBytes <= 0 || limit == 1 {
			return page, nil
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			return InventoryPage{}, err
		}
		if len(encoded) <= maxBytes {
			return page, nil
		}
	}
}

func inventoryWindow[T any](items []T, offset, limit int) []T {
	if offset >= len(items) {
		return nil
	}
	end := offset + min(limit, len(items)-offset)
	return items[offset:end:end]
}

// Keep small results in their original shape. When a single package or
// device can dominate a page, move the nested lists to a scoped stream.
// Only collect this window, without copying all members or modifying the store.
func pageAssignments(view *inventory.Snapshot, devices []*fortinet.Device, offset, limit int) ([]inventoryAssignment, int) {
	total := 0
	for _, domain := range view.ADOMs {
		for _, pkg := range domain.Packages {
			total += 1 + len(pkg.Members)
		}
	}
	for _, d := range devices {
		total += len(d.Groups) + len(d.Packages) + len(d.PackageTargets)
	}
	if total <= limit {
		return nil, total
	}
	rows := make([]inventoryAssignment, 0, min(limit, max(0, total-offset)))
	skip := offset
	add := func(row inventoryAssignment) {
		if skip > 0 {
			skip--
			return
		}
		if len(rows) < limit {
			rows = append(rows, row)
		}
	}
	for i, domain := range view.ADOMs {
		view.ADOMs[i].Packages = nil
		for _, pkg := range domain.Packages {
			if len(rows) == limit {
				break
			}
			if n := 1 + len(pkg.Members); skip >= n {
				skip -= n
				continue
			}
			add(inventoryAssignment{Profile: domain.Profile, ADOM: domain.ADOM.Name, Kind: "adom_package", Name: pkg.Name, Type: pkg.Type, OID: pkg.OID})
			members := inventoryWindow(pkg.Members, skip, limit-len(rows))
			skip = 0
			for _, member := range members {
				add(inventoryAssignment{Profile: domain.Profile, ADOM: domain.ADOM.Name, Kind: "package_member", Name: pkg.Name, Member: member.Device, VDOM: member.VDOM})
			}
		}
	}
	for _, d := range devices {
		if len(rows) == limit {
			break
		}
		if n := len(d.Groups) + len(d.Packages) + len(d.PackageTargets); skip >= n {
			skip -= n
			continue
		}
		for _, name := range d.Groups {
			add(inventoryAssignment{Profile: d.Profile, ADOM: d.ADOM, Device: d.Name, Kind: "device_group", Name: name})
		}
		for _, name := range d.Packages {
			add(inventoryAssignment{Profile: d.Profile, ADOM: d.ADOM, Device: d.Name, Kind: "device_package", Name: name})
		}
		for _, target := range d.PackageTargets {
			add(inventoryAssignment{Profile: d.Profile, ADOM: d.ADOM, Device: d.Name, Kind: "package_target", Name: target.Package, VDOM: target.VDOM})
		}
	}
	return rows, total
}
