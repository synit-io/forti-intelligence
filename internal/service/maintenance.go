package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

var MaintenanceChecks = []string{"packages", "ha", "logging", "support", "certificates", "monitor"}

// Only copy public selection metadata. Neither profile configuration nor
// raw discovery errors are appropriate for a fleet report.
type profileSummary struct {
	Name         string    `json:"name"`
	Product      string    `json:"product"`
	Default      bool      `json:"default"`
	AllowedADOMs []string  `json:"allowed_adoms"`
	Unrestricted bool      `json:"unrestricted_adoms"`
	Timezone     string    `json:"timezone,omitempty"`
	Stale        bool      `json:"stale,omitempty"`
	LastSuccess  time.Time `json:"last_success,omitzero"`
}

type deviceException struct {
	Profile     string    `json:"profile"`
	ADOM        string    `json:"adom"`
	Device      string    `json:"device"`
	DataAsOf    time.Time `json:"data_as_of,omitzero"`
	StatusAsOf  time.Time `json:"status_as_of,omitzero"`
	Findings    []string  `json:"findings,omitempty"`
	Unavailable []string  `json:"unavailable,omitempty"`
}

type maintenancePage struct {
	View              string                    `json:"view"`
	Profile           string                    `json:"profile,omitempty"`
	ADOM              string                    `json:"adom,omitempty"`
	Device            string                    `json:"device,omitempty"`
	GeneratedAt       time.Time                 `json:"generated_at"`
	RefreshInProgress bool                      `json:"refresh_in_progress"`
	Profiles          []profileSummary          `json:"profiles,omitempty"`
	Failures          []map[string]any          `json:"refresh_failures,omitempty"`
	Exceptions        []deviceException         `json:"exceptions"`
	Checks            []string                  `json:"checks,omitempty"`
	Observations      map[string]map[string]any `json:"observations,omitempty"`
	PageCounts        map[string]int            `json:"page_counts"`
	TotalDevices      int                       `json:"total_devices"`
	Scanned           int                       `json:"scanned"`
	Partial           bool                      `json:"partial"`
	Offset            int                       `json:"offset"`
	Limit             int                       `json:"limit"`
	Next              *InventoryQuery           `json:"next,omitempty"`
	RestartRequired   bool                      `json:"restart_required,omitempty"`
	Note              string                    `json:"note"`
}

func (q *InventoryQuery) validateExceptions() error {
	if err := q.normalizePage(); err != nil {
		return err
	}
	if q.IncludeRaw || q.IncludeInterfaces || q.IncludeRoutes {
		return fmt.Errorf("omit raw, route and interface options in the exceptions view")
	}
	if q.Checks != nil && (len(q.Checks) == 0 || strings.TrimSpace(q.Profile) == "" || strings.TrimSpace(q.ADOM) == "") {
		return fmt.Errorf("select one manager profile and adom and at least one check, or omit checks")
	}
	for i, check := range q.Checks {
		if !slices.Contains(MaintenanceChecks, check) || slices.Contains(q.Checks[:i], check) {
			return fmt.Errorf("choose unique checks from %s", strings.Join(MaintenanceChecks, ", "))
		}
	}
	if slices.Contains(q.Checks, "logging") {
		if strings.TrimSpace(q.LogProfile) == "" || strings.TrimSpace(q.LogADOM) == "" || q.ReceiptMinutes < 0 || q.ReceiptMinutes > 10080 {
			return fmt.Errorf("logging requires log_profile and log_adom and optional receipt_minutes in 1..10080")
		}
		if q.ReceiptMinutes == 0 {
			q.ReceiptMinutes = 60
		}
	} else if q.LogProfile != "" || q.LogADOM != "" || q.ReceiptMinutes != 0 {
		return fmt.Errorf("select the logging check before supplying log options")
	}
	if slices.Contains(q.Checks, "certificates") {
		if q.CertificateVDOM == "" {
			q.CertificateVDOM = "root"
		}
		if strings.TrimSpace(q.CertificateVDOM) == "" {
			return fmt.Errorf("certificate_vdom cannot be blank")
		}
	} else if q.CertificateVDOM != "" {
		return fmt.Errorf("certificate_vdom requires the certificates check")
	}
	if slices.Contains(q.Checks, "support") || slices.Contains(q.Checks, "certificates") {
		if q.ExpiryDays < 0 || q.ExpiryDays > 365 {
			return fmt.Errorf("expiry_days must be in 1..365")
		}
		if q.ExpiryDays == 0 {
			q.ExpiryDays = 30
		}
	} else if q.ExpiryDays != 0 {
		return fmt.Errorf("expiry_days requires the support or certificates check")
	}
	if len(q.Checks) > 0 {
		q.Limit = min(5, q.Limit)
	}
	return nil
}

func (s *Service) maintenanceProfiles(q InventoryQuery, states []inventory.ProfileState, devices []*fortinet.Device) []profileSummary {
	var profiles []profileSummary
	for _, p := range s.cfg.Profiles {
		if q.Profile != "" && q.Profile != p.Name || q.ADOM != "" && !p.AllowsADOM(q.ADOM) {
			continue
		}
		if q.Device != "" && !slices.ContainsFunc(devices, func(d *fortinet.Device) bool { return d.Profile == p.Name }) {
			continue
		}
		def, _ := s.cfg.Profile("", p.Product)
		info := profileSummary{Name: p.Name, Product: p.Product, Default: p.Name == def.Name, AllowedADOMs: p.ADOMs, Unrestricted: len(p.ADOMs) == 0}
		if p.Product == config.ProductFortiAnalyzer {
			info.Timezone = p.Timezone
		}
		for _, state := range states {
			if state.Profile == p.Name {
				info.Stale, info.LastSuccess = state.Stale, state.LastSuccess
			}
		}
		profiles = append(profiles, info)
	}
	return profiles
}

// Advance over all devices, not just findings. Healthy devices and changing
// live readings must never move the next offset on a published snapshot.
func (s *Service) InventoryExceptions(ctx context.Context, q InventoryQuery, maxBytes int) (maintenancePage, error) {
	if err := q.validateExceptions(); err != nil {
		return maintenancePage{}, err
	}
	var snapshot inventory.Snapshot
	if s.store != nil {
		snapshot = s.store.ReadOnlySnapshot()
	}
	restart := func() maintenancePage {
		q.Offset, q.SnapshotAt = 0, ""
		return maintenancePage{View: "exceptions", GeneratedAt: s.snapshotGeneratedAt(), RestartRequired: true, Next: &q, Note: "Inventory changed. Discard previous pages and restart with next."}
	}
	stamp := snapshot.GeneratedAt.Format(time.RFC3339Nano)
	if q.SnapshotAt != "" && q.SnapshotAt != stamp {
		return restart(), nil
	}
	view, selected, err := s.scopeInventory(snapshot, q)
	if err != nil {
		// A configured analyzer has no manager inventory. It can still describe
		// its default, allowlist and time zone without any network operation.
		p, e := s.cfg.Profile(q.Profile, config.ProductFortiAnalyzer)
		if q.Profile == "" || e != nil || q.Device != "" || q.ADOM != "" && !p.AllowsADOM(q.ADOM) || len(q.Checks) > 0 {
			return maintenancePage{}, err
		}
		view = inventory.Snapshot{GeneratedAt: snapshot.GeneratedAt}
	}
	profiles := s.maintenanceProfiles(q, view.Profiles, selected)
	total := max(len(selected), len(profiles), len(view.Errors))
	if q.Offset > total {
		return maintenancePage{}, fmt.Errorf("offset exceeds this inventory. Restart at offset 0")
	}
	if len(q.Checks) > 0 {
		manager, err := s.manager(q.Profile)
		if err != nil {
			return maintenancePage{}, err
		}
		if err = s.validateManagerADOM(manager, q.ADOM); err != nil {
			return maintenancePage{}, err
		}
		if slices.Contains(q.Checks, "logging") {
			analyzer, err := s.analyzer(q.LogProfile)
			if err != nil {
				return maintenancePage{}, err
			}
			if err = s.validateAnalyzerADOM(analyzer, q.LogADOM); err != nil {
				return maintenancePage{}, err
			}
		}
	}
	devices := projectDevices(inventoryWindow(selected, q.Offset, q.Limit), q)
	notices := map[DeviceScope]inventory.DeviceNotice{}
	for _, n := range view.UnavailableDevices {
		notices[DeviceScope{Profile: n.Profile, ADOM: n.ADOM, Device: n.Device}] = n
	}
	rows := make([]deviceException, len(devices))
	observations := make([]map[string]any, len(devices))
	var receipt receiptEvidence
	if len(devices) > 0 && slices.Contains(q.Checks, "logging") {
		receipt = s.fleetReceipt(ctx, q)
	}
	for i, d := range devices {
		scope := DeviceScope{Profile: d.Profile, ADOM: d.ADOM, Device: d.Name}
		item := deviceException{Profile: d.Profile, ADOM: d.ADOM, Device: d.Name, DataAsOf: d.DataAsOf}
		notice, reported := notices[scope]
		item.StatusAsOf = notice.StatusAsOf
		offline, _ := fortinet.DeviceUnavailable(d)
		if reported || offline {
			if notice.Stale {
				item.Findings = append(item.Findings, "last_known_offline")
			} else {
				item.Findings = append(item.Findings, "offline")
			}
		}
		if notice.Stale || notice.DataSource == "retained" || discoveryRetained(view, d) {
			item.Findings = append(item.Findings, "retained")
		}
		if d.DataError != "" || notice.ReadError != "" {
			item.Unavailable = append(item.Unavailable, "inventory")
		}
		switch strings.ToLower(strings.TrimSpace(d.ConfigStatus)) {
		case "insync", "in-sync", "in_sync", "synchronized", "in sync":
		case "outofsync", "out-of-sync", "out_of_sync", "out of sync", "modified", "conflict":
			item.Findings = append(item.Findings, "out_of_sync")
		default:
			item.Unavailable = append(item.Unavailable, "configuration_sync")
		}
		if len(q.Checks) > 0 {
			observations[i] = s.maintenanceObservations(ctx, q, scope, d, &item, receipt)
		}
		rows[i] = item
	}
	if !snapshot.GeneratedAt.Equal(s.snapshotGeneratedAt()) {
		return restart(), nil
	}
	for limit := q.Limit; ; limit = max(1, limit/2) {
		page := maintenancePage{
			View: "exceptions", Profile: q.Profile, ADOM: q.ADOM, Device: q.Device,
			GeneratedAt: snapshot.GeneratedAt, RefreshInProgress: snapshot.RefreshInProgress,
			Offset: q.Offset, Limit: limit, TotalDevices: len(selected), Scanned: min(len(rows), limit),
			PageCounts: map[string]int{}, Exceptions: []deviceException{}, Profiles: inventoryWindow(profiles, q.Offset, limit),
			Checks: q.Checks, Observations: map[string]map[string]any{},
			Note: "Follow next even on an empty page. Counts cover this page. Omitted checks were not run. Stored synchronization and cached samples do not establish readiness.",
		}
		if len(selected) == 0 {
			page.Partial = true
			page.Note = "No managed devices in this snapshot. Only profile metadata and available discovery failures can be reported."
		}
		if slices.ContainsFunc(page.Profiles, func(p profileSummary) bool { return p.Stale }) {
			page.Partial = true
		}
		for _, e := range inventoryWindow(view.Errors, q.Offset, limit) {
			page.Failures = append(page.Failures, map[string]any{"profile": e.Profile, "adom": e.ADOM, "device": e.Device, "stage": e.Stage, "kind": e.Kind})
			page.Partial = true
		}
		for i, item := range rows[:page.Scanned] {
			if observations[i] != nil {
				page.Observations[item.Device] = observations[i]
			}
			if slices.Contains(item.Findings, "retained") {
				page.Partial = true
			}
			if len(item.Unavailable) > 0 {
				page.PageCounts["unavailable"]++
				page.Partial = true
			}
			for _, finding := range item.Findings {
				page.PageCounts[finding]++
			}
			if len(item.Findings) > 0 || len(item.Unavailable) > 0 {
				page.Exceptions = append(page.Exceptions, item)
			}
		}
		if total-q.Offset > limit {
			next := q
			next.SnapshotAt = stamp
			next.Offset += limit
			page.Next = &next
		}
		if maxBytes <= 0 || limit == 1 {
			return page, nil
		}
		data, e := json.Marshal(page)
		if e != nil {
			return maintenancePage{}, e
		}
		if len(data) <= maxBytes {
			return page, nil
		}
	}
}

func discoveryRetained(view inventory.Snapshot, d fortinet.Device) bool {
	fresh := false
	for _, stamp := range []time.Time{d.DataAsOf, d.RoutesAsOf, d.SDWANAsOf, d.PolicyRoutesAsOf} {
		if stamp.IsZero() {
			continue
		}
		if stamp.Before(view.GeneratedAt) {
			return true
		}
		fresh = true
	}
	// A profile timeout may have affected a different ADOM.
	if fresh {
		return false
	}
	for _, e := range view.Errors {
		if e.Profile == d.Profile && (e.ADOM == "" || e.ADOM == d.ADOM) && (e.Stage == "refresh" || e.Stage == "list_adoms" || e.Stage == "list_devices") {
			return true
		}
	}
	return false
}
