package service

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type receiptEvidence struct {
	identities, stats []map[string]any
	at                time.Time
}

// Read each ADOM collection at most once per page, including on failure.
// The manager name alone cannot identify a device in analyzer logstats.
func (s *Service) fleetReceipt(ctx context.Context, q InventoryQuery) receiptEvidence {
	devices, err := s.analyzerDevices(ctx, q.LogProfile, q.LogADOM)
	if err != nil || len(devices) == 0 {
		return receiptEvidence{}
	}
	stats, err := s.analyzerRead(ctx, q.LogProfile, "/logview/adom/"+url.PathEscape(q.LogADOM)+"/logstats", nil)
	if err != nil {
		return receiptEvidence{}
	}
	if _, meta, skipped := monitorRecords(stats.value); meta.truncated || skipped > 0 {
		return receiptEvidence{}
	}
	rows := recordsOf(stats.value)
	if len(rows) == 0 && !emptyCollection(stats.value) {
		return receiptEvidence{}
	}
	for _, row := range rows {
		if monitorText(row, "devname", "name", "device") == "" || !analyzerADOMMatches(row, q.LogADOM) {
			return receiptEvidence{}
		}
	}
	return receiptEvidence{identities: devices, stats: rows, at: stats.created}
}

func (r receiptEvidence) observation(q InventoryQuery, serial string) (map[string]any, bool) {
	result := map[string]any{"profile": q.LogProfile, "adom": q.LogADOM, "threshold_minutes": q.ReceiptMinutes, "status": "unknown"}
	name, reason := investigationLoggedName(r.identities, serial)
	if reason != "" || r.at.IsZero() {
		return result, false
	}
	result["devname"], result["read_at"] = name, r.at
	var matches []map[string]any
	for _, row := range r.stats {
		if strings.EqualFold(monitorText(row, "devname", "name", "device"), name) {
			if conflictingAnalyzerIdentity(row, serial) {
				return result, false
			}
			matches = append(matches, row)
		} else if fieldEqualsFold(row, serial, "sn", "serial", "serial_no", "devid") {
			return result, false
		}
	}
	if len(matches) == 0 {
		result["status"] = "missing"
		return result, false
	}
	if len(matches) != 1 {
		return result, false
	}
	last := reportedTime(firstField(matches[0], "lastlog", "last_log_time", "last_received", "last_log"))
	if last.IsZero() || last.After(r.at) {
		return result, false
	}
	result["last_received"] = last
	if r.at.Sub(last) > time.Duration(q.ReceiptMinutes)*time.Minute {
		result["status"] = "old"
	} else {
		result["status"] = "recent"
	}
	return result, true
}

func reportedTime(value any) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(value)); err == nil {
		return t
	}
	return historyTime(map[string]any{"eventtime": value})
}

func (s *Service) maintenanceObservations(ctx context.Context, q InventoryQuery, scope DeviceScope, d fortinet.Device, item *deviceException, receipt receiptEvidence) map[string]any {
	result := map[string]any{}
	current, unique := s.scopeDevice(scope.Profile, scope.ADOM, scope.Device)
	m, err := s.monitors(scope, true)
	if err != nil || !unique || current.Serial != d.Serial || m.serial != d.Serial {
		item.Unavailable = append(item.Unavailable, q.Checks...)
		return result
	}
	for _, check := range q.Checks {
		if ctx.Err() != nil {
			item.Unavailable = append(item.Unavailable, check)
			continue
		}
		known := true
		switch check {
		case "logging":
			obs, ok := receipt.observation(q, d.Serial)
			result[check], known = obs, ok
			if obs["status"] == "old" || obs["status"] == "missing" {
				item.Findings = append(item.Findings, "logging_gap")
			}
		case "packages":
			statuses, changed, complete := m.maintenancePackages(ctx, d.VDOMs)
			result[check], known = statuses, complete
			if changed {
				item.Findings = append(item.Findings, "package_out_of_sync")
			}
		case "ha":
			peers := summarizeHAPeers(m.read(ctx, "ha_peer", "ha-peer"))
			_, status, _ := compareHAChecksums(peers, m.read(ctx, "ha_checksums", "ha-checksums"))
			result[check], known = status, status == "match" || status == "mismatch"
			if status == "mismatch" {
				item.Findings = append(item.Findings, "ha_mismatch")
			}
		case "monitor":
			status, _ := m.healthRecord(ctx, check, "/api/v2/monitor/system/status")
			known = monitorText(status, "version", "hostname", "model", "serial") != "" || monitorNumber(status, "uptime") != nil || monitorNumber(status, "uptime_seconds") != nil
			result[check] = "unknown"
			if known {
				result[check] = "readable"
			}
		case "support":
			data, _ := m.healthRecord(ctx, check, "/api/v2/monitor/license/status")
			care, _ := data["forticare"].(map[string]any)
			support, _ := care["support"].(map[string]any)
			var times []time.Time
			for _, value := range support {
				entry, _ := value.(map[string]any)
				times = append(times, reportedTime(entry["expires"]))
			}
			result[check], known = item.expiry("support", times, m.readAt[check], q.ExpiryDays)
		case "certificates":
			if !slices.Contains(d.VDOMs, q.CertificateVDOM) {
				known = false
				break
			}
			certs := *m
			certs.VDOM = q.CertificateVDOM
			rows := recordsOf(certs.read(ctx, check, "/api/v2/monitor/system/available-certificates"))
			var times []time.Time
			for _, row := range rows {
				times = append(times, reportedTime(row["valid_to"]))
			}
			expiry, ok := item.expiry("certificate", times, m.readAt[check], q.ExpiryDays)
			expiry["vdom"] = q.CertificateVDOM
			result[check], known = expiry, ok
		}
		if !known {
			item.Unavailable = append(item.Unavailable, check)
		}
	}
	result["read_at"] = m.readAt
	return result
}

// Bounded to four inventoried targets per firewall. This is the same
// five-minute stored status cache used by get_package_install_status.
func (m *monitorReads) maintenancePackages(ctx context.Context, vdoms []string) (map[string]string, bool, bool) {
	reader, ok := m.manager.(fortinet.PackageStatusReader)
	if !ok || len(vdoms) == 0 {
		return nil, false, false
	}
	var members []fortinet.PackageMember
	for _, vd := range vdoms[:min(4, len(vdoms))] {
		if vd != "" {
			members = append(members, fortinet.PackageMember{Device: m.Device, VDOM: vd})
		}
	}
	if len(members) == 0 {
		return nil, false, false
	}
	statuses, err := m.app.packageInstallStatuses(ctx, reader, m.Profile, m.ADOM, members)
	if err != nil {
		return nil, false, false
	}
	result := map[string]string{}
	changed, complete := false, len(members) == len(vdoms)
	for _, target := range members {
		st := statuses[target.Device+"/"+target.VDOM]
		if st.Device != m.Device || st.VDOM != target.VDOM || st.Error != "" {
			complete = false
			continue
		}
		switch st.Status {
		case "installed":
			result[st.VDOM] = st.Status
		case "modified", "out-of-sync", "out_of_sync", "outofsync", "conflict":
			changed = true
			result[st.VDOM] = st.Status
		default:
			complete = false
		}
	}
	return result, changed, complete
}

// Report timestamps and counts only. Never return certificate bodies, names,
// subjects, account identifiers, or the inventory of entitlement details.
func (item *deviceException) expiry(kind string, times []time.Time, at time.Time, days int) (map[string]any, bool) {
	var first time.Time
	expired, soon, unknown := 0, 0, 0
	for _, t := range times {
		if t.IsZero() || at.IsZero() {
			unknown++
			continue
		}
		if first.IsZero() || first.After(t) {
			first = t
		}
		if !t.After(at) {
			expired++
		} else if !t.After(at.Add(time.Duration(days) * 24 * time.Hour)) {
			soon++
		}
	}
	if expired > 0 {
		item.Findings = append(item.Findings, kind+"_expired")
	}
	if soon > 0 {
		item.Findings = append(item.Findings, kind+"_expiring")
	}
	result := map[string]any{"reported": len(times), "unknown": unknown, "expired": expired, "expiring": soon, "threshold_days": days}
	if !first.IsZero() {
		result["earliest_expiry"] = first
	}
	return result, len(times) > 0 && unknown == 0
}
