package service

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type HealthQuery struct {
	Profile string   `json:"profile,omitempty" jsonschema:"FortiManager profile. Omit only when the device scope identifies one manager."`
	ADOM    string   `json:"adom,omitempty" jsonschema:"FortiManager ADOM managing the device"`
	Device  string   `json:"device" jsonschema:"One managed FortiGate"`
	Member  string   `json:"member,omitempty" jsonschema:"Exact HA serial. Read only the unique matching peer, without borrowing device counters."`
	Checks  []string `json:"checks,omitempty" jsonschema:"Select cpu, memory, uptime, conserve_mode, sessions or ha. Omit for all."`
}

var HealthChecks = []string{"cpu", "memory", "uptime", "conserve_mode", "sessions", "ha"}

func (s *Service) GetDeviceHealth(ctx context.Context, q HealthQuery) (any, error) {
	if q.Member != "" && strings.TrimSpace(q.Member) == "" {
		return nil, fmt.Errorf("member must be an HA serial")
	}
	if q.Checks == nil {
		q.Checks = HealthChecks
	}
	if len(q.Checks) == 0 {
		return nil, fmt.Errorf("supply at least one check or omit checks")
	}
	want := map[string]bool{}
	for _, check := range q.Checks {
		if !slices.Contains(HealthChecks, check) || want[check] {
			return nil, fmt.Errorf("checks must be unique values from %s", strings.Join(HealthChecks, ", "))
		}
		want[check] = true
	}
	m, err := s.monitors(DeviceScope{Profile: q.Profile, ADOM: q.ADOM, Device: q.Device}, true)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"checks": q.Checks, "note": "A single reading cannot establish sustained overload or session loss. Compare samples with matching scope and read_at. Missing capacity leaves utilization unknown."}
	var resources, status map[string]any
	var resourceVDOM string
	if want["ha"] || q.Member != "" {
		peers := recordsOf(m.read(ctx, "health_peers", "ha-peer"))
		var selected []map[string]any
		ambiguous := false
		for _, peer := range peers {
			serial, valid := haLabel(peer, "serial_no", "serial", "sn")
			if !valid || serial == "" {
				ambiguous = true
				m.gap("health_peers", "A peer identity was missing or conflicting.")
				continue
			}
			if q.Member == "" || strings.EqualFold(q.Member, serial) {
				selected = append(selected, peer)
			}
		}
		if q.Member != "" {
			out["member"] = q.Member
			if len(selected) != 1 || ambiguous {
				m.gap("member", "No unique peer matches this serial. Device readings were not substituted.")
				return m.result(out)
			}
			resources, status = selected[0], selected[0]
			var valid bool
			resourceVDOM, valid = haLabel(resources, "vd", "vdom", "vdom_name")
			if !valid {
				m.gap("member", "Conflicting member VDOM labels.")
				return m.result(out)
			}
		}
		if want["ha"] {
			var summary []map[string]any
			for _, peer := range selected {
				role := monitorText(peer, "role")
				if role == "" {
					m.gap("health_peers", "Missing member role. Priority and mode cannot establish role.")
				}
				summary = append(summary, map[string]any{"serial": monitorText(peer, "serial_no", "serial", "sn"), "role": role, "mode": monitorText(peer, "mode"), "state": monitorText(peer, "state", "status")})
			}
			if len(summary) == 0 {
				m.gap("health_peers", "HA membership unavailable. Standalone operation is unverified.")
			}
			out["ha"] = summary
		}
	}
	if q.Member == "" {
		if want["cpu"] || want["memory"] || want["sessions"] {
			resources, resourceVDOM = m.healthRecord(ctx, "resources", "/api/v2/monitor/system/resource/usage")
		}
		if want["uptime"] || want["conserve_mode"] {
			var vd string
			status, vd = m.healthRecord(ctx, "status", "/api/v2/monitor/system/status")
			if vd != "" {
				out["status_vdom"] = vd
			}
		}
	}
	if resourceVDOM != "" {
		out["resource_vdom"] = resourceVDOM
	}
	for _, check := range []string{"cpu", "memory"} {
		if !want[check] {
			continue
		}
		keys := []string{"cpu", "cpu_usage", "cpu_percent"}
		if check == "memory" {
			keys = []string{"mem", "memory", "mem_usage", "memory_usage", "memory_percent"}
		}
		value, metric := currentMetric(firstField(resources, keys...))
		// Unlike sessions, the scalar percentages have no per-metric VDOM.
		// Avoid attributing a narrower sample to the whole device.
		if !m.metricMatches(metric, resourceVDOM, q.Member) || resourceVDOM == "" && monitorText(metric, "vdom", "vd", "vdom_name") != "" {
			value = nil
		}
		n, e := strconv.ParseFloat(fmt.Sprint(value), 64)
		if e != nil || math.IsNaN(n) || n < 0 || n > 100 {
			out[check+"_percent"] = nil
			m.gap(check, "No unique current percentage in 0..100.")
		} else {
			out[check+"_percent"] = n
		}
	}
	if want["uptime"] {
		uptime := monitorNumber(status, "uptime_seconds")
		unit := "seconds"
		if uptime == nil {
			uptime = monitorNumber(status, "uptime")
			unit = monitorText(status, "uptime_unit")
		}
		if uptime == nil || unit == "" {
			m.gap("uptime", "Uptime or its unit is unknown.")
		}
		out["uptime"], out["uptime_unit"] = uptime, unit
	}
	if want["conserve_mode"] {
		var enabled *bool
		switch strings.ToLower(fmt.Sprint(firstField(status, "conserve_mode", "conserve-mode", "conserve"))) {
		case "true", "1", "on", "enable", "enabled":
			enabled = new(true)
		case "false", "0", "off", "disable", "disabled":
			enabled = new(false)
		default:
			m.gap("conserve_mode", "No explicit conserve-mode state. Memory usage alone cannot establish it.")
		}
		out["conserve_mode"] = enabled
	}
	if want["sessions"] {
		value, metric := currentMetric(firstField(resources, "sessions", "session", "session_count", "ses_count"))
		count := monitorNumber(map[string]any{"current": value}, "current")
		limit := monitorNumber(metric, "limit")
		if limit == nil && metric == nil {
			limit = monitorNumber(resources, "session_limit")
		}
		scope := "device"
		if q.Member != "" {
			scope = "member"
		}
		if !m.metricMatches(metric, resourceVDOM, q.Member) {
			count, limit = nil, nil
			m.gap("sessions", "Conflicting session scopes.")
		} else if vd := monitorText(metric, "vdom", "vd", "vdom_name"); vd != "" {
			resourceVDOM = vd
		}
		if resourceVDOM != "" {
			scope = "vdom"
		}
		var used *float64
		if limit != nil && *limit == 0 {
			limit = nil
		}
		if count != nil && limit != nil {
			used = new(float64(*count) * 100 / float64(*limit))
		} else {
			m.gap("sessions", "Missing current count or positive limit in the same scope. A sampled session list cannot supply capacity.")
		}
		out["sessions"] = map[string]any{"scope": scope, "vdom": resourceVDOM, "current": count, "limit": limit, "utilization_percent": used}
	}
	return m.result(out)
}

// Only a current value qualifies. A peak in a history series is not capacity.
func currentMetric(raw any) (any, map[string]any) {
	switch v := raw.(type) {
	case []any:
		if len(v) == 1 {
			return currentMetric(v[0])
		}
		return nil, nil
	case []map[string]any:
		if len(v) == 1 {
			return currentMetric(v[0])
		}
		return nil, nil
	case map[string]any:
		return v["current"], v
	default:
		return v, nil
	}
}

// The proxy can flatten away the VDOM on the FortiOS response object.
// Keep that scope and refuse to combine several device or VDOM samples.
func (m *monitorReads) healthRecord(ctx context.Context, source, path string) (map[string]any, string) {
	result, err := m.app.readProxy(ctx, m.manager, m.DeviceScope, path, m)
	if err != nil {
		m.gap(source, "Monitor unavailable ("+string(fortinet.DescribeError(err).Kind)+"). Verify scope and permissions.")
		return nil, ""
	}
	vd := result.VDOM
	if result.Raw != nil {
		if _, ok := m.healthObject(result.Raw, &vd); !ok {
			m.gap(source, "Incomplete or conflicting device or VDOM scope.")
			return nil, ""
		}
	}
	record, ok := m.healthObject(result.Data, &vd)
	if !ok {
		m.gap(source, "No unique readable sample in this scope.")
		return nil, ""
	}
	m.readAt[source] = result.ReadAt
	return record, vd
}

func (m *monitorReads) metricMatches(row map[string]any, vd, member string) bool {
	expected := m.DeviceScope
	expected.VDOM = vd
	serial := m.serial
	if member != "" {
		serial = member
	}
	return scopeLabelsMatch(row, expected, serial)
}

func (m *monitorReads) healthObject(raw any, vd *string) (map[string]any, bool) {
	for {
		switch value := raw.(type) {
		case []any:
			if len(value) != 1 {
				return nil, false
			}
			raw = value[0]
		case []map[string]any:
			if len(value) != 1 {
				return nil, false
			}
			raw = value[0]
		case map[string]any:
			if fortinet.MoreRecords(value) || !m.metricMatches(value, *vd, "") {
				return nil, false
			}
			if name := monitorText(value, "vd", "vdom", "vdom_name"); name != "" {
				*vd = name
			}
			nested, ok := fieldValue(value, "response", "result", "results", "data", "records", "payload")
			if !ok {
				return value, true
			}
			raw = nested
		default:
			return nil, false
		}
	}
}
