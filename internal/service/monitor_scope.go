package service

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// monitorReads pins every source in one summary to the same manager and
// inventory generation. HA and device health reads can be device-wide.
type monitorReads struct {
	DeviceScope
	app                *Service
	manager            fortinet.Manager
	generation, serial string
	epoch              uint64
	readAt             map[string]time.Time
	errors             []any
}

func (s *Service) monitors(scope DeviceScope, global bool) (*monitorReads, error) {
	epoch := s.cacheEpoch.Load()
	generation := s.deviceCachePrefix()
	scope.Device = strings.TrimSpace(scope.Device)
	if scope.Device == "" {
		return nil, fmt.Errorf("device is required for a live monitor")
	}
	adom, err := s.scopeADOM(scope.Profile, scope.ADOM, scope.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(scope.Profile, adom, scope.Device)
	if err != nil {
		return nil, err
	}
	if err = s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	scope.Profile, scope.ADOM = manager.Name(), adom
	scope.VDOM = routeVDOM(strings.TrimSpace(scope.VDOM))
	if global {
		scope.VDOM = ""
	}
	device, _ := s.scopeDevice(scope.Profile, adom, scope.Device)
	return &monitorReads{DeviceScope: scope, app: s, manager: manager, epoch: epoch, generation: generation, serial: device.Serial, readAt: map[string]time.Time{}}, nil
}

// Configured and live evidence must refer to the same inventory device.
func (s *Service) deviceMonitor(device fortinet.Device, vdom string) (*monitorReads, error) {
	m, err := s.monitors(DeviceScope{Profile: device.Profile, ADOM: device.ADOM, Device: device.Name, VDOM: vdom}, false)
	if err != nil {
		return nil, err
	}
	if m.serial != device.Serial || m.generation != s.deviceCachePrefix() {
		return nil, fmt.Errorf("inventory identity changed before monitor read")
	}
	return m, nil
}

func (m *monitorReads) gap(source, reason string) {
	m.errors = append(m.errors, map[string]any{"source": source, "error": reason})
}

func (m *monitorReads) read(ctx context.Context, source, resource string) any {
	result, err := m.app.readProxy(ctx, m.manager, m.DeviceScope, canonicalFortiGateResource(resource), m)
	if err != nil {
		switch source {
		case "phase2", "tunnel", "health_peers", "certificates", "local_interface", "local_rules":
			m.gap(source, "Monitor unavailable ("+string(fortinet.DescribeError(err).Kind)+"). Verify scope and permissions.")
		default:
			m.gap(source, err.Error())
		}
		return nil
	}
	switch source {
	case "phase2", "tunnel", "health_peers", "certificates", "local_interface", "local_rules", "ha_peer", "ha_checksums", "interfaces", "sdwan-health", "sdwan-sla":
		// Flattening can hide a continuation flag on the original envelope.
		for _, data := range []any{result.Raw, result.Data} {
			if _, meta, skipped := monitorRecords(data); meta.truncated || skipped > 0 {
				m.gap(source, "Incomplete monitor response. Some rows were omitted or unreadable.")
				return nil
			}
		}
	}
	m.readAt[source] = result.ReadAt
	return result.Data
}

func (m *monitorReads) result(fields map[string]any) (any, error) {
	if m.generation != m.app.deviceCachePrefix() {
		return nil, fmt.Errorf("inventory identity changed during monitor reads. Repeat the request with the current device scope")
	}
	fields["profile"], fields["adom"], fields["device"], fields["vdom"] = m.Profile, m.ADOM, m.Device, m.VDOM
	fields["scope"] = "vdom"
	if m.VDOM == "" {
		fields["scope"] = "device"
	}
	fields["read_at"], fields["partial"], fields["errors"] = m.readAt, len(m.errors) > 0, m.errors
	return fields, nil
}

// The proxy decoder flattens data and results. Validate the original
// envelope too, before any response is shared or cached. Never return an
// untrusted target or the contents of a rejected source in the warning.
func (m *monitorReads) validate(resource string, result fortinet.ProxyResult) error {
	// Routing, IPsec and local policy records describe this device throughout. Other monitors
	// can contain different serials for HA peers or connected endpoints.
	strictIdentity := resource == policyLookupResource || strings.HasPrefix(resource, "/api/v2/monitor/router/") || resource == phase2Resource || resource == canonicalFortiGateResource("ipsec") || strings.HasPrefix(resource, "/api/v2/cmdb/firewall/local-in-policy") || strings.HasPrefix(resource, "/api/v2/cmdb/system/interface/")
	if result.ADOM != "" && result.ADOM != m.ADOM || result.Device != "" && result.Device != m.Device ||
		m.VDOM != "" && result.VDOM != "" && result.VDOM != m.VDOM ||
		!m.matches(result.Raw, strictIdentity) || !m.matches(result.Data, strictIdentity) {
		return fmt.Errorf("monitor response conflicts with the selected device or VDOM. Verify inventory and proxy scope")
	}
	if result.Data == nil {
		return fmt.Errorf("monitor returned no readable data")
	}
	return nil
}

func (m *monitorReads) matches(value any, strictIdentity bool) bool {
	switch row := value.(type) {
	case []any:
		for _, item := range row {
			if !m.matches(item, strictIdentity) {
				return false
			}
		}
	case []map[string]any:
		for _, item := range row {
			if !m.matches(item, strictIdentity) {
				return false
			}
		}
	case map[string]any:
		// Peer rows describe other cluster members. Their serials and VDOMs
		// are not identifiers of the device-global monitor itself.
		envelope := row["response"] != nil || row["results"] != nil || row["data"] != nil
		for key, field := range row {
			switch strings.ToLower(key) {
			case "profile":
				if strictIdentity && field != m.Profile {
					return false
				}
			case "adom", "adom_name":
				if field != m.ADOM {
					return false
				}
			case "target":
				if !m.targetMatches(field) {
					return false
				}
			case "device", "device_name", "devname":
				if (m.VDOM != "" || envelope) && field != m.Device {
					return false
				}
			case "vd", "vdom", "vdom_name":
				if m.VDOM != "" && field != m.VDOM {
					return false
				}
			case "serial", "serial_no", "sn":
				if (envelope || strictIdentity) && m.serial != "" && field != m.serial {
					return false
				}
			default:
				if !m.matches(field, strictIdentity) {
					return false
				}
			}
		}
	}
	return true
}

func (m *monitorReads) targetMatches(value any) bool {
	switch target := value.(type) {
	case string:
		return target == m.Device || strings.TrimPrefix(target, "/") == "adom/"+url.PathEscape(m.ADOM)+"/device/"+url.PathEscape(m.Device)
	case []any:
		return len(target) == 1 && m.targetMatches(target[0])
	}
	return false
}

// Compare only explicit identifiers. Empty expected values mean the caller
// has no constraint for that field, for example a device-wide revision.
func scopeLabelsMatch(row map[string]any, q DeviceScope, serial string) bool {
	for _, check := range []struct {
		want string
		keys []string
	}{
		{q.Profile, []string{"profile"}}, {q.ADOM, []string{"adom", "adom_name"}}, {q.Device, []string{"device", "device_name", "devname"}}, {q.VDOM, []string{"vdom", "vd", "vdom_name"}}, {serial, []string{"sn", "serial", "serial_no"}},
	} {
		got, valid := haLabel(row, check.keys...)
		if !valid || got != "" && check.want != "" && got != check.want {
			return false
		}
	}
	return true
}
