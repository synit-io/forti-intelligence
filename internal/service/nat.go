package service

import (
	"context"
	"fmt"
	"maps"
	"net"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func (s *Service) scopeDevice(profile, adom, name string) (fortinet.Device, bool) {
	if s.store != nil {
		if devices := s.store.FindDevices(profile, adom, name); len(devices) == 1 {
			return devices[0], true
		}
	}
	return fortinet.Device{Name: name}, false
}

// GetNATMapping selects configuration candidates. A pool reference is evidence
// even when the flow's original address lies outside the translated range.
func (s *Service) GetNATMapping(ctx context.Context, input NATQuery) (any, error) {
	src, dst := net.ParseIP(input.SourceIP), net.ParseIP(input.DestinationIP)
	if input.SourceIP != "" && src == nil || input.DestinationIP != "" && dst == nil {
		return nil, fmt.Errorf("source_ip and destination_ip must be IP addresses when supplied")
	}
	if src != nil && dst != nil && (src.To4() == nil) != (dst.To4() == nil) {
		return nil, fmt.Errorf("NAT candidate scans require addresses of the same family")
	}
	ipv6 := src != nil && src.To4() == nil || dst != nil && dst.To4() == nil
	if input.Port < 0 || input.Port > 65535 {
		return nil, fmt.Errorf("port must be between 0 and 65535")
	}
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, input.Device)
	if err != nil {
		return nil, err
	}
	if err = s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	target, found := s.scopeDevice(manager.Name(), adom, input.Device)
	vdom := routeVDOM(input.VDOM)
	coverage := map[string]any{}
	result := map[string]any{"profile": manager.Name(), "adom": adom, "device": input.Device, "vdom": vdom, "coverage": coverage, "complete": true,
		"note": "Configured candidates only. Unscoped objects are ADOM-wide. Coverage describes the table scan, not rule selection. Confirm translation with a session or traffic log."}
	var errors []any
	var resolver *addressResolver
	resolve := func() *addressResolver {
		if resolver == nil {
			objects := s.policyObjects(ctx, manager, adom, (src != nil && src.To4() == nil) || (dst != nil && dst.To4() == nil), false, s.snapshotGeneratedAt())
			resolver = scopedAddressResolver(objects.addresses, target, vdom)
			for _, e := range objects.errors {
				errors = append(errors, e)
				result["complete"] = false
			}
		}
		return resolver
	}
	pools := map[string]bool{}
	const pageSize, scanLimit = 200, 1000
	for _, table := range []string{"central-snat-map", "ippool", "vip"} {
		key := table
		if table == "central-snat-map" {
			key = "central_snat"
		}
		resource := "firewall/" + table
		if ipv6 {
			if table == "central-snat-map" {
				result["complete"] = false
				result[key] = []map[string]any{}
				coverage[key] = map[string]any{"complete": false, "scanned": 0, "reason": "IPv6 central SNAT is not evaluated."}
				continue
			}
			resource += "6"
		}
		matches := []map[string]any{}
		scanned, unresolved := 0, 0
		failed := false
		for scanned < scanLimit {
			request := ObjectListInput{Profile: manager.Name(), ADOM: adom, ObjectType: resource, Limit: pageSize, Offset: scanned}
			page, err := s.ListObjects(ctx, request)
			// Keep ordinary object pages cacheable. Only pages with stripped
			// mappings need a second, uncached read for scope resolution.
			if err == nil && found {
				for _, row := range recordsOf(page.(map[string]any)["objects"]) {
					if row["dynamic_mapping_omitted"] == true {
						request.IncludeDynamicMappings = true
						page, err = s.ListObjects(ctx, request)
						break
					}
				}
			}
			if err != nil {
				errors = append(errors, map[string]any{"object_type": resource, "offset": scanned, "error": err.Error()})
				failed = true
				break
			}
			rows := recordsOf(page.(map[string]any)["objects"])
			scanned += len(rows)
			for _, row := range rows {
				if scope := firstField(row, "_scope", "scope"); scope != nil {
					members := fortinet.ObjectScope(scope)
					if len(members) == 0 || !found {
						unresolved++
						continue
					}
					if !policyScopeIncludes(members, target, vdom) {
						continue
					}
				}
				row, ok := scopedNATRow(row, target, vdom, found)
				if !ok || row["dynamic_mapping_omitted"] == true {
					unresolved++
					continue
				}
				matched, known := matchNATRow(table, row, src, dst, input.Port, pools, resolve)
				if !known {
					unresolved++
				} else if matched {
					matches = append(matches, row)
				}
			}
			if len(rows) < pageSize {
				break
			}
		}
		if table == "ippool" && !failed && scanned < scanLimit {
			for _, pool := range matches {
				delete(pools, monitorText(pool, "name"))
			}
			if len(pools) > 0 {
				unresolved += len(pools)
				errors = append(errors, map[string]any{"object_type": "firewall/ippool", "error": "Referenced pools could not be resolved in the selected scope.", "missing_references": len(pools)})
			}
		}
		complete := !failed && unresolved == 0 && scanned < scanLimit
		coverage[key] = map[string]any{"scanned": scanned, "matched": len(matches), "object_type": resource, "unresolved": unresolved, "truncated": scanned >= scanLimit, "complete": complete}
		if !complete {
			result["complete"] = false
		}
		result[key] = matches
	}
	result["errors"] = errors
	return result, nil
}

// Merge just the selected override. Never expose the other devices' mappings.
func scopedNATRow(row map[string]any, d fortinet.Device, vdom string, found bool) (map[string]any, bool) {
	raw, exists := fieldValue(row, "dynamic_mapping", "dynamic-mapping")
	if !exists {
		return row, true
	}
	mappings, ok := raw.([]any)
	if !ok || !found && len(mappings) > 0 {
		return nil, false
	}
	result := maps.Clone(row)
	var selected map[string]any
	for _, item := range mappings {
		override, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		scope := fortinet.ObjectScope(firstField(override, "_scope", "scope"))
		if len(scope) == 0 {
			return nil, false
		}
		if policyScopeIncludes(scope, d, vdom) {
			if selected != nil {
				return nil, false
			}
			selected = override
		}
	}
	maps.Copy(result, selected)
	for key := range result {
		if strings.EqualFold(key, "dynamic_mapping") || strings.EqualFold(key, "dynamic-mapping") {
			delete(result, key)
		}
	}
	return result, true
}

// A known mismatch rules out a row even if another field is unresolved.
// Process central SNAT first so its pool references can select pool rows.
func matchNATRow(table string, row map[string]any, src, dst net.IP, port int, pools map[string]bool, resolve func() *addressResolver) (matched, known bool) {
	switch table {
	case "central-snat-map":
		if !natPort(row, port, "dst-port", "dst_port", "dstport") {
			return false, true
		}
		source, sourceKnown := natAddress(src, firstField(row, "orig-addr", "orig_addr", "srcaddr", "src-addr", "src_addr"), resolve)
		if sourceKnown && !source {
			return false, true
		}
		destination, destinationKnown := natAddress(dst, firstField(row, "dst-addr", "dst_addr", "dstaddr"), resolve)
		if destinationKnown && !destination {
			return false, true
		}
		if !sourceKnown || !destinationKnown {
			return false, false
		}
		for _, name := range fortinet.ObjectReferences(firstField(row, "nat-ippool", "nat_ippool", "ippool", "poolname")) {
			pools[name] = true
		}
		return true, true
	case "ippool":
		if pools[monitorText(row, "name")] || (src == nil && dst == nil && port == 0) {
			return true, true
		}
		start, end := monitorText(row, "startip", "start-ip"), monitorText(row, "endip", "end-ip")
		if end != "" {
			start += "-" + end
		}
		return natLiteral(src, start)
	case "vip":
		if !strings.EqualFold(monitorText(row, "portforward"), "disable") && !natPort(row, port, "extport", "ext-port") {
			return false, true
		}
		if dst == nil {
			return port != 0 || src == nil, true
		}
		return natLiteral(dst, monitorText(row, "extip", "ext-ip", "extip6"))
	}
	return false, false
}

func natPort(row map[string]any, port int, keys ...string) bool {
	value := firstField(row, keys...)
	return port == 0 || value == nil || fmt.Sprint(value) == "0" || portInRanges(fmt.Sprint(value), port)
}

func natAddress(ip net.IP, value any, resolve func() *addressResolver) (bool, bool) {
	if ip == nil {
		return true, true
	}
	if literal, ok := value.(string); ok {
		if network, valid := parseSubnet(literal); valid {
			return network.Contains(ip), true
		}
	}
	names := fortinet.ObjectReferences(value)
	if len(names) == 0 {
		return false, false
	}
	known := true
	for _, name := range names {
		if strings.EqualFold(name, "all") {
			return true, true
		}
		matched, ok := natLiteral(ip, name)
		if !ok {
			matched, ok = resolve().matchesOne(name, ip, nil)
		}
		if matched && ok {
			return true, true
		}
		known = known && ok
	}
	return false, known
}

func natLiteral(ip net.IP, value string) (bool, bool) {
	if ip == nil {
		return false, true
	}
	if network, ok := parseSubnet(value); ok {
		return network.Contains(ip), true
	}
	first, last, ranged := strings.Cut(value, "-")
	start := net.ParseIP(strings.TrimSpace(first))
	if start == nil {
		return false, false
	}
	if !ranged {
		return ip.Equal(start), true
	}
	end := net.ParseIP(strings.TrimSpace(last))
	if end == nil || (start.To4() == nil) != (end.To4() == nil) || bytesCompare(start, end) > 0 {
		return false, false
	}
	return bytesCompare(start, ip) <= 0 && bytesCompare(ip, end) <= 0, true
}
