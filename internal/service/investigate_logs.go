package service

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func (s *Service) investigateLogs(ctx context.Context, input InvestigateInput, output *InvestigateOutput) (fortinet.LogSearchResult, error) {
	filter := investigationLogFilter(input, output.Route)
	if filter == "" {
		return fortinet.LogSearchResult{}, fmt.Errorf("no concrete destination of the source address family was resolved; traffic search skipped")
	}
	adom, _, err := s.resolveAnalyzerADOMField(input.LogProfile, input.LogADOM, "log_adom")
	if err != nil {
		return fortinet.LogSearchResult{}, err
	}
	request := fortinet.LogSearchRequest{ADOM: adom, LogType: "traffic", Filter: filter, StartTime: input.LogStart, EndTime: input.LogEnd, Limit: 25}
	device, vdom := s.investigationLogOrigin(input, output)
	if device.Name != "" {
		rows, err := s.analyzerDevices(ctx, input.LogProfile, adom)
		if err != nil {
			output.Warnings = append(output.Warnings, "logs: analyzer device mapping failed: "+err.Error())
		} else {
			var reason string
			request.Device, reason = investigationLoggedName(rows, device.Serial)
			if reason != "" {
				output.Warnings = append(output.Warnings, "logs: "+reason)
			}
		}
	}
	var scopeNote string
	switch {
	case request.Device == "":
		scopeNote = "Analyzer device and VDOM scope could not be verified. The search spans the ADOM; returned rows are candidates and need device and VDOM verification."
	case vdom == "":
		scopeNote = "Source VDOM could not be verified. The search spans this analyzer device's VDOMs; returned rows need VDOM verification."
	default:
		request.Filter = andFilter(request.Filter, "vd="+strconv.Quote(vdom))
	}
	if scopeNote != "" {
		output.Warnings = append(output.Warnings, "logs: "+scopeNote)
	}
	logs, err := s.investigationSearch(ctx, input, output.Route, request, device.Serial, vdom)
	if scopeNote != "" && LogResultUsable(logs) {
		logs.Warnings = append(logs.Warnings, scopeNote)
	}
	return logs, err
}

func investigationLoggedName(rows []map[string]any, serial string) (name, reason string) {
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return "", "No unique inventory device with a serial was available in the selected manager scope."
	}
	// Cluster and member identities can differ. Leave those candidates for
	// manual verification instead of automatically narrowing the log search.
	for _, row := range rows {
		if fieldEqualsFold(row, serial, "sn", "serial", "devid") {
			if conflictingAnalyzerIdentity(row, serial) {
				return "", "Analyzer identifiers conflict with the manager serial. Verify cluster and member identities."
			}
			if name != "" {
				return "", "Multiple analyzer records match the manager serial."
			}
			name = monitorText(row, "devname")
			if name == "" {
				return "", "The matching analyzer record has no logged device name."
			}
		}
	}
	if name == "" {
		return "", "No analyzer record matches the manager serial in this ADOM."
	}
	// A serial may identify one row while the devname filter selects several.
	count := 0
	for _, row := range rows {
		if fieldEqualsFold(row, name, "devname") {
			count++
		}
	}
	if count != 1 {
		return "", "The logged device name is not unique in this analyzer ADOM."
	}
	return name, ""
}

func (s *Service) investigationLogOrigin(input InvestigateInput, output *InvestigateOutput) (fortinet.Device, string) {
	if s.store == nil {
		return fortinet.Device{}, ""
	}
	scope := DeviceScope{Profile: input.Profile, ADOM: input.ADOM, Device: input.Device, VDOM: input.VDOM}
	var origins []DeviceScope
	for _, hop := range output.Hops {
		if hop.Route.Hop == 1 {
			origins = append(origins, DeviceScope{Profile: hop.Route.Profile, ADOM: hop.Route.ADOM, Device: hop.Route.Device, VDOM: hop.Route.VDOM})
		}
	}
	if len(origins) == 0 {
		selector := strings.TrimSpace(input.SourceInterface)
		for _, owner := range output.Ownership.Candidates {
			if selector != "" && owner.Interface != selector && owner.Zone != selector {
				continue
			}
			origins = append(origins, DeviceScope{Profile: owner.Profile, ADOM: owner.ADOM, Device: owner.Device, VDOM: owner.VDOM})
		}
	}
	if len(origins) > 0 {
		scope = origins[0]
		for _, candidate := range origins[1:] {
			if candidate.Device != scope.Device || candidate.Profile != scope.Profile || candidate.ADOM != scope.ADOM {
				return fortinet.Device{}, ""
			}
			if candidate.VDOM != scope.VDOM {
				scope.VDOM = ""
			}
		}
	}
	devices := s.store.FindDevices(strings.TrimSpace(scope.Profile), strings.TrimSpace(scope.ADOM), scope.Device)
	if len(devices) != 1 {
		return fortinet.Device{}, ""
	}
	vdoms := policyDeviceScopes(devices[0], strings.TrimSpace(scope.VDOM))
	if len(vdoms) != 1 {
		return devices[0], ""
	}
	return devices[0], vdoms[0].VDOMs[0]
}

func investigationDestinations(input InvestigateInput, route RouteLookupOutput) []string {
	source := net.ParseIP(input.SourceIP)
	addresses := []string{input.DestinationIP, route.IP}
	for _, other := range route.OtherAddresses {
		addresses = append(addresses, other.IP)
	}
	var destinations []string
	for _, address := range addresses {
		if ip := net.ParseIP(address); ip != nil && !ip.IsUnspecified() && (source.To4() == nil) == (ip.To4() == nil) {
			destinations = append(destinations, ip.String())
		}
	}
	return uniqueStrings(destinations)
}

func investigationLogFilter(input InvestigateInput, route RouteLookupOutput) string {
	source := net.ParseIP(input.SourceIP)
	destinations := investigationDestinations(input, route)
	for i, ip := range destinations {
		destinations[i] = "dstip=" + strconv.Quote(ip)
	}
	if len(destinations) == 0 {
		return ""
	}
	destinationFilter := destinations[0]
	if len(destinations) > 1 {
		destinationFilter = "(" + strings.Join(destinations, " OR ") + ")"
	}
	filter := andFilter("srcip="+strconv.Quote(source.String()), destinationFilter)
	if input.DestinationPort > 0 {
		filter = andFilter(filter, "dstport="+strconv.Itoa(input.DestinationPort))
	}
	if input.SourcePort > 0 {
		filter = andFilter(filter, "srcport="+strconv.Itoa(input.SourcePort))
	}
	if proto, ok := protocolToNumber(input.Protocol); ok && proto > 0 {
		filter = andFilter(filter, "proto="+strconv.Itoa(proto))
	}
	return filter
}

// Search filters select candidates. Check the returned rows before attributing
// a traffic event to a hop. Keep the analyzer's original continuation offset.
func (s *Service) investigationSearch(ctx context.Context, input InvestigateInput, route RouteLookupOutput, request fortinet.LogSearchRequest, serial, vd string) (fortinet.LogSearchResult, error) {
	logs, err := s.SearchLogs(ctx, input.LogProfile, request)
	if logs.Records == nil {
		return logs, err
	}
	source := net.ParseIP(input.SourceIP)
	destinations := investigationDestinations(input, route)
	proto, _ := protocolToNumber(input.Protocol)
	rows := recordsOf(logs.Records)
	verified := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if !analyzerADOMMatches(row, request.ADOM) {
			continue
		}
		if request.Device != "" {
			name, valid := haLabel(row, "devname")
			vdom, ok := haLabel(row, "vd", "vdom", "vdom_name")
			if !valid || name != request.Device || conflictingAnalyzerIdentity(row, serial) || !ok || vd != "" && vdom != vd {
				continue
			}
		}
		if !source.Equal(net.ParseIP(monitorText(row, "srcip"))) ||
			!slices.Contains(destinations, net.ParseIP(monitorText(row, "dstip")).String()) ||
			input.SourcePort > 0 && valueOrZero(monitorNumber(row, "srcport")) != input.SourcePort ||
			input.DestinationPort > 0 && valueOrZero(monitorNumber(row, "dstport")) != input.DestinationPort ||
			proto > 0 && valueOrZero(monitorNumber(row, "proto")) != proto {
			continue
		}
		verified = append(verified, row)
	}
	if len(verified) != len(rows) || logs.Count != len(verified) {
		logs.Records, logs.Count, logs.Complete = verified, len(verified), false
		logs.LogReceipt = nil
		logs.Warnings = append(logs.Warnings, "Some log rows could not be verified against the search scope and flow. They were omitted. A zero count cannot establish absence.")
	}
	return logs, err
}
