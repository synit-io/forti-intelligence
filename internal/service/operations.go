package service

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// DeviceScope names one managed FortiGate. adom is taken from the inventory
// when it is omitted and device is known.
type DeviceScope struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiManager profile name. The default profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"ADOM that manages the FortiGate; taken from the inventory when omitted"`
	Device  string `json:"device" jsonschema:"Managed FortiGate name as shown in inventory_status"`
	VDOM    string `json:"vdom,omitempty" jsonschema:"VDOM; root when omitted"`
}

type SessionQuery struct {
	DeviceScope
	SourceIP        string `json:"source_ip,omitempty" jsonschema:"Keep sessions whose source address is this IP"`
	DestinationIP   string `json:"destination_ip,omitempty" jsonschema:"Keep sessions whose destination address is this IP"`
	SourcePort      int    `json:"source_port,omitempty" jsonschema:"Keep sessions whose source port is this value"`
	DestinationPort int    `json:"destination_port,omitempty" jsonschema:"Keep sessions whose destination port is this value"`
	Protocol        string `json:"protocol,omitempty" jsonschema:"tcp, udp, sctp, icmp, icmpv6, gre, esp or an IP protocol number"`
	PolicyID        *int   `json:"policy_id,omitempty" jsonschema:"Keep sessions matched by this firewall policy id"`
	Count           int    `json:"count,omitempty" jsonschema:"How many sessions to ask the FortiGate for before local filtering. Default 50, at most 200. The session table is not cached."`
}

type AddressIdentityQuery struct {
	DeviceScope
	IP string `json:"ip" jsonschema:"IPv4 or IPv6 address to look up in DHCP leases, ARP, FSSO and firewall user tables"`
}

type LogFocusQuery struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiAnalyzer profile. The default profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"FortiAnalyzer ADOM. Required unless the profile allows exactly one ADOM."`
	Device  string `json:"device,omitempty" jsonschema:"Logged device name (devname). Use map_analyzer_device to translate a FortiManager FortiGate name."`
	Filter  string `json:"filter,omitempty" jsonschema:"Extra Log View filter, ANDed with the focus filter"`
	Start   string `json:"start,omitempty" jsonschema:"Range start as RFC3339 with an explicit offset; one hour ago when omitted"`
	End     string `json:"end,omitempty" jsonschema:"Range end as RFC3339 with an explicit offset; now when omitted"`
	Focus   string `json:"focus,omitempty" jsonschema:"all (default), deny (traffic action deny), webfilter, or ips"`
	Limit   int    `json:"limit,omitempty" jsonschema:"Match budget of the count search, default 500, at most 500. The rows are not returned."`
}

type AnalyzerDeviceQuery struct {
	Profile         string `json:"profile,omitempty" jsonschema:"FortiManager profile of the FortiGate"`
	ADOM            string `json:"adom,omitempty" jsonschema:"FortiManager ADOM; taken from the inventory when omitted"`
	Device          string `json:"device" jsonschema:"FortiManager FortiGate name"`
	AnalyzerProfile string `json:"analyzer_profile,omitempty" jsonschema:"FortiAnalyzer profile. The default profile is used when omitted."`
	AnalyzerADOM    string `json:"analyzer_adom,omitempty" jsonschema:"FortiAnalyzer ADOM. Omit for the single configured ADOM or root on unrestricted profiles. Required with multiple ADOMs."`
}

type NATQuery struct {
	DeviceScope
	SourceIP      string `json:"source_ip,omitempty" jsonschema:"Source address of the flow, matched against central SNAT and IP pools when those objects carry an address"`
	DestinationIP string `json:"destination_ip,omitempty" jsonschema:"Destination address, matched against central SNAT destinations and VIP external addresses"`
	Port          int    `json:"port,omitempty" jsonschema:"Destination port, 0 to omit or 1 to 65535 for central SNAT and VIP external ports"`
}

type PolicyUsageQuery struct {
	DeviceScope
	Recursive  bool   `json:"recursive,omitempty" jsonschema:"Follow typed group dependencies across ADOM policies. Requires name and object_type."`
	MaxDepth   int    `json:"max_depth,omitempty" jsonschema:"Recursive group depth, 1 to 12, default 6"`
	Limit      int    `json:"limit,omitempty" jsonschema:"Recursive results per list. Nonpositive or omitted uses 50, capped at 200."`
	PolicyID   *int   `json:"policy_id,omitempty" jsonschema:"Limit hit counts to this policy id"`
	ObjectType string `json:"object_type,omitempty" jsonschema:"With name, select firewall/address, firewall/addrgrp, firewall/address6, firewall/addrgrp6, firewall/service/custom, firewall/service/group, firewall/ssl-ssh-profile, firewall/profile-group, webfilter/profile, application/list, ips/sensor, dnsfilter/profile, antivirus/profile, firewall/vip, firewall/vip6, firewall/ippool or firewall/ippool6. Omit for all supported fields."`
	Name       string `json:"name,omitempty" jsonschema:"Object name to find in the ADOM policy tables"`
}

type SSLProfileQuery struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiManager profile. The default profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"ADOM that stores the profile; taken from the inventory when device is set"`
	Device  string `json:"device,omitempty" jsonschema:"FortiGate name, used only to find the ADOM when adom is omitted"`
	Name    string `json:"name" jsonschema:"ssl-ssh-profile name, as shown on the firewall policy"`
}

type LogReceiptQuery struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiAnalyzer profile. The default profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"FortiAnalyzer ADOM. Omit for the single configured ADOM or root on unrestricted profiles. Required with multiple ADOMs."`
	Device  string `json:"device,omitempty" jsonschema:"Keep the logstats row whose name, serial or devname matches. All rows when omitted."`
}

type PackageHistoryQuery struct {
	DeviceScope
	Package string `json:"package,omitempty" jsonschema:"Policy package name. The device's assigned packages are used when omitted."`
}

// GetFirewallSessions verifies the requested filters against a bounded live sample.
func (s *Service) GetFirewallSessions(ctx context.Context, input SessionQuery) (any, error) {
	if err := validatePolicyID(input.PolicyID); err != nil {
		return nil, err
	}
	if input.SourcePort < 0 || input.SourcePort > 65535 || input.DestinationPort < 0 || input.DestinationPort > 65535 {
		return nil, fmt.Errorf("source_port and destination_port must be between 1 and 65535 when supplied")
	}
	count := input.Count
	if count <= 0 {
		count = 50
	}
	count = min(count, 200)
	protocol := protocolFilter(input.Protocol)
	if protocol != "" {
		if n, err := strconv.Atoi(protocol); err != nil || n < 1 || n > 255 {
			return nil, fmt.Errorf("protocol must identify an IP protocol from 1 to 255")
		}
	}
	filters := url.Values{}
	baseQuery := url.Values{"count": {strconv.Itoa(count)}}
	var family int
	for key, value := range map[string]string{"source": input.SourceIP, "destination": input.DestinationIP} {
		if value == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("%s_ip must be a single IPv4 or IPv6 address", key)
		}
		ip = ip.Unmap()
		if family != 0 && family != ip.BitLen() {
			return nil, fmt.Errorf("source_ip and destination_ip must use the same address family")
		}
		family = ip.BitLen()
		filters.Set(key, ip.String())
		if ip.Is6() {
			baseQuery.Set("ip_version", "ipv6")
		}
	}
	var policyID int
	if input.PolicyID != nil {
		policyID = *input.PolicyID
	}
	for key, value := range map[string]int{"sourceport": input.SourcePort, "destport": input.DestinationPort, "policyid": policyID} {
		if value > 0 {
			filters.Set(key, strconv.Itoa(value))
		}
	}
	if baseQuery.Get("ip_version") == "ipv6" && strings.EqualFold(strings.TrimSpace(input.Protocol), "icmp") {
		protocol = "58"
	}
	if protocol == "58" {
		baseQuery.Set("ip_version", "ipv6")
	}
	switch protocol {
	case "6":
		filters.Set("protocol", "tcp")
	case "17":
		filters.Set("protocol", "udp")
	case "1":
		filters.Set("protocol", "icmp")
	case "2":
		filters.Set("protocol", "igmp")
	}
	portFilter := func(value int) string {
		if value <= 0 {
			return ""
		}
		return strconv.Itoa(value)
	}
	checks := []struct{ filter, field, want string }{
		{"source", "src", input.SourceIP}, {"destination", "dst", input.DestinationIP},
		{"sourceport", "sport", portFilter(input.SourcePort)}, {"destport", "dport", portFilter(input.DestinationPort)},
		{"policyid", "policy_id", portFilter(policyID)}, {"protocol", "proto", protocol},
	}
	query := maps.Clone(baseQuery)
	maps.Copy(query, filters)
	reads, err := s.monitors(input.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	vdom := reads.VDOM
	read := func(params url.Values) (fortinet.ProxyResult, error) {
		resource := canonicalFortiGateResource("/api/v2/monitor/firewall/session?" + params.Encode())
		return s.readProxy(ctx, reads.manager, reads.DeviceScope, resource, reads)
	}
	filterStatus := "not_requested"
	if len(filters) > 0 {
		filterStatus = "unverified"
	}
	proxy, err := read(query)
	if status := fortinet.DescribeError(err).FortiGateStatus; len(filters) > 0 && (status == 400 || status == 422) {
		filterStatus = "rejected"
		proxy, err = read(baseQuery)
	}
	if err != nil {
		return nil, err
	}
	rows, envelope, skipped := monitorRecords(proxy.Data)
	if rows == nil {
		return nil, fmt.Errorf("FortiGate returned no recognizable firewall session rows")
	}
	// The proxy can flatten results and discard pagination metadata.
	if proxy.Raw != nil {
		_, raw, _ := monitorRecords(proxy.Raw)
		envelope.truncated = envelope.truncated || raw.truncated
	}
	inspected := min(count, len(rows))
	unreadable, indeterminate := skipped, 0
	var sessions []map[string]any
	for _, record := range rows[:inspected] {
		row := shortSession(record)
		returnedVDOM := monitorText(record, "vdom", "vf")
		if row["src"] == nil && row["dst"] == nil || returnedVDOM != "" && returnedVDOM != vdom {
			unreadable++
			continue
		}
		// A proven mismatch wins even if a different filter is unreadable.
		state := fullMatch
		for _, check := range checks {
			if check.want == "" {
				continue
			}
			value := row[check.field]
			got := strings.TrimSpace(fmt.Sprint(value))
			switch check.field {
			case "src", "dst":
				if ip, err := netip.ParseAddr(got); err != nil || ip.Zone() != "" {
					state = unresolvedMatch
					continue
				}
				if sessionAddressMatches(got, check.want) {
					continue
				}
			case "proto":
				got = protocolFilter(got)
				if n, err := strconv.Atoi(got); err != nil || n < 1 || n > 255 {
					state = unresolvedMatch
					continue
				}
			default:
				n, err := strconv.Atoi(got)
				if err != nil || n < 0 || check.field != "policy_id" && (n == 0 || n > 65535) {
					state = unresolvedMatch
					continue
				}
				got = strconv.Itoa(n)
			}
			if got != check.want {
				state = noMatch
				if filters.Has(check.filter) && filterStatus == "unverified" {
					filterStatus = "not_fully_applied"
				}
				break
			}
		}
		switch state {
		case unresolvedMatch:
			indeterminate++
		case fullMatch:
			sessions = append(sessions, row)
		}
	}
	if reads.generation != s.deviceCachePrefix() {
		return nil, fmt.Errorf("inventory identity changed during session read")
	}
	return map[string]any{
		"profile": reads.Profile, "adom": reads.ADOM, "device": reads.Device, "vdom": vdom,
		"source": "fortigate", "cached": false, "requested": count, "returned": len(sessions),
		"received": len(rows) + skipped, "inspected": inspected, "sampled": true, "limit_reached": envelope.truncated || len(rows)+skipped >= count,
		"unreadable_rows": unreadable, "indeterminate_rows": indeterminate, "read_at": proxy.ReadAt,
		"appliance_filters": filters, "appliance_filter_status": filterStatus, "filtered_locally": true,
		"note":     "The monitor may ignore a filter or omit sessions. Only inspected rows are checked locally. A short or empty sample does not establish that a session is absent.",
		"sessions": sessions,
	}, nil
}

func sessionAddressMatches(got, want string) bool {
	want = strings.TrimSpace(want)
	a, aErr := netip.ParseAddr(got)
	b, bErr := netip.ParseAddr(want)
	return got == want || aErr == nil && bErr == nil && a.Unmap() == b.Unmap()
}

// ResolveAddressIdentity reads DHCP, ARP, FSSO and firewall-user tables for
// one address. A failed source is reported and the others still run.
func (s *Service) ResolveAddressIdentity(ctx context.Context, input AddressIdentityQuery) (any, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(input.IP))
	if err != nil || ip.Zone() != "" {
		return nil, fmt.Errorf("ip must be a single IPv4 or IPv6 address without a zone or prefix")
	}
	ip = ip.Unmap()
	sources := []struct {
		name, resource     string
		bindings, evidence []string
	}{
		{"dhcp", "/api/v2/monitor/system/dhcp", []string{"ip", "ip_address", "leased_ip", "client_ip"}, []string{"mac", "mac_address", "hostname", "interface", "expiry"}},
		{"arp", "/api/v2/monitor/network/arp", []string{"ip", "ip_address", "ipaddr"}, []string{"mac", "mac_address", "interface", "state"}},
		{"fsso", "/api/v2/monitor/user/fsso", []string{"ip", "ip_address", "user_ip", "srcip"}, []string{"user", "username", "user_name", "domain", "logon_time"}},
		{"firewall_user", "/api/v2/monitor/user/firewall", []string{"ip", "ip_address", "user_ip", "srcip"}, []string{"user", "username", "user_name", "type", "interface", "auth_type"}},
	}
	reads, err := s.monitors(input.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	found := map[string][]map[string]any{}
	for _, source := range sources {
		data := reads.read(ctx, source.name, source.resource)
		if data == nil {
			continue
		}
		var matches []map[string]any
		for _, record := range recordsOf(data) {
			for _, key := range source.bindings {
				bound, err := netip.ParseAddr(monitorText(record, key))
				if err != nil || bound.Zone() != "" || bound.Unmap() != ip {
					continue
				}
				row := map[string]any{"ip": ip.String(), "matched_field": key}
				for _, field := range source.evidence {
					switch value := firstField(record, field).(type) {
					case string, json.Number, float64, int, int64:
						row[field] = value
					}
				}
				matches = append(matches, row)
				break
			}
		}
		found[source.name] = matches
	}
	return reads.result(map[string]any{
		"ip": ip.String(), "matches": found,
		"note": "DHCP, ARP, FSSO and firewall user records reflect the time of each read. An empty source cannot establish past absence. Use resolve_ip_ownership for connected subnets.",
	})
}

// GetVPNStatus reads IPsec tunnels and SSL-VPN sessions and returns a short
// row for each. Both monitor documents are reused for 30 seconds.
func (s *Service) GetVPNStatus(ctx context.Context, input DeviceScope) (any, error) {
	reads, err := s.monitors(input, false)
	if err != nil {
		return nil, err
	}
	return reads.result(map[string]any{
		"ipsec_tunnels": summarizeIPsec(reads.read(ctx, "ipsec", "ipsec")),
		"ssl_vpn":       summarizeSSLVPN(reads.read(ctx, "ssl_vpn", "ssl-vpn")),
		"note":          "Status comes from live FortiGate monitors and may be reused for 30 seconds. Phase 1 configuration is separate.",
	})
}

// GetHAStatus reads HA role, peers and checksums.
func (s *Service) GetHAStatus(ctx context.Context, input DeviceScope) (any, error) {
	reads, err := s.monitors(input, true)
	if err != nil {
		return nil, err
	}
	peers := summarizeHAPeers(reads.read(ctx, "ha_peer", "ha-peer"))
	sums, status, reason := compareHAChecksums(peers, reads.read(ctx, "ha_checksums", "ha-checksums"))
	config := reads.read(ctx, "ha_config", "/api/v2/cmdb/system/ha")
	return reads.result(map[string]any{
		"ha": firstRecord(config), "peers": peers, "checksums": sums, "checksum_sync": status == "match",
		"checksum_status": status, "checksum_reason": reason,
		"note": "Compare the reported members and scopes only. A false checksum_sync can mean unknown coverage or a mismatch.",
	})
}

// GetPackageInstallStatus reads FortiManager's stored install state for one
// device. vdom empty reads every inventoried VDOM, capped at 48.
func (s *Service) GetPackageInstallStatus(ctx context.Context, input DeviceScope) (any, error) {
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, input.Device)
	if err != nil {
		return nil, err
	}
	if err := s.validateManagerADOM(manager, adom); err != nil {
		return nil, err
	}
	reader, ok := manager.(fortinet.PackageStatusReader)
	if !ok {
		return nil, fmt.Errorf("FortiManager profile %q cannot read package install status", manager.Name())
	}
	vdoms := []string{input.VDOM}
	configStatus := ""
	if input.VDOM == "" {
		vdoms = []string{"root"}
		if s.store != nil {
			if matches := s.store.FindDevices(manager.Name(), adom, input.Device); len(matches) == 1 {
				if len(matches[0].VDOMs) > 0 {
					vdoms = append([]string(nil), matches[0].VDOMs...)
				}
				configStatus = matches[0].ConfigStatus
			}
		}
	}
	members := make([]fortinet.PackageMember, 0, len(vdoms))
	for _, vdom := range vdoms {
		if vdom == "" {
			vdom = "root"
		}
		members = append(members, fortinet.PackageMember{Device: input.Device, VDOM: vdom})
	}
	truncated := false
	if len(members) > maxPackageStatusReads {
		truncated = true
		members = members[:maxPackageStatusReads]
	}
	statuses, err := s.packageInstallStatuses(ctx, reader, manager.Name(), adom, members)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"profile": manager.Name(), "adom": adom, "device": input.Device,
		"config_status": configStatus, "truncated": truncated,
		"install_status": statuses,
		"note":           "status is FortiManager's stored package install state (installed, modified, unknown). It is not the FortiGate's running checksum.",
	}, nil
}

func (s *Service) packageInstallStatuses(ctx context.Context, reader fortinet.PackageStatusReader, profile, adom string, members []fortinet.PackageMember) (map[string]fortinet.PackageStatus, error) {
	if s.webFilter == nil {
		s.webFilter = newWebFilterCaches()
	}
	prefix := s.deviceCachePrefix() + profile + "\x00" + adom + "\x00"
	epoch := s.cacheEpoch.Load()
	statuses := make(map[string]fortinet.PackageStatus, len(members))
	missing := make([]fortinet.PackageMember, 0, len(members))
	s.webFilter.mu.Lock()
	for _, member := range members {
		key := member.Device + "/" + member.VDOM
		if entry, cached := s.webFilter.status[prefix+key]; cached && time.Since(entry.created) < webFilterConfigTTL {
			if entry.found {
				statuses[key] = entry.status
			}
			continue
		}
		missing = append(missing, member)
	}
	s.webFilter.mu.Unlock()
	if len(missing) == 0 {
		return statuses, nil
	}
	memberKey := make([]string, len(missing))
	for i, member := range missing {
		memberKey[i] = member.Device + "/" + member.VDOM
	}
	shared, err := s.sharedRead(ctx, "pkgstatus\x00"+prefix+strings.Join(memberKey, ","), func() (any, error) {
		return readPackageStatuses(ctx, reader, adom, missing)
	})
	if err != nil {
		return nil, err
	}
	read, _ := shared.(packageStatusRead)
	now := time.Now()
	s.webFilter.mu.Lock()
	if s.cacheWriteAllowed(epoch) {
		if s.webFilter.status == nil {
			s.webFilter.status = map[string]packageStatusEntry{}
		}
		evictOlderThan(s.webFilter.status, webFilterConfigTTL, func(entry packageStatusEntry) time.Time { return entry.created })
	}
	for _, member := range missing {
		key := member.Device + "/" + member.VDOM
		if failure, failed := read.failures[key]; failed {
			// A failed read says nothing about the installed package, so it
			// is reported and not cached; the next call tries again.
			statuses[key] = fortinet.PackageStatus{Device: member.Device, VDOM: member.VDOM, Status: "unknown", Error: failure.Error()}
			continue
		}
		status, found := read.statuses[key]
		if found {
			statuses[key] = status
		}
		if s.cacheWriteAllowed(epoch) {
			s.webFilter.status[prefix+key] = packageStatusEntry{created: now, status: status, found: found}
		}
	}
	s.webFilter.mu.Unlock()
	return statuses, nil
}

// packageStatusRead separates the stored package states that were read from
// the targets whose read failed, so a failure is never cached as an absent
// package.
type packageStatusRead struct {
	statuses map[string]fortinet.PackageStatus
	failures map[string]error
}

// readPackageStatuses reads the stored installation state of several device
// VDOMs in one batch, using the per-target error report when the Manager
// provides it.
func readPackageStatuses(ctx context.Context, reader fortinet.PackageStatusReader, adom string, members []fortinet.PackageMember) (any, error) {
	if errorReader, ok := reader.(fortinet.PackageStatusErrorReader); ok {
		result, err := errorReader.PackageStatusBatchWithErrors(ctx, adom, members)
		if err != nil {
			return nil, err
		}
		return packageStatusRead{statuses: result.Statuses, failures: result.Errors}, nil
	}
	statuses, err := reader.PackageStatusBatch(ctx, adom, members)
	if err != nil {
		return nil, err
	}
	return packageStatusRead{statuses: statuses}, nil
}

// CountFortiAnalyzerLogs submits a Log View search and then reads its count.
// Rows are not returned. focus selects a deny, web filter, or IPS search.
func (s *Service) CountFortiAnalyzerLogs(ctx context.Context, input LogFocusQuery) (any, error) {
	request := fortinet.LogSearchRequest{ADOM: input.ADOM, Filter: input.Filter, Device: input.Device, Limit: input.Limit}
	var err error
	request.StartTime, err = parseClock(input.Start)
	if err != nil {
		return nil, err
	}
	request.EndTime, err = parseClock(input.End)
	if err != nil {
		return nil, err
	}
	if err := applyLogFocus(&request, input.Focus); err != nil {
		return nil, err
	}
	if request.Limit <= 0 {
		request.Limit = fortinet.MaxLogSearchLimit()
	}
	search, err := s.SearchLogs(ctx, input.Profile, request)
	if err != nil && !logResultUsable(search) {
		return nil, err
	}
	taskID := strings.TrimSpace(fmt.Sprint(search.TaskID))
	if taskID == "" || taskID == "<nil>" {
		return map[string]any{"search": searchWithoutRows(search), "note": "FortiAnalyzer returned no task id, so the count URL was not read."}, nil
	}
	countResource := "/logview/adom/" + url.PathEscape(search.ADOM) + "/logsearch/count/" + url.PathEscape(taskID)
	count, countErr := s.FortiAnalyzerRead(ctx, input.Profile, countResource, nil)
	result := map[string]any{
		"profile": search.Profile, "adom": search.ADOM, "device": search.Device,
		"log_type": search.LogType, "filter": search.Filter, "task_id": search.TaskID,
		"start_time": search.StartTime, "end_time": search.EndTime, "timezone": search.Timezone, "appliance_timezone": search.ApplianceTimezone, "time_range_sent": search.TimeRangeSent,
		"task_complete": search.TaskComplete, "page_readable": search.PageReadable, "next_action": search.NextAction,
		"complete": search.Complete, "timed_out": search.TimedOut, "progress": search.Progress,
		"match_budget": search.Limit, "page_count": search.Count, "total_count": search.TotalCount,
		"hint": search.Hint, "warnings": search.Warnings, "log_receipt": search.LogReceipt,
		"note": "match_budget is the limit sent on submit. FortiAnalyzer stops collecting once it has that many matches, so a count can be lower than the number of matching logs. total_count can count scanned lines. Rows are omitted; call search_fortianalyzer_logs with the same task_id only when the budget is larger than the page you want, otherwise submit a new search.",
	}
	if countErr != nil {
		result["count_error"] = countErr.Error()
	} else {
		result["count"] = count
	}
	if err != nil {
		result["search_error"] = err.Error()
	}
	return result, nil
}

// MapAnalyzerDevice matches an inventoried FortiGate to the FortiAnalyzer
// device name used in log filters.
func (s *Service) MapAnalyzerDevice(ctx context.Context, input AnalyzerDeviceQuery) (any, error) {
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, input.Device)
	if err != nil {
		return nil, err
	}
	var device fortinet.Device
	if s.store != nil {
		matches := s.store.FindDevices(manager.Name(), adom, input.Device)
		if len(matches) == 1 {
			device = matches[0]
		}
	}
	fazADOM, adomSource, err := s.resolveAnalyzerADOMField(input.AnalyzerProfile, input.AnalyzerADOM, "analyzer_adom")
	if err != nil {
		return nil, err
	}
	analyzer, err := s.analyzer(input.AnalyzerProfile)
	if err != nil {
		return nil, err
	}
	rows, err := s.analyzerDevices(ctx, analyzer.Name(), fazADOM)
	if err != nil {
		return nil, err
	}
	matches := analyzerDeviceMatches(rows, device.Serial, device.Hostname, device.Name, input.Device)
	name, reason := investigationLoggedName(rows, device.Serial)
	return map[string]any{
		"profile": manager.Name(), "adom": adom, "analyzer_profile": analyzer.Name(),
		"verified": name != "", "verified_devname": name, "reason": reason,
		"fortimanager_device": input.Device, "serial": device.Serial, "hostname": device.Hostname,
		"analyzer_adom": fazADOM, "analyzer_adom_source": adomSource, "matches": matches,
		"note": "Use verified_devname for log filters only when verified is true. Other matches are candidates.",
	}, nil
}

func (s *Service) analyzerDevices(ctx context.Context, profile, adom string) ([]map[string]any, error) {
	resource := "/dvmdb/adom/" + url.PathEscape(adom) + "/device"
	listed, err := s.FortiAnalyzerRead(ctx, profile, resource, nil)
	if err != nil {
		return nil, err
	}
	if _, meta, skipped := monitorRecords(listed); meta.truncated || skipped > 0 {
		return nil, fmt.Errorf("incomplete FortiAnalyzer device list. Verify the logged device in this ADOM")
	}
	return recordsOf(listed), nil
}

func analyzerADOMMatches(row map[string]any, adom string) bool {
	name, ok := haLabel(row, "adom", "adom_name", "adom-name")
	return ok && (name == "" || name == adom)
}

func conflictingAnalyzerIdentity(row map[string]any, serial string) bool {
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return false
	}
	for _, key := range []string{"sn", "serial", "serial_no", "devid"} {
		if value, ok := fieldValue(row, key); ok {
			id := strings.TrimSpace(fmt.Sprint(value))
			if id != "" && !strings.EqualFold(id, serial) {
				return true
			}
		}
	}
	return false
}

func analyzerDeviceMatches(rows []map[string]any, serial string, aliases ...string) []map[string]any {
	identifiers := append([]string{serial}, aliases...)
	var matches []map[string]any
	for _, record := range rows {
		for _, candidate := range identifiers {
			candidate = strings.TrimSpace(candidate)
			if candidate == "" {
				continue
			}
			if fieldEqualsFold(record, candidate, "sn", "serial", "hostname", "name", "devname", "ip", "device", "devid") {
				matches = append(matches, map[string]any{"matched_on": candidate, "device": record, "identity_conflict": conflictingAnalyzerIdentity(record, serial)})
				break
			}
		}
	}
	return matches
}

// GetRoutingNeighbors reads BGP peers, OSPF neighbors and SD-WAN SLA history.
func (s *Service) GetRoutingNeighbors(ctx context.Context, input DeviceScope) (any, error) {
	reads, err := s.monitors(input, false)
	if err != nil {
		return nil, err
	}
	return reads.result(map[string]any{
		"bgp_neighbors":  summarizeNeighbors(reads.read(ctx, "bgp", "bgp-neighbors"), "neighbor_ip", "router_id", "state", "admin_status"),
		"ospf_neighbors": summarizeNeighbors(reads.read(ctx, "ospf", "ospf-neighbors"), "router_id", "neighbor_ip", "state", "priority"),
		"sdwan_sla":      summarizeSLA(reads.read(ctx, "sdwan_sla", "sdwan-sla")),
		"note":           "BGP, OSPF and SLA samples are live FortiGate monitor reads, reused for 30 seconds. Configured routes stay on resolve_route.",
	})
}

// GetPackageHistory returns the package oid from inventory, the install
// state, and the device config status. A revision list is included when
// FortiManager answers the device revision get.
func (s *Service) GetPackageHistory(ctx context.Context, input PackageHistoryQuery) (any, error) {
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, input.Device)
	if err != nil {
		return nil, err
	}
	target, found := s.scopeDevice(manager.Name(), adom, input.Device)
	var packages []map[string]any
	listed, verified := s.snapshotPackages(manager.Name(), adom)
	verified = verified && found
	if verified {
		for _, pkg := range listed {
			if input.Package != "" && pkg.Name != input.Package {
				continue
			}
			if input.Device != "" && !policyScopeIncludes(pkg.Members, target, input.VDOM) {
				continue
			}
			packages = append(packages, map[string]any{"name": pkg.Name, "oid": pkg.OID, "type": pkg.Type})
		}
	}
	install, installErr := s.GetPackageInstallStatus(ctx, input.DeviceScope)
	deviceFields := []string{"name", "sn", "conf_status", "db_status", "conn_status", "platform_str"}
	deviceRecord, deviceErr := manager.Read(ctx, "/dvmdb/adom/"+escapeSegment(adom)+"/device/"+escapeSegment(input.Device), map[string]any{"fields": deviceFields})
	scope := DeviceScope{Profile: manager.Name(), ADOM: adom, Device: input.Device, VDOM: input.VDOM}
	summary := map[string]any{}
	if deviceErr != nil {
		deviceErr = fmt.Errorf("device state unavailable (%s). Check read permissions", fortinet.DescribeError(deviceErr).Kind)
	} else if rows := recordsOf(deviceRecord); len(rows) != 1 || rows[0]["name"] != input.Device || !scopeLabelsMatch(rows[0], scope, target.Serial) {
		deviceErr = fmt.Errorf("no unique device record matches the requested scope")
	} else {
		for _, key := range deviceFields {
			switch val := rows[0][key].(type) {
			case string, int, float64, bool, json.Number:
				summary[key] = val
			}
		}
	}
	revisions, revisionErr := revisionList(ctx, manager, scope, target.Serial)
	var errors []any
	if !verified {
		errors = append(errors, map[string]any{"source": "package_scope", "error": "Package assignments are unavailable or stale. Check inventory_status before interpreting missing packages."})
	}
	if installErr != nil {
		errors = append(errors, map[string]any{"source": "install_status", "error": installErr.Error()})
	}
	if deviceErr != nil {
		errors = append(errors, map[string]any{"source": "device", "error": deviceErr.Error()})
	}
	if revisionErr != nil {
		errors = append(errors, map[string]any{"source": "revision", "error": revisionErr.Error()})
	}
	return map[string]any{
		"profile": manager.Name(), "adom": adom, "device": input.Device,
		"packages": packages, "package_scope_verified": verified, "install_status": install, "device_record": summary,
		"revisions": revisions, "errors": errors,
		"note": "oid identifies the manager package object. Verify installation state and revision separately. revisions contains only bounded device revision metadata when the GET is supported. Install history timestamps that require an exec call are not requested.",
	}, nil
}

// GetPolicyUsage returns live hit counts and the policy rows that reference
// an object name. where-used walks the ADOM policy tables this server has
// already learned how to read. It does not call FortiManager's where-used exec.
func (s *Service) GetPolicyUsage(ctx context.Context, input PolicyUsageQuery) (any, error) {
	if err := validatePolicyID(input.PolicyID); err != nil {
		return nil, err
	}
	if input.Name != "" && strings.TrimSpace(input.Name) == "" || input.ObjectType != "" && strings.TrimSpace(input.ObjectType) == "" {
		return nil, fmt.Errorf("name and object_type must not be blank when supplied")
	}
	input.Name = strings.TrimSpace(input.Name)
	input.ObjectType = strings.ToLower(strings.TrimSpace(input.ObjectType))
	if input.ObjectType != "" {
		if _, ok := usageFields[input.ObjectType]; !ok {
			return nil, fmt.Errorf("unsupported object_type for direct policy references. See get_policy_usage for supported paths")
		}
		if input.Name == "" {
			return nil, fmt.Errorf("name is required with object_type")
		}
	}
	if input.Recursive {
		if input.Name == "" || input.ObjectType == "" || input.MaxDepth < 0 || input.MaxDepth > 12 {
			return nil, fmt.Errorf("recursive usage requires name, object_type and max_depth 1..12 when supplied")
		}
		if input.MaxDepth == 0 {
			input.MaxDepth = 6
		}
		if input.Limit <= 0 {
			input.Limit = 50
		}
		input.Limit = min(200, input.Limit)
	} else if input.MaxDepth != 0 || input.Limit != 0 {
		return nil, fmt.Errorf("max_depth and limit require recursive=true")
	}
	reads, err := s.monitors(input.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	input.DeviceScope = reads.DeviceScope
	var hits []map[string]any
	for _, record := range recordsOf(reads.read(ctx, "hit_count", "/api/v2/monitor/firewall/policy")) {
		if input.PolicyID != nil && !fieldEquals(record, strconv.Itoa(*input.PolicyID), "policyid", "policy_id") {
			continue
		}
		if input.Recursive && len(hits) >= input.Limit {
			reads.gap("hit_count", "Hit list limit reached. Use policy_id for one counter.")
			break
		}
		hits = append(hits, map[string]any{
			"policy_id":    firstField(record, "policyid", "policy_id"),
			"name":         firstField(record, "name"),
			"hit_count":    firstField(record, "hit_count", "hitcount"),
			"packets":      firstField(record, "packets"),
			"bytes":        firstField(record, "bytes"),
			"last_used":    firstField(record, "last_used"),
			"last_session": firstField(record, "last_session"),
		})
	}
	result := map[string]any{"policy_id": nil, "hit_counts": hits, "name": input.Name, "object_type": input.ObjectType, "recursive": input.Recursive, "where_used_scope": "direct_policy_fields", "where_used_complete": false, "where_used": nil,
		"note": "Hit counts are uncached. where_used_complete covers direct policy fields across ADOM packages only. Address and service fields can also name groups. Group membership and indirect dependencies are not expanded. Check errors before interpreting missing references."}
	if input.PolicyID != nil {
		result["policy_id"] = *input.PolicyID
	}
	if input.Name != "" {
		s.whereUsed(ctx, reads, input, result)
	}
	return reads.result(result)
}

// GetSSLSSHProfile reads one ssl-ssh profile from the ADOM and returns the
// inspection mode and the protocol sections that decide certificate versus
// deep inspection.
func (s *Service) GetSSLSSHProfile(ctx context.Context, input SSLProfileQuery) (any, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	adom, err := s.scopeADOM(input.Profile, input.ADOM, input.Device)
	if err != nil {
		return nil, err
	}
	manager, err := s.managerForScope(input.Profile, adom, input.Device)
	if err != nil {
		return nil, err
	}
	value, err := s.ListObjects(ctx, ObjectListInput{
		Profile: manager.Name(), ADOM: adom, Device: input.Device, ObjectType: "firewall/ssl-ssh-profile", Name: name,
	})
	if err != nil {
		return nil, err
	}
	record := firstRecord(value)
	if record == nil {
		record = map[string]any{}
	}
	return map[string]any{
		"profile": manager.Name(), "adom": adom, "name": name,
		"inspection_mode":   firstField(record, "inspection-mode", "inspection_mode", "ssl-inspection-mode"),
		"https":             firstField(record, "https", "https-status"),
		"ssh":               firstField(record, "ssh", "ssh-status"),
		"smtps":             firstField(record, "smtps"),
		"untrusted_cert":    firstField(record, "untrusted-cert", "untrusted_cert"),
		"ssl_anomalies_log": firstField(record, "ssl-anomalies-log", "ssl_anomalies_log"),
		"profile_object":    record,
		"note":              "This is the ADOM ssl-ssh profile object. The policy field inspection-mode is the policy's own mode; the profile decides certificate inspection versus deep inspection for each protocol.",
	}, nil
}

// GetLogReceipt reads FortiAnalyzer logstats and optionally keeps one device.
func (s *Service) GetLogReceipt(ctx context.Context, input LogReceiptQuery) (any, error) {
	return s.logReceipt(ctx, input, false)
}

// Automatic evidence must leave room for the original query and recovery
// actions, even when several hops share a large logstats response.
func (s *Service) logReceipt(ctx context.Context, input LogReceiptQuery, automatic bool) (any, error) {
	adom, _, err := s.resolveAnalyzerADOMField(input.Profile, input.ADOM, "adom")
	if err != nil {
		return nil, err
	}
	analyzer, err := s.analyzer(input.Profile)
	if err != nil {
		return nil, err
	}
	stats, err := s.analyzerRead(ctx, analyzer.Name(), "/logview/adom/"+url.PathEscape(adom)+"/logstats", nil)
	if err != nil {
		return nil, err
	}
	const maxRows, maxBytes = 10, 8 << 10
	matched, size := 0, 0
	kept := []map[string]any{}
	for _, record := range recordsOf(stats.value) {
		if input.Device != "" {
			matches := fieldEqualsFold(record, input.Device, "devname", "name", "device", "sn", "serial", "devid")
			// Searches use devname. A serial/name collision must not attach
			// another device's statistics to that search.
			if automatic {
				matches = strings.EqualFold(monitorText(record, "devname", "name", "device"), input.Device)
			}
			if !matches {
				continue
			}
		}
		matched++
		if automatic {
			if len(kept) >= maxRows || size >= maxBytes {
				continue
			}
			b, err := json.Marshal(record)
			if err != nil || size+len(b) > maxBytes {
				size = maxBytes
				continue
			}
			size += len(b)
		}
		kept = append(kept, record)
	}
	return map[string]any{
		"profile": analyzer.Name(), "adom": adom, "device": input.Device, "devices": kept,
		"read_at": stats.created, "cache_ttl_seconds": int(analyzerCacheTTL.Seconds()),
		"matched_count": matched, "returned": len(kept), "truncated": matched > len(kept),
		"note": "Receipt time is independent of the incident window. Missing or old rows may indicate a logging gap. Use get_log_receipt for a specific device if truncated.",
	}, nil
}

func (s *Service) snapshotGeneratedAt() time.Time {
	if s == nil || s.store == nil {
		return time.Time{}
	}
	return s.store.Snapshot().GeneratedAt
}

// resolveAnalyzerADOMField names the caller's own field in the error, so an
// investigate request is told to set log_adom rather than analyzer_adom.
func (s *Service) resolveAnalyzerADOMField(profile, requested, field string) (adom, source string, err error) {
	requested = strings.TrimSpace(requested)
	if requested != "" {
		return requested, "request", nil
	}
	analyzer, err := s.analyzer(profile)
	if err != nil {
		return "", "", err
	}
	configured, configErr := s.cfg.Profile(analyzer.Name(), config.ProductFortiAnalyzer)
	if configErr != nil || len(configured.ADOMs) == 0 {
		return "root", "default_root", nil
	}
	if len(configured.ADOMs) == 1 {
		return configured.ADOMs[0], "configured", nil
	}
	return "", "", fmt.Errorf("%s is required; FortiAnalyzer profile %q has several ADOMs (%s)", field, analyzer.Name(), strings.Join(configured.ADOMs, ", "))
}

func parseClock(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid time %s; use RFC3339 with an explicit timezone, for example 2026-09-22T14:05:00+02:00", value)
	}
	return parsed, nil
}

func applyLogFocus(request *fortinet.LogSearchRequest, focus string) error {
	switch strings.ToLower(strings.TrimSpace(focus)) {
	case "", "all":
		return nil
	case "deny":
		if request.LogType == "" {
			request.LogType = "traffic"
		}
		if filter := strings.TrimSpace(request.Filter); filter != "" {
			request.Filter = "(" + filter + ")"
		}
		request.Filter = andFilter(request.Filter, `action="deny"`)
	case "webfilter", "web-filter", "web_filter":
		if request.LogType == "" {
			request.LogType = "webfilter"
		}
	case "ips", "attack":
		if request.LogType == "" {
			request.LogType = "attack"
		}
	default:
		return fmt.Errorf("focus %q is not supported; use all, deny, webfilter, or ips", focus)
	}
	return nil
}

func andFilter(existing, extra string) string {
	existing = strings.TrimSpace(existing)
	if existing == "" {
		return extra
	}
	return existing + " AND " + extra
}

func searchWithoutRows(result fortinet.LogSearchResult) fortinet.LogSearchResult {
	result.Records = nil
	return result
}

type monitorMetadata struct {
	vdom      string
	truncated bool
}

// monitorRecords unwraps proxied FortiOS responses and session details.
func monitorRecords(value any) ([]map[string]any, monitorMetadata, int) {
	switch typed := value.(type) {
	case []any:
		if len(typed) == 1 {
			if item, ok := typed[0].(map[string]any); ok {
				if _, wrapped := fieldValue(item, "response", "results", "details", "sessions", "data", "records"); wrapped {
					return monitorRecords(item)
				}
			}
		}
		rows := recordsOf(typed)
		return rows, monitorMetadata{}, len(typed) - len(rows)
	case []map[string]any:
		rows := make([]map[string]any, len(typed))
		copy(rows, typed)
		return rows, monitorMetadata{}, 0
	case map[string]any:
		for _, key := range []string{"response", "results", "details", "sessions", "data", "records"} {
			if nested, exists := typed[key]; exists {
				rows, metadata, skipped := monitorRecords(nested)
				if metadata.vdom == "" {
					metadata.vdom = monitorText(typed, "vdom")
				}
				metadata.truncated = metadata.truncated || fortinet.MoreRecords(typed)
				return rows, metadata, skipped
			}
		}
		if _, ok := fieldValue(typed, "ip_mask", "prefix", "network", "dst", "destination", "daddr", "dstip", "dst_ip", "src", "source", "saddr", "srcip", "src_ip"); ok {
			return []map[string]any{typed}, monitorMetadata{truncated: fortinet.MoreRecords(typed)}, 0
		}
	}
	return nil, monitorMetadata{}, 0
}

// appendProxyRows adds one row to rows. A FortiManager proxy answer wraps each
// device's FortiOS REST response in a response object (with the target and the
// transport status next to it), so the rows are inside that object; the
// envelope itself is metadata, not a record.
func appendProxyRows(rows []map[string]any, row map[string]any) []map[string]any {
	nested, wrapped := row["response"]
	if !wrapped {
		return append(rows, row)
	}
	return append(rows, envelopeRows(nested)...)
}

// envelopeRows reads the rows out of a proxy response object. The object holds
// the device's REST payload next to transport metadata (http_status, status,
// target), so only its row-bearing values produce records: an answer that
// carries no rows yields none instead of the envelope itself.
func envelopeRows(value any) []map[string]any {
	switch typed := value.(type) {
	case []any, []map[string]any:
		return recordsOf(typed)
	case map[string]any:
		for _, key := range []string{"results", "objects", "records", "sessions", "data"} {
			nested, ok := typed[key]
			if !ok || nested == nil {
				continue
			}
			if rows := recordsOf(nested); len(rows) > 0 {
				return rows
			}
		}
	}
	return nil
}

func recordsOf(value any) []map[string]any {
	switch typed := value.(type) {
	case nil:
		return nil
	case []map[string]any:
		rows := make([]map[string]any, 0, len(typed))
		for _, row := range typed {
			rows = appendProxyRows(rows, row)
		}
		return rows
	case []any:
		rows := make([]map[string]any, 0, len(typed))
		for _, item := range typed {
			if row, ok := item.(map[string]any); ok {
				rows = appendProxyRows(rows, row)
			}
		}
		return rows
	case map[string]any:
		for _, key := range []string{"response", "objects", "results", "records", "sessions", "data"} {
			nested, ok := typed[key]
			if !ok || nested == nil {
				continue
			}
			if key == "response" {
				if rows := envelopeRows(nested); len(rows) > 0 {
					return rows
				}
				continue
			}
			switch nested.(type) {
			case []any, []map[string]any:
				return recordsOf(nested)
			case map[string]any:
				if rows := recordsOf(nested); len(rows) > 0 {
					return rows
				}
			}
		}
		if len(typed) > 0 {
			rows := make([]map[string]any, 0, len(typed))
			allMaps := true
			for name, item := range typed {
				row, ok := item.(map[string]any)
				if !ok {
					allMaps = false
					break
				}
				if _, exists := row["name"]; !exists {
					copied := make(map[string]any, len(row)+1)
					maps.Copy(copied, row)
					copied["name"] = name
					row = copied
				}
				rows = append(rows, row)
			}
			if allMaps {
				sort.Slice(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["name"]) < fmt.Sprint(rows[j]["name"]) })
				return rows
			}
		}
		return []map[string]any{typed}
	default:
		return nil
	}
}

func fieldValue(record map[string]any, keys ...string) (any, bool) {
	if record == nil {
		return nil, false
	}
	for _, key := range keys {
		if value, ok := record[key]; ok && value != nil {
			return value, true
		}
		for have, value := range record {
			if strings.EqualFold(have, key) && value != nil {
				return value, true
			}
		}
	}
	return nil, false
}

func firstField(record map[string]any, keys ...string) any {
	value, ok := fieldValue(record, keys...)
	if !ok {
		return nil
	}
	return value
}

func firstRecord(value any) map[string]any {
	rows := recordsOf(value)
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func fieldEquals(record map[string]any, want string, keys ...string) bool {
	want = strings.TrimSpace(want)
	value, ok := fieldValue(record, keys...)
	return ok && strings.TrimSpace(fmt.Sprint(value)) == want
}

func fieldEqualsFold(record map[string]any, want string, keys ...string) bool {
	want = strings.TrimSpace(want)
	for _, key := range keys {
		if value, ok := fieldValue(record, key); ok && strings.EqualFold(strings.TrimSpace(fmt.Sprint(value)), want) {
			return true
		}
	}
	return false
}

func protocolFilter(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", "any", "all":
		return ""
	case "igmp":
		return "2"
	default:
		if number, ok := protocolToNumber(protocol); ok {
			return strconv.Itoa(number)
		}
		return strings.ToLower(strings.TrimSpace(protocol))
	}
}

func shortSession(record map[string]any) map[string]any {
	row := map[string]any{
		"vrf":            firstField(record, "vrf"),
		"src":            firstField(record, "src", "saddr", "srcip", "src_ip", "source"),
		"dst":            firstField(record, "dst", "daddr", "dstip", "dst_ip", "destination"),
		"sport":          firstField(record, "sport", "srcport", "src_port"),
		"dport":          firstField(record, "dport", "dstport", "dst_port"),
		"proto":          firstField(record, "proto", "protocol"),
		"policy_id":      firstField(record, "policyid", "policy_id", "policy"),
		"snat":           firstField(record, "snat", "snat_ip", "snatip", "snaddr", "srcnat", "naddr"),
		"snat_port":      firstField(record, "snat_port", "snatport", "nport"),
		"dnat":           firstField(record, "dnat", "dnat_ip", "dnatip", "dnaddr"),
		"dnat_port":      firstField(record, "dnat_port", "dnatport"),
		"duration":       firstField(record, "duration"),
		"duration_unit":  firstField(record, "duration_unit"),
		"expiry_unit":    firstField(record, "expiry_unit"),
		"expiry":         firstField(record, "expiry"),
		"bytes":          firstField(record, "bytes"),
		"sent_bytes":     firstField(record, "sentbyte", "sent_bytes"),
		"received_bytes": firstField(record, "rcvdbyte", "received_bytes"),
	}
	if egress := monitorText(record, "dstintf", "out_interface", "egress_interface"); egress != "" {
		row["egress_interface"] = egress
	}
	return row
}

func summarizeIPsec(value any) []map[string]any {
	var rows []map[string]any
	for _, record := range recordsOf(value) {
		rows = append(rows, map[string]any{
			"name":           firstField(record, "name", "p1name", "parent"),
			"remote_gateway": firstField(record, "rgwy", "remote_gateway", "remote-gateway", "gateway"),
			"status":         firstField(record, "status", "state", "connection_status"),
			"incoming_bytes": firstField(record, "incoming_bytes", "in_bytes"),
			"outgoing_bytes": firstField(record, "outgoing_bytes", "out_bytes"),
			"incoming":       firstField(record, "incoming"),
			"outgoing":       firstField(record, "outgoing"),
		})
	}
	return rows
}

func summarizeSSLVPN(value any) []map[string]any {
	var rows []map[string]any
	for _, record := range recordsOf(value) {
		rows = append(rows, map[string]any{
			"user":            firstField(record, "user", "user_name", "username"),
			"remote_host":     firstField(record, "remote_host", "remote", "src"),
			"duration":        firstField(record, "duration"),
			"last_login":      firstField(record, "last_login"),
			"duration_unit":   firstField(record, "duration_unit"),
			"last_login_unit": firstField(record, "last_login_unit"),
		})
	}
	return rows
}

// An absent scope is comparable with another absent scope. Conflicting
// aliases and malformed identifiers cannot establish a shared scope.
func haLabel(row map[string]any, keys ...string) (string, bool) {
	var label string
	for field, raw := range row {
		if !slices.Contains(keys, strings.ToLower(field)) {
			continue
		}
		value, _ := raw.(string)
		value = strings.TrimSpace(value)
		if value == "" || label != "" && label != value {
			return "", false
		}
		label = value
	}
	return label, true
}

func summarizeHAPeers(value any) []map[string]any {
	var rows []map[string]any
	for _, record := range recordsOf(value) {
		serial, _ := haLabel(record, "serial_no", "serial", "sn")
		rows = append(rows, map[string]any{
			"serial":   serial,
			"hostname": firstField(record, "hostname", "name"),
			"role":     firstField(record, "role"),
			"mode":     firstField(record, "mode"),
			"priority": firstField(record, "priority"),
		})
	}
	return rows
}

// A checksum is comparable only within one reported scope and field.
// Never infer membership from row position or arbitrary metadata strings.
func compareHAChecksums(peers []map[string]any, value any) ([]string, string, string) {
	type scope struct{ field, name, vdom string }
	members := make(map[string]map[scope]string)
	var sums []string
	gap := ""
	for _, peer := range peers {
		serial := strings.ToUpper(monitorText(peer, "serial"))
		if serial == "" || members[serial] != nil {
			gap = "Peer identifiers are missing or duplicated."
		}
		members[serial] = make(map[scope]string)
	}
	for _, row := range recordsOf(value) {
		serial, valid := haLabel(row, "serial_no", "serial", "sn")
		name, validScope := haLabel(row, "scope")
		vdom, validVDOM := haLabel(row, "vdom", "vd", "vdom_name")
		member := members[strings.ToUpper(serial)]
		if !validScope || !validVDOM {
			gap = "A checksum scope is ambiguous or unreadable."
		}
		if !valid || serial == "" || member == nil {
			gap = "A checksum cannot be attributed to a known peer."
		}
		found := false
		for _, field := range []string{"checksum", "global_checksum", "all"} {
			raw, exists := fieldValue(row, field)
			if !exists {
				continue
			}
			text, _ := raw.(string)
			text = strings.TrimSpace(text)
			if text == "" {
				gap = "A checksum value is missing or unreadable."
				continue
			}
			sums = append(sums, text)
			found = true
			if member == nil {
				continue
			}
			key := scope{field, name, vdom}
			if _, dup := member[key]; dup {
				gap = "Duplicate checksum for the same peer and scope."
			}
			member[key] = text
		}
		if !found {
			gap = "A checksum row lacks a recognized checksum."
		}
	}
	sort.Strings(sums)
	if len(members) < 2 {
		return sums, "unknown", "At least two distinct peers must be identified."
	}
	if gap != "" {
		return sums, "unknown", gap
	}
	var reference map[scope]string
	mismatch := false
	for _, member := range members {
		if reference == nil {
			reference = member
		}
		if len(member) == 0 || len(member) != len(reference) {
			return sums, "unknown", "Missing peer checksums or unequal scope coverage."
		}
		for key, expected := range reference {
			actual, ok := member[key]
			if !ok {
				return sums, "unknown", "Peers did not report the same checksum scopes."
			}
			if expected != actual {
				mismatch = true
			}
		}
	}
	if mismatch {
		return sums, "mismatch", "Peer checksums differ within a shared scope."
	}
	return sums, "match", "All identified peers report equal checksums for every reported scope."
}

func summarizeNeighbors(value any, fields ...string) []map[string]any {
	var rows []map[string]any
	for _, record := range recordsOf(value) {
		row := map[string]any{}
		for _, field := range fields {
			if got, ok := fieldValue(record, field, strings.ReplaceAll(field, "_", "-")); ok {
				row[field] = got
			}
		}
		if _, ok := row["neighbor_ip"]; !ok {
			if got, ok := fieldValue(record, "neighbor_ip", "neighbor-ip", "ip", "remote_ip"); ok {
				row["neighbor_ip"] = got
			}
		}
		if _, ok := row["state"]; !ok {
			if got, ok := fieldValue(record, "state", "status"); ok {
				row["state"] = got
			}
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}
	return rows
}

func summarizeSLA(value any) []map[string]any {
	var rows []map[string]any
	for _, record := range recordsOf(value) {
		rows = append(rows, map[string]any{
			"interface":   firstField(record, "interface", "name", "link"),
			"latency":     firstField(record, "latency", "latency_avg"),
			"jitter":      firstField(record, "jitter", "jitter_avg"),
			"packet_loss": firstField(record, "packetloss", "packet_loss", "loss"),
			"state":       firstField(record, "state", "status", "sla_targets_met"),
		})
	}
	return rows
}

// Policy fields can name either individual objects or their groups.
var usageFields = map[string][]string{
	"firewall/vip":             {"destination_addresses"},
	"firewall/vip6":            {"destination_addresses6"},
	"firewall/ippool":          {"pools"},
	"firewall/ippool6":         {"pools6"},
	"firewall/address":         {"source_addresses", "destination_addresses"},
	"firewall/addrgrp":         {"source_addresses", "destination_addresses"},
	"firewall/address6":        {"source_addresses6", "destination_addresses6"},
	"firewall/addrgrp6":        {"source_addresses6", "destination_addresses6"},
	"firewall/service/custom":  {"services"},
	"firewall/service/group":   {"services"},
	"firewall/ssl-ssh-profile": {"ssl_ssh_profile"},
	"firewall/profile-group":   {"profile_group"},
	"webfilter/profile":        {"webfilter_profile"},
	"application/list":         {"application_list"},
	"ips/sensor":               {"ips_sensor"},
	"dnsfilter/profile":        {"dnsfilter_profile"},
	"antivirus/profile":        {"av_profile"},
}

func referencesObject(policy fortinet.FirewallPolicy, name, kind, table string) []string {
	var fields []string
	check := func(field string, values ...string) {
		if (kind == "" || slices.Contains(usageFields[kind], field)) && slices.Contains(values, name) {
			fields = append(fields, field)
		}
	}
	check("source_addresses", policy.SourceAddresses...)
	check("destination_addresses", policy.DestinationAddresses...)
	check("source_addresses6", policy.SourceAddresses6...)
	check("destination_addresses6", policy.DestinationAddresses6...)
	check("services", policy.Services...)
	check("ssl_ssh_profile", policy.SSLSSHProfile)
	check("webfilter_profile", policy.WebFilterProfile)
	check("profile_group", policy.ProfileGroup)
	check("application_list", policy.ApplicationList)
	check("ips_sensor", policy.IPSSensor)
	check("dnsfilter_profile", policy.DNSFilterProfile)
	check("av_profile", policy.AVProfile)
	pools, pools6 := policy.Pools, policy.Pools6
	// Manager adapters can supply raw pool references without parsed fields.
	if len(pools) == 0 && table != "policy6" {
		pools = fortinet.ObjectReferences(firstField(policy.Raw, "poolname"))
	}
	if len(pools6) == 0 {
		pools6 = fortinet.ObjectReferences(firstField(policy.Raw, "poolname6"))
		if table == "policy6" {
			pools6 = append(pools6, fortinet.ObjectReferences(firstField(policy.Raw, "poolname"))...)
		}
	}
	check("pools", pools...)
	check("pools6", pools6...)
	return fields
}
