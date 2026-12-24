package service

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

// The supplied order is a hypothesis. Only logged endpoints may seed the
// next search. In particular, never fill a hole using today's session table.
type History struct {
	Mode           string       `json:"mode"`
	LogProfile     string       `json:"log_profile"`
	LogADOM        string       `json:"log_adom"`
	Start          time.Time    `json:"log_start"`
	End            time.Time    `json:"log_end"`
	Original       WireFlow     `json:"original"`
	InspectionType string       `json:"inspection_type"`
	Hops           []historyHop `json:"hops"`
	FirstMissing   string       `json:"first_missing_link,omitempty"`
	Stop           string       `json:"stop"`
	Note           string       `json:"note"`
}

type historyHop struct {
	DeviceScope
	Serial     string         `json:"serial,omitempty"`
	LoggedName string         `json:"devname,omitempty"`
	Before     WireFlow       `json:"before"`
	Traffic    []historyEvent `json:"traffic,omitempty"`
	Inspection []historyEvent `json:"inspection,omitempty"`
	Gaps       []string       `json:"gaps,omitempty"`
}

// These are analyzer log types. An explicit type selects a single search.
var InspectionLogTypes = []string{"webfilter", "attack", "app-ctrl", "dns", "virus", "ssl"}

type historyEvent struct {
	PolicyUUID  string    `json:"policy_uuid,omitempty"`
	PolicyTable string    `json:"policy_type,omitempty"`
	Profile     string    `json:"inspection_profile,omitempty"`
	At          time.Time `json:"at"`
	LogID       string    `json:"logid,omitempty"`
	Session     int       `json:"session_id"`
	Policy      int       `json:"policy_id"`
	Action      string    `json:"action"`
	NAT         string    `json:"trandisp,omitempty"`
	After       *WireFlow `json:"after,omitempty"`
}

func (h *History) gap(hop *historyHop, reason string) {
	hop.Gaps = append(hop.Gaps, reason)
	if h.FirstMissing == "" {
		h.FirstMissing = hop.Device + "/" + hop.VDOM + ": " + reason
	}
}

func exactFlow(f WireFlow) (WireFlow, error) {
	src, e1 := netip.ParseAddr(f.SourceIP)
	dst, e2 := netip.ParseAddr(f.DestinationIP)
	if e1 != nil || e2 != nil || src.Zone() != "" || dst.Zone() != "" || src.IsUnspecified() || dst.IsUnspecified() || src.Unmap().Is4() != dst.Unmap().Is4() {
		return f, fmt.Errorf("supply concrete source_ip and destination_ip of the same family")
	}
	if f.SourcePort < 1 || f.SourcePort > 65535 || f.DestinationPort < 1 || f.DestinationPort > 65535 {
		return f, fmt.Errorf("supply both ports in 1..65535")
	}
	f.SourceIP, f.DestinationIP = src.Unmap().String(), dst.Unmap().String()
	switch protocolFilter(f.Protocol) {
	case "6":
		f.Protocol = "tcp"
	case "17":
		f.Protocol = "udp"
	default:
		return f, fmt.Errorf("supply tcp or udp for an exact flow")
	}
	return f, nil
}

func (s *Service) InvestigateHistory(ctx context.Context, in InvestigateInput, scopes []DeviceScope, inspection string) (History, error) {
	flow, err := exactFlow(WireFlow{SourceIP: in.SourceIP, DestinationIP: in.DestinationIP, SourcePort: in.SourcePort, DestinationPort: in.DestinationPort, Protocol: in.Protocol})
	if err != nil {
		return History{}, err
	}
	if in.LogStart.IsZero() || !in.LogStart.Before(in.LogEnd) || strings.TrimSpace(in.LogProfile) == "" || strings.TrimSpace(in.LogADOM) == "" {
		return History{}, fmt.Errorf("historical mode requires log_profile, log_adom and absolute log_start before log_end")
	}
	if in.TraceNAT || in.PerHopLogs || in.IncludeReturnPath || in.SourceInterface != "" || in.URL != "" || in.VRF != nil || in.ICMPType != nil || in.ICMPCode != nil {
		return History{}, fmt.Errorf("omit current routing, session, ICMP and URL options in historical mode")
	}
	if inspection == "" {
		inspection = "webfilter"
	}
	if !slices.Contains(InspectionLogTypes, inspection) {
		return History{}, fmt.Errorf("inspection_type must be one of %s", strings.Join(InspectionLogTypes, ", "))
	}
	first := DeviceScope{Profile: in.Profile, ADOM: in.ADOM, Device: in.Device, VDOM: in.VDOM}
	if len(scopes) == 0 {
		scopes = []DeviceScope{first}
	} else if first != (DeviceScope{}) || len(scopes) > 8 {
		return History{}, fmt.Errorf("use up to eight ordered historical_hops instead of top-level manager scope fields")
	}
	for _, scope := range scopes {
		if strings.TrimSpace(scope.Profile) == "" || strings.TrimSpace(scope.ADOM) == "" || strings.TrimSpace(scope.Device) == "" || strings.TrimSpace(scope.VDOM) == "" {
			return History{}, fmt.Errorf("each historical hop requires profile, adom, device and vdom")
		}
		manager, e := s.managerForScope(scope.Profile, scope.ADOM, scope.Device)
		if e != nil {
			return History{}, e
		}
		if e = s.validateManagerADOM(manager, scope.ADOM); e != nil {
			return History{}, e
		}
	}
	if _, _, err = s.resolveAnalyzerADOMField(in.LogProfile, in.LogADOM, "log_adom"); err != nil {
		return History{}, err
	}
	h := History{Mode: "historical", LogProfile: in.LogProfile, LogADOM: in.LogADOM, Start: in.LogStart, End: in.LogEnd, Original: flow, InspectionType: inspection, Stop: "gap",
		Note: "Hop order is supplied. Events within 60 seconds are candidates. Session IDs are device-local. Current inventory establishes identity only. Delivery is unverified."}
	generation := s.deviceCachePrefix()
	devices, mappingErr := s.analyzerDevices(ctx, in.LogProfile, in.LogADOM)
	var anchor time.Time
	for _, scope := range scopes {
		h.Hops = append(h.Hops, historyHop{DeviceScope: scope, Before: flow})
		hop := &h.Hops[len(h.Hops)-1]
		device, ok := s.scopeDevice(scope.Profile, scope.ADOM, scope.Device)
		if !ok || !slices.Contains(device.VDOMs, scope.VDOM) {
			h.gap(hop, "No unique inventory device with this VDOM.")
			break
		}
		if mappingErr != nil {
			h.gap(hop, "Analyzer mapping: "+mappingErr.Error())
			break
		}
		name, reason := investigationLoggedName(devices, device.Serial)
		if reason != "" {
			h.gap(hop, reason)
			break
		}
		hop.Serial, hop.LoggedName = device.Serial, name
		traffic, gap := s.historyEvents(ctx, h, hop, nil)
		hop.Traffic = traffic
		if gap != "" {
			h.gap(hop, "Traffic: "+gap)
			break
		}
		if len(traffic) != 1 {
			h.gap(hop, "Competing traffic events. Narrow the window before following a translation.")
			h.Stop = "ambiguous"
			break
		}
		event := traffic[0]
		if anchor.IsZero() {
			anchor = event.At
		}
		if event.At.Sub(anchor).Abs() > time.Minute {
			h.gap(hop, "Traffic outside the first event's correlation window.")
			break
		}
		hop.Inspection, gap = s.historyEvents(ctx, h, hop, &event)
		if gap != "" {
			h.gap(hop, "Inspection: "+gap)
		}
		if event.Action == "deny" || event.Action == "block" {
			h.Stop = "observed_deny"
			break
		}
		if event.After == nil {
			h.gap(hop, "Missing or inconsistent action or translation fields. Cannot establish the outgoing tuple.")
			break
		}
		flow = *event.After
		if len(h.Hops) == len(scopes) {
			h.Stop = "end_of_supplied_hops"
		}
	}
	if generation != s.deviceCachePrefix() {
		return History{}, fmt.Errorf("inventory changed during correlation. Repeat with the current device scope")
	}
	return h, nil
}

// Only correlate a complete, readable page from the exact requested source.
func (s *Service) eventPage(ctx context.Context, profile string, req fortinet.LogSearchRequest) ([]map[string]any, string) {
	req.Limit = 25
	result, err := s.SearchLogs(ctx, profile, req)
	if err != nil {
		return nil, err.Error()
	}
	if result.Profile != profile || result.ADOM != req.ADOM || result.Device != req.Device || result.LogType != req.LogType {
		return nil, "Unverified search scope."
	}
	rows := recordsOf(result.Records)
	if !result.Complete || !result.TaskComplete || !result.PageReadable || result.HasMore || result.TimedOut ||
		result.NextAction != nil || result.ErrorDetails != nil || len(rows) != result.Count ||
		len(rows) >= req.Limit || result.TotalCount > len(rows) {
		return nil, "Incomplete or full log page. Narrow the window and check search_fortianalyzer_logs."
	}
	if len(rows) == 0 {
		return nil, "No matching event in this window. Check log receipt and visibility."
	}
	return rows, ""
}

func eventScopeMatches(row map[string]any, adom, name, serial, vd string) bool {
	vdom, valid := haLabel(row, "vd", "vdom", "vdom_name")
	return valid && vdom == vd && monitorText(row, "vd") == vd && analyzerADOMMatches(row, adom) && monitorText(row, "devname") == name && !conflictingAnalyzerIdentity(row, serial)
}

func (s *Service) historyEvents(ctx context.Context, h History, hop *historyHop, parent *historyEvent) ([]historyEvent, string) {
	f := hop.Before
	filter := investigationLogFilter(InvestigateInput{SourceIP: f.SourceIP, DestinationIP: f.DestinationIP, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol}, RouteLookupOutput{})
	filter = andFilter(filter, "vd="+strconv.Quote(hop.VDOM))
	kind := "traffic"
	if parent != nil {
		kind = h.InspectionType
		if parent.Session == 0 {
			return nil, "No usable session ID."
		}
		filter = andFilter(filter, fmt.Sprintf("sessionid=%d AND policyid=%d", parent.Session, parent.Policy))
	}
	rows, pageGap := s.eventPage(ctx, h.LogProfile, fortinet.LogSearchRequest{ADOM: h.LogADOM, Device: hop.LoggedName, LogType: kind, Filter: filter, StartTime: h.Start, EndTime: h.End})
	if pageGap != "" {
		return nil, pageGap
	}
	var events []historyEvent
	gap := ""
	for _, row := range rows {
		at := historyTime(row)
		session, policy := monitorNumber(row, "sessionid"), monitorNumber(row, "policyid")
		action := strings.ToLower(monitorText(row, "action"))
		observed, e := exactFlow(WireFlow{SourceIP: monitorText(row, "srcip"), DestinationIP: monitorText(row, "dstip"), SourcePort: valueOrZero(monitorNumber(row, "srcport")), DestinationPort: valueOrZero(monitorNumber(row, "dstport")), Protocol: fmt.Sprint(row["proto"])})
		if at.IsZero() || at.Before(h.Start) || at.After(h.End) || action == "" || policy == nil || session == nil || e != nil || observed != f ||
			!eventScopeMatches(row, h.LogADOM, hop.LoggedName, hop.Serial, hop.VDOM) ||
			parent == nil && (monitorText(row, "subtype") == "local" || strings.HasPrefix(monitorText(row, "policytype"), "local-") || row["type"] != nil && row["type"] != "traffic") ||
			(parent != nil && (*session != parent.Session || *policy != parent.Policy || at.Sub(parent.At).Abs() > time.Minute)) {
			gap = "Unverified event identity, time, session, policy or endpoints. No propagation from this page."
			continue
		}
		uuid, valid := haLabel(row, "poluuid", "policy_uuid")
		if !valid {
			gap = "Unreadable or conflicting policy UUIDs."
			continue
		}
		event := historyEvent{At: at, Session: *session, Policy: *policy, Action: action, PolicyUUID: uuid, PolicyTable: monitorText(row, "policytype")}
		if parent != nil {
			subtype := monitorText(row, "subtype")
			wrongType := row["type"] == "traffic" || (row["subtype"] != nil && subtype != kind && !(kind == "attack" && subtype == "ips"))
			wrongTable := event.PolicyTable != "" && parent.PolicyTable != "" && event.PolicyTable != parent.PolicyTable
			wrongUUID := event.PolicyUUID != "" && parent.PolicyUUID != "" && !strings.EqualFold(event.PolicyUUID, parent.PolicyUUID)
			if wrongType || wrongTable || wrongUUID {
				gap = "Conflicting inspection log type, policy type or UUID."
				continue
			}
			event.Profile = monitorText(row, "profile")
		}
		event.LogID = monitorText(row, "logid")
		if id := monitorNumber(row, "logid"); event.LogID == "" && id != nil {
			event.LogID = strconv.Itoa(*id)
		}
		if parent == nil {
			event.NAT = monitorText(row, "trandisp")
			event.After = historicalTranslation(row, event, f)
		}
		events = append(events, event)
	}
	return events, gap
}

func valueOrZero(n *int) int {
	if n == nil {
		return 0
	}
	return *n
}

func historyTime(row map[string]any) time.Time {
	if v, ok := row["eventtime"]; ok {
		raw := fmt.Sprint(v)
		n, err := strconv.ParseInt(raw, 10, 64)
		if err == nil {
			switch len(raw) {
			case 10:
				return time.Unix(n, 0).UTC()
			case 13:
				return time.UnixMilli(n).UTC()
			case 16:
				return time.UnixMicro(n).UTC()
			case 19:
				return time.Unix(0, n).UTC()
			}
		}
		return time.Time{}
	}
	at, _ := time.Parse(time.RFC3339Nano, monitorText(row, "time"))
	return at
}

func historicalTranslation(row map[string]any, event historyEvent, f WireFlow) *WireFlow {
	switch event.Action {
	case "accept", "start", "close", "timeout", "client-rst", "server-rst":
	default:
		return nil
	}
	originalV4 := netip.MustParseAddr(f.SourceIP).Is4()
	src, dst := event.NAT == "snat" || event.NAT == "snat+dnat", event.NAT == "dnat" || event.NAT == "snat+dnat"
	if !src && !dst && event.NAT != "noop" {
		return nil
	}
	if src {
		f.SourceIP = monitorText(row, "transip")
		f.SourcePort = valueOrZero(monitorNumber(row, "transport"))
	} else if row["transip"] != nil || row["transport"] != nil {
		return nil
	}
	if dst {
		f.DestinationIP = monitorText(row, "tranip")
		f.DestinationPort = valueOrZero(monitorNumber(row, "tranport"))
	} else if row["tranip"] != nil || row["tranport"] != nil {
		return nil
	}
	after, err := exactFlow(f)
	if err != nil || netip.MustParseAddr(after.SourceIP).Is4() != originalV4 {
		return nil
	}
	return &after
}
