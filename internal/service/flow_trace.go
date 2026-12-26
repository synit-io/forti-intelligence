package service

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type WireFlow struct {
	SourceIP        string `json:"source_ip"`
	DestinationIP   string `json:"destination_ip"`
	SourcePort      int    `json:"source_port,omitempty"`
	DestinationPort int    `json:"destination_port,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
}

func (f WireFlow) reverse() WireFlow {
	return WireFlow{SourceIP: f.DestinationIP, DestinationIP: f.SourceIP, SourcePort: f.DestinationPort, DestinationPort: f.SourcePort, Protocol: f.Protocol}
}

type Translation struct {
	ReportedFields   []string  `json:"reported_fields,omitempty"`
	AssumedUnchanged []string  `json:"assumed_unchanged,omitempty"`
	Before           WireFlow  `json:"before"`
	After            WireFlow  `json:"after"`
	Source           string    `json:"source"`
	ReadAt           time.Time `json:"read_at"`
}

// Only the locally verified five-tuple qualifies. A configured pool or VIP
// cannot establish the translated endpoint chosen for this connection.
func (s *Service) sessionTranslation(ctx context.Context, scope DeviceScope, f WireFlow, vrf int, requireVRF bool) (*Translation, string) {
	if f.SourcePort == 0 || f.DestinationPort == 0 || (protocolFilter(f.Protocol) != "6" && protocolFilter(f.Protocol) != "17") {
		return nil, "Session NAT needs TCP or UDP and both ports. Translation remains unknown."
	}
	result, err := s.GetFirewallSessions(ctx, SessionQuery{DeviceScope: scope, SourceIP: f.SourceIP, DestinationIP: f.DestinationIP, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol})
	if err != nil {
		return nil, "Session NAT unavailable: " + err.Error()
	}
	sample := result.(map[string]any)
	rows := sample["sessions"].([]map[string]any)
	if len(rows) != 1 || sample["unreadable_rows"] != 0 || sample["indeterminate_rows"] != 0 || sample["limit_reached"] == true {
		return nil, "No unique exact session in a readable, untruncated sample. Translation remains unknown."
	}
	row := rows[0]
	if row["vrf"] != nil || requireVRF {
		if id := monitorNumber(row, "vrf"); id == nil || *id != vrf {
			return nil, "Session VRF is missing or conflicts with the selected routing instance. Translation remains unknown."
		}
	}
	readAt, _ := sample["read_at"].(time.Time)
	tr := &Translation{Before: f, Source: "fortigate_session", ReadAt: readAt}
	after := f
	for _, side := range []struct {
		field string
		ip    *string
		port  *int
	}{{"snat", &after.SourceIP, &after.SourcePort}, {"dnat", &after.DestinationIP, &after.DestinationPort}} {
		for _, key := range []string{side.field, side.field + "_port"} {
			if row[key] == nil {
				tr.AssumedUnchanged = append(tr.AssumedUnchanged, key)
			} else {
				tr.ReportedFields = append(tr.ReportedFields, key)
			}
		}
		if raw := row[side.field]; raw != nil {
			ip, err := netip.ParseAddr(fmt.Sprint(raw))
			if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.Is4() != netip.MustParseAddr(*side.ip).Is4() {
				return nil, "Invalid or cross-family session translation. Original tuple retained."
			}
			*side.ip = ip.String()
		}
		if raw := row[side.field+"_port"]; raw != nil {
			port, err := strconv.Atoi(fmt.Sprint(raw))
			if err != nil || port < 1 || port > 65535 {
				return nil, "Invalid translated session port. Original tuple retained."
			}
			*side.port = port
		}
	}
	if after == f {
		return nil, "The sampled session reports no changed NAT fields. Unreported translations remain unverified."
	}
	tr.After = after
	return tr, "Only reported changes are applied. Unreported fields are assumed unchanged."
}

func (s *Service) correlateHop(ctx context.Context, input InvestigateInput, hop *InvestigateHop) (*fortinet.LogSearchResult, error) {
	h := hop.Route
	if input.VRF != nil {
		hop.Warnings = append(hop.Warnings, "Log correlation matches the device, VDOM and tuple. Verify VRF independently.")
	}
	d, found := s.scopeDevice(h.Profile, h.ADOM, h.Device)
	if !found || d.Serial == "" || h.VDOM == "" {
		return nil, fmt.Errorf("device serial or VDOM unavailable, search skipped")
	}
	adom, _, err := s.resolveAnalyzerADOMField(input.LogProfile, input.LogADOM, "log_adom")
	if err != nil {
		return nil, err
	}
	rows, err := s.analyzerDevices(ctx, input.LogProfile, adom)
	if err != nil {
		return nil, err
	}
	name, reason := investigationLoggedName(rows, d.Serial)
	if name == "" {
		return nil, fmt.Errorf("no unique serial and logged device name, search skipped. %s", reason)
	}
	f := h.Flow
	if f == nil {
		return nil, fmt.Errorf("no concrete hop flow, search skipped")
	}
	input.Protocol = f.Protocol
	input.SourceIP, input.DestinationIP = f.SourceIP, f.DestinationIP
	input.SourcePort, input.DestinationPort = f.SourcePort, f.DestinationPort
	filter := investigationLogFilter(input, RouteLookupOutput{})
	if filter == "" {
		return nil, fmt.Errorf("no concrete hop flow, search skipped")
	}
	request := fortinet.LogSearchRequest{ADOM: adom, Device: name, LogType: "traffic", Filter: andFilter(filter, "vd="+strconv.Quote(h.VDOM)), Limit: 25, StartTime: input.LogStart, EndTime: input.LogEnd}
	logs, err := s.investigationSearch(ctx, input, RouteLookupOutput{}, request, d.Serial, h.VDOM)
	if err != nil && !LogResultUsable(logs) {
		return nil, err
	}
	return &logs, err
}

func (s *Service) investigateReply(ctx context.Context, in InvestigateInput, out *InvestigateOutput) {
	path := out.Route.Path
	if path == nil || len(path.Hops) == 0 || (path.End != "destination_connected" && path.End != "leaves_managed_network") {
		out.Warnings = append(out.Warnings, "Return path skipped because the forward boundary was unresolved.")
		return
	}
	last := path.Hops[len(path.Hops)-1]
	if len(last.EgressInterfaces) != 1 {
		out.Warnings = append(out.Warnings, "Return path skipped because the last egress is ambiguous.")
		return
	}
	f := *last.Flow
	inverse := map[DeviceScope]Translation{}
	for _, h := range path.Hops {
		if tr := h.Translation; tr != nil {
			inverse[DeviceScope{Profile: h.Profile, ADOM: h.ADOM, Device: h.Device, VDOM: h.VDOM}] = Translation{Before: tr.After.reverse(), After: tr.Before.reverse(), Source: "inferred_inverse_session", ReadAt: tr.ReadAt}
		}
	}
	if last.Translation != nil {
		f = last.Translation.After
	}
	r := f.reverse()
	reply := InvestigateInput{SourceIP: r.SourceIP, DestinationIP: r.DestinationIP, SourcePort: r.SourcePort, DestinationPort: r.DestinationPort, Protocol: r.Protocol, Profile: last.Profile, ADOM: last.ADOM, Device: last.Device, VDOM: last.VDOM, SourceInterface: last.EgressInterfaces[0], VRF: in.VRF, inverse: inverse}
	if isICMP(r.Protocol) && in.ICMPType != nil {
		if echo, ok := map[int]int{8: 0, 0: 8, 128: 129, 129: 128}[*in.ICMPType]; ok {
			reply.ICMPType = &echo
			reply.ICMPCode = in.ICMPCode
		}
	}
	reverse, err := s.Investigate(ctx, reply)
	if err != nil {
		out.Errors = append(out.Errors, "return path: "+err.Error())
		return
	}
	reverse.Warnings = append(reverse.Warnings, "Inferred reply starts at the last managed egress. Reverse policy models a new connection, not established session handling.")
	for _, hop := range reverse.Hops {
		h := hop.Route
		if h.Translation != nil {
			delete(inverse, DeviceScope{Profile: h.Profile, ADOM: h.ADOM, Device: h.Device, VDOM: h.VDOM})
		}
	}
	if len(inverse) > 0 {
		reverse.Warnings = append(reverse.Warnings, "The reply path did not undo all forward translations. Delivery to the original source is unverified.")
	}
	out.ReturnPath = &reverse
}
