package service

// CompactInvestigation retains diagnostic evidence while removing duplicate
// first-hop copies and raw appliance detail. Full remains the default contract.
type CompactInvestigation struct {
	Detail string          `json:"detail"`
	Flow   InvestigateFlow `json:"flow"`
	InvestigateOutput
	EvidenceSources []string              `json:"evidence_sources"`
	Coverage        InvestigationCoverage `json:"coverage"`
	Omitted         map[string]int        `json:"omitted"`
	OmissionNotice  string                `json:"omission_notice"`
}

type InvestigateFlow struct {
	VRF             *int   `json:"vrf,omitempty"`
	SourceIP        string `json:"source_ip"`
	DestinationIP   string `json:"destination_ip"`
	SourcePort      int    `json:"source_port,omitempty"`
	DestinationPort int    `json:"destination_port,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	ICMPType        *int   `json:"icmp_type,omitempty"`
	ICMPCode        *int   `json:"icmp_code,omitempty"`
	SourceInterface string `json:"source_interface,omitempty"`
	Profile         string `json:"profile,omitempty"`
	ADOM            string `json:"adom,omitempty"`
	Device          string `json:"device,omitempty"`
	VDOM            string `json:"vdom,omitempty"`
	URL             string `json:"url,omitempty"`
}

type InvestigationCoverage struct {
	Policy     string `json:"policy"`
	WebFilter  string `json:"web_filter"`
	Logs       string `json:"logs"`
	NAT        string `json:"nat"`
	ReturnPath string `json:"return_path"`
}

// CompactInvestigate is a pure projection: it does not change completeness,
// warning text, scoped alternatives or the full response's backing slices.
func CompactInvestigate(input InvestigateInput, full InvestigateOutput) CompactInvestigation {
	if full.Input != nil {
		input = *full.Input
	}
	out := CompactInvestigation{Detail: "compact", InvestigateOutput: full,
		Flow:            InvestigateFlow{VRF: input.VRF, SourceIP: input.SourceIP, DestinationIP: input.DestinationIP, SourcePort: input.SourcePort, DestinationPort: input.DestinationPort, Protocol: input.Protocol, ICMPType: input.ICMPType, ICMPCode: input.ICMPCode, SourceInterface: input.SourceInterface, Profile: input.Profile, ADOM: input.ADOM, Device: input.Device, VDOM: input.VDOM, URL: input.URL},
		EvidenceSources: []string{"FortiManager inventory and configured routing", "FortiManager configured policy and scoped FortiGate live lookup when available"},
		Coverage:        InvestigationCoverage{Policy: "inspect per-hop complete, errors and warnings", WebFilter: "not requested", Logs: "not requested", NAT: "Upstream NAT is not resolved; downstream lookups use the original tuple.", ReturnPath: "not checked"},
		Omitted:         make(map[string]int), OmissionNotice: "Duplicate first-hop policy/web-filter and route-hop copies, plus raw live-lookup payloads, are omitted. Counts describe representation only, not evidence completeness. Scoped identifiers remain usable with focused tools or detail=full."}
	if input.DestinationPort == 0 && !portlessProtocol(normalizeProtocol(input.Protocol)) {
		out.Coverage.Policy = "skipped: destination_port omitted"
	}
	if input.URL != "" {
		out.Coverage.WebFilter = "inspect per-hop complete, errors and warnings"
		// A rejected address can contain private query data. Keep the error
		// and the rest of the flow, including in overflow summaries.
		if _, err := parseWebTarget(input.URL); err != nil {
			out.Flow.URL = ""
			out.Coverage.WebFilter = "skipped: invalid URL"
		}
	}
	if input.TraceNAT {
		out.Coverage.NAT = "Inspect route.flow, translation and notes for each hop. Session samples may be incomplete."
	}
	if input.inverse != nil {
		out.Coverage.NAT = "Inverse translations inferred from forward session evidence."
	}
	if input.IncludeReturnPath {
		out.Coverage.ReturnPath = "unresolved, inspect warnings and errors"
	}
	if full.ReturnPath != nil {
		reply := CompactInvestigate(InvestigateInput{}, *full.ReturnPath)
		out.ReturnPath = &reply.InvestigateOutput
		out.Coverage.ReturnPath = "inferred, inspect return_path"
		out.EvidenceSources = append(out.EvidenceSources, "Inferred return path from the last managed egress")
	}
	if input.PerHopLogs {
		out.Coverage.Logs = "inspect each hop's logs, errors and next_action"
	} else if input.IncludeLogs {
		out.Coverage.Logs = "not completed; inspect errors"
		if full.Logs != nil {
			out.Coverage.Logs = "inspect logs.complete, task_complete, page_readable, error_details and next_action"
		}
	}
	// A per-hop search has no top-level Logs field. Include its source
	// exactly once, even when only partial task evidence was returned.
	hasLogs := false
	for direction := &full; direction != nil && !hasLogs; direction = direction.ReturnPath {
		hasLogs = direction.Logs != nil
		for _, hop := range direction.Hops {
			hasLogs = hasLogs || hop.Logs != nil
		}
	}
	if hasLogs {
		out.EvidenceSources = append(out.EvidenceSources, "FortiAnalyzer observed logs")
	}
	out.Route = compactRoute(full.Route, out.Omitted)
	out.Hops = append([]InvestigateHop(nil), full.Hops...)
	for i := range out.Hops {
		out.Hops[i].Policy = compactPolicy(out.Hops[i].Policy, out.Omitted)
	}
	// Keep the fallback policy when no traced hop owns it.
	if len(out.Hops) > 0 {
		if full.Policy != nil {
			out.Omitted["duplicate_policy"] = 1
		}
		out.Policy = nil
		if full.WebFilter != nil {
			out.Omitted["duplicate_web_filter"] = 1
		}
		out.WebFilter = nil
	} else {
		out.Policy = compactPolicy(full.Policy, out.Omitted)
	}
	return out
}

func compactRoute(full RouteLookupOutput, omitted map[string]int) RouteLookupOutput {
	out := full
	if full.Path != nil {
		path := *full.Path
		omitted["duplicate_route_hops"] += len(path.Hops)
		path.Hops = nil
		out.Path = &path
	}
	out.OtherAddresses = append([]RouteLookupOutput(nil), full.OtherAddresses...)
	for i := range out.OtherAddresses {
		out.OtherAddresses[i] = compactRoute(out.OtherAddresses[i], omitted)
	}
	return out
}

func compactPolicy(full *PolicyLookupOutput, omitted map[string]int) *PolicyLookupOutput {
	if full == nil {
		return nil
	}
	out := *full
	out.LiveLookups = append([]LivePolicyLookup(nil), full.LiveLookups...)
	for i := range out.LiveLookups {
		if out.LiveLookups[i].Result != nil {
			omitted["live_lookup_raw"]++
			out.LiveLookups[i].Result = nil
		}
	}
	return &out
}
