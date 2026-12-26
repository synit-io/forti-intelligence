package mcpserver

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

type investigateToolInput struct {
	Mode              string                `json:"mode,omitempty" jsonschema:"current (default), local for one firewall interface endpoint, or historical. Local requires device, vdom, two IPs and protocol. Historical requires an exact TCP/UDP tuple, log_profile, log_adom and absolute log_start and log_end."`
	HistoricalHops    []service.DeviceScope `json:"historical_hops,omitempty" jsonschema:"Historical only. Up to eight ordered hops, each with profile, adom, device and vdom. For one hop supply those four top-level fields instead."`
	InspectionType    string                `json:"inspection_type,omitempty" jsonschema:"Historical inspection log type, webfilter (default), attack (IPS), app-ctrl, dns, virus or ssl"`
	VRF               *int                  `json:"vrf,omitempty" jsonschema:"Select a configured routing instance, including zero, across the trace"`
	TraceNAT          bool                  `json:"trace_nat,omitempty" jsonschema:"Check exact live TCP or UDP sessions at each hop and propagate reported translations. Supply both ports and a destination IP."`
	IncludeReturnPath bool                  `json:"include_return_path,omitempty" jsonschema:"Trace inferred reply routing and independent reverse policy from the last managed egress. Requires a destination IP."`
	PerHopLogs        bool                  `json:"per_hop_logs,omitempty" jsonschema:"Replace source-side logging with one search per verified hop. Requires a destination IP. Unverified mappings are skipped."`
	Detail            string                `json:"detail,omitempty" jsonschema:"full (default) retains all existing fields; compact omits duplicate evidence and raw live lookup payloads, preserving scope and uncertainty"`
	SourceIP          string                `json:"source_ip" jsonschema:"Source IPv4 or IPv6 address of the flow"`
	DestinationIP     string                `json:"destination_ip" jsonschema:"Destination IP address. Current mode also accepts a hostname."`
	DestinationPort   int                   `json:"destination_port,omitempty" jsonschema:"Destination port. Omit for ICMP, ICMPv6, GRE and ESP. Otherwise supply it for policy lookup."`
	Protocol          string                `json:"protocol,omitempty" jsonschema:"tcp, udp, sctp, icmp, icmpv6, gre, esp, any, or an IP protocol number. Omitted or any evaluates TCP and UDP separately in policy lookup."`
	ICMPType          *int                  `json:"icmp_type,omitempty" jsonschema:"ICMP or ICMPv6 message type, 0-255, when known"`
	ICMPCode          *int                  `json:"icmp_code,omitempty" jsonschema:"ICMP or ICMPv6 message code, 0-255, when known"`
	SourcePort        int                   `json:"source_port,omitempty" jsonschema:"Source port for configured routing and service matching, and the live policy lookup. Omit only when unknown; source-port constraints then remain tentative."`
	SourceInterface   string                `json:"source_interface,omitempty" jsonschema:"Ingress interface or zone in current mode. Use an exact interface name for local ingress."`
	Profile           string                `json:"profile,omitempty" jsonschema:"FortiManager profile name. In current mode all inventoried profiles are searched when omitted."`
	ADOM              string                `json:"adom,omitempty" jsonschema:"Limit candidates to one ADOM"`
	Device            string                `json:"device,omitempty" jsonschema:"Limit candidates to one managed FortiGate"`
	VDOM              string                `json:"vdom,omitempty" jsonschema:"Limit ownership, routing, policy and web-filter scope to this VDOM"`
	URL               string                `json:"url,omitempty" jsonschema:"Optional hostname or URL for current mode (up to 4,096 bytes after trimming). Invalid addresses leave routing evidence available. Local filters use the query."`
	IncludeLogs       bool                  `json:"include_logs,omitempty" jsonschema:"Also submit a FortiAnalyzer traffic log search for this flow"`
	LogProfile        string                `json:"log_profile,omitempty" jsonschema:"Required in historical mode and for local logs. Current log searches default to the configured analyzer."`
	LogADOM           string                `json:"log_adom,omitempty" jsonschema:"FortiAnalyzer ADOM. Required in historical mode and for local logs. Omit for the single configured ADOM or root on unrestricted profiles. Required with multiple ADOMs."`
	LogStart          string                `json:"log_start,omitempty" jsonschema:"Log search start as RFC3339 with an explicit offset. Required in historical mode and for local logs. Current mode defaults to one hour ago."`
	LogEnd            string                `json:"log_end,omitempty" jsonschema:"Log search end as RFC3339 with an explicit offset. Required in historical mode and for local logs. Current mode defaults to now."`
}

type refreshInput struct{}

type interfacesInput struct {
	IncludeLive bool   `json:"include_live,omitempty" jsonschema:"Also read link state and error/drop counters. Requires vdom. Check live.partial, read_at and reset warnings."`
	Profile     string `json:"profile,omitempty" jsonschema:"FortiManager profile name from the server configuration. The default profile is used when omitted."`
	ADOM        string `json:"adom,omitempty" jsonschema:"ADOM that manages the FortiGate; taken from the inventory when omitted"`
	Device      string `json:"device" jsonschema:"Managed FortiGate name as shown in inventory_status"`
	VDOM        string `json:"vdom,omitempty" jsonschema:"Return only interfaces of this VDOM"`
	Fresh       bool   `json:"fresh,omitempty" jsonschema:"Read FortiManager now instead of the inventory snapshot (for example right after an interface change)"`
	IncludeRaw  bool   `json:"include_raw,omitempty" jsonschema:"Include the raw appliance records (large). Parsed fields already carry the evidence; leave false unless a field is missing."`
}

type settingsInput struct {
	Profile  string `json:"profile,omitempty" jsonschema:"FortiManager profile name from the server configuration. The default profile is used when omitted."`
	ADOM     string `json:"adom,omitempty" jsonschema:"ADOM that manages the FortiGate; taken from the inventory when omitted"`
	Device   string `json:"device" jsonschema:"Managed FortiGate name; the read is proxied live to this device"`
	VDOM     string `json:"vdom,omitempty" jsonschema:"VDOM for the FortiOS request; root when omitted"`
	Resource string `json:"resource" jsonschema:"FortiOS REST path starting with /api/v2/monitor/ or /api/v2/cmdb/, query string allowed, for example /api/v2/monitor/router/ipv4?vdom=root or /api/v2/cmdb/system/interface. Aliases: routing-table, routing-table6, sdwan-health, sessions, interfaces, ha-peer, ha-checksums, ipsec, ssl-vpn, bgp-neighbors, ospf-neighbors, sdwan-sla, license."`
}

type managerReadInput struct {
	Profile  string         `json:"profile,omitempty" jsonschema:"FortiManager profile name from the server configuration. The default profile is used when omitted."`
	Resource string         `json:"resource" jsonschema:"FortiManager JSON-RPC path under /sys, /dvmdb, /pm, /task or /securityconsole, for example /sys/status, /dvmdb/adom/<adom>/device, /task/task/<id>, /pm/config/adom/<adom>/_package/status/<device>/<vdom>. Profiles with an ADOM allowlist accept /sys/status and paths scoped to an allowed ADOM."`
	Data     map[string]any `json:"data,omitempty" jsonschema:"Optional extra JSON-RPC parameters for the get request such as fields, filter, loadsub, option, range"`
}

type policiesInput struct {
	Profile    string `json:"profile,omitempty" jsonschema:"FortiManager profile name from the server configuration. The default profile is used when omitted."`
	ADOM       string `json:"adom,omitempty" jsonschema:"ADOM containing the policy package; taken from the inventory when device is given"`
	Package    string `json:"package,omitempty" jsonschema:"Policy package name or nested path such as folder/package; all packages of the ADOM (or of the device) when omitted"`
	Device     string `json:"device,omitempty" jsonschema:"Limit to packages assigned to this managed FortiGate"`
	IPVersion  string `json:"ip_version,omitempty" jsonschema:"ipv4 (default) or ipv6; FortiOS 6.4+ keeps both in one policy table and each policy is listed for the families it has addresses for"`
	PolicyID   *int   `json:"policy_id,omitempty" jsonschema:"Return only this policy ID (for example one reported by lookup_firewall_policy)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"Maximum policies to return across packages, default 100, at most 1000"`
	Offset     int    `json:"offset,omitempty" jsonschema:"Number of matching policies to skip, for paging"`
	IncludeRaw bool   `json:"include_raw,omitempty" jsonschema:"Include the raw appliance records (large). Parsed fields already carry the evidence; leave false unless a field is missing."`
}

type objectsInput struct {
	Profile               string `json:"profile,omitempty" jsonschema:"FortiManager profile name from the server configuration. The default profile is used when omitted."`
	ADOM                  string `json:"adom,omitempty" jsonschema:"ADOM containing the objects; taken from the inventory when device is given"`
	Device                string `json:"device,omitempty" jsonschema:"A managed FortiGate name, used only to find the ADOM when adom is omitted"`
	ObjectType            string `json:"object_type" jsonschema:"Object path after /obj/, must start with firewall/: firewall/address, firewall/addrgrp, firewall/vip, firewall/service/custom, firewall/service/group, firewall/ippool"`
	Name                  string `json:"name,omitempty" jsonschema:"Read one object by exact name instead of the whole table"`
	Limit                 int    `json:"limit,omitempty" jsonschema:"Maximum objects per page, default 100, at most 1000; FortiManager returns only this page"`
	Offset                int    `json:"offset,omitempty" jsonschema:"Number of objects to skip, for paging"`
	IncludeDynamicMapping bool   `json:"include_dynamic_mapping,omitempty" jsonschema:"Include per-device mappings (dynamic_mapping), which can be large"`
}

type analyzerInput struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiAnalyzer profile name from the server configuration. The default profile is used when omitted."`
}

type logSearchInput struct {
	Profile string `json:"profile,omitempty" jsonschema:"FortiAnalyzer profile name from the server configuration. The default profile is used when omitted."`
	ADOM    string `json:"adom,omitempty" jsonschema:"FortiAnalyzer ADOM (not the FortiManager ADOM). Required unless the profile allows exactly one ADOM, which is then used by default."`
	LogType string `json:"log_type,omitempty" jsonschema:"traffic (default), event, webfilter, app-ctrl, attack (IPS), virus, dns, ssl, emailfilter, dlp, or another Log View log type of the FortiAnalyzer release"`
	Filter  string `json:"filter,omitempty" jsonschema:"FortiAnalyzer Log View filter, for example srcip=10.0.0.5 and dstport=443 and action!=accept. Field names are listed by get_fortianalyzer_data /logview/adom/<adom>/logfields"`
	Start   string `json:"start,omitempty" jsonschema:"Range start as RFC3339 with explicit offset, for example 2026-09-22T14:00:00+02:00; one hour ago when omitted"`
	End     string `json:"end,omitempty" jsonschema:"Range end as RFC3339 with explicit offset; now when omitted"`
	Device  string `json:"device,omitempty" jsonschema:"Logged device name (devname) to filter on; all devices when omitted"`
	Limit   int    `json:"limit,omitempty" jsonschema:"Match budget of the submit; omitted, zero or negative defaults to 25; above 500 clamps to 500. FortiAnalyzer stops collecting once it has this many matches. A later page of the same task exists only when this budget is larger than the page."`
	Offset  int    `json:"offset,omitempty" jsonschema:"Record offset. On a new search this is where collection starts. With task_id it pages inside the budget of the original submit."`
	TaskID  string `json:"task_id,omitempty" jsonschema:"Task ID of a search that has not reached 100%, or of a submit whose limit is larger than one page. A full page that used up the submit limit needs a new search without task_id at the next offset. Keep profile and adom the same."`
}

type analyzerReadInput struct {
	Profile  string         `json:"profile,omitempty" jsonschema:"FortiAnalyzer profile name from the server configuration. The default profile is used when omitted."`
	Resource string         `json:"resource" jsonschema:"FortiAnalyzer JSON-RPC path under /sys, /dvmdb, /task, /logview, /fortiview, /report, /event, /eventmgmt or /incidents, for example /dvmdb/adom/<adom>/device, /logview/adom/<adom>/logfields, /logview/adom/<adom>/logsearch/<task_id>. Profiles with an ADOM allowlist accept /sys/status and paths scoped to an allowed ADOM."`
	Data     map[string]any `json:"data,omitempty" jsonschema:"Optional request parameters such as limit, offset, devtype, logtype, filter, time-range"`
}

// addReadTool registers a read-only tool whose handler errors are logged
// with structured Fortinet details and whose panics are converted into tool
// errors, so one faulty request never takes the server down.
func addReadTool[In any](s *Server, name, title, description string, run func(context.Context, In) (any, error)) {
	if !s.config.ToolEnabled(name) {
		return
	}
	schema, schemaErr := jsonschema.For[In](nil)
	if schemaErr != nil {
		panic(schemaErr)
	}
	constrainToolSchema(name, schema)
	mcp.AddTool(s.mcp, &mcp.Tool{Name: name, Title: title, Description: description, Annotations: readonlyAnnotations(title), InputSchema: schema},
		func(ctx context.Context, req *mcp.CallToolRequest, input In) (response *mcp.CallToolResult, output any, err error) {
			started := time.Now()
			// Admission shares the caller's timeout and is part of total duration.
			toolCtx, timeoutCancel := context.WithTimeout(ctx, s.config.RequestTimeoutDuration())
			defer timeoutCancel()
			admissionErr := s.admit(toolCtx)
			admissionWait := time.Since(started)

			// Every call logs its duration and where the time went (waiting for
			// the serial request lane, on the wire, retries, slowest resource),
			// so a slow or timed-out call can be traced to its cause.
			toolCtx, stats := fortinet.WithRequestStats(toolCtx)
			defer func() {
				outcome := "ok"
				if err != nil || (response != nil && response.IsError) {
					outcome = "error"
				}
				requests := stats.Snapshot()
				elapsed := time.Since(started)
				s.recordTool(name, outcome, elapsed, admissionWait, admissionErr == nil, requests)
				attrs := []any{"tool", name, "outcome", outcome, "duration", elapsed.Round(time.Millisecond), "fortinet_requests", requests.Requests, "audit_id", auditID(ctx),
					"admission_wait", admissionWait.Round(time.Millisecond), "admitted", admissionErr == nil, "lane_wait_failures", requests.LaneFailures}
				if requests.Requests > 0 || requests.LaneFailures > 0 {
					attrs = append(attrs, "lane_wait", requests.LaneWait.Round(time.Millisecond), "wire_time", requests.Wire.Round(time.Millisecond),
						"retries", requests.Retries, "slowest", requests.Slowest.Round(time.Millisecond), "slowest_resource", requests.SlowestResource)
				}
				s.logger.Info("MCP tool completed", attrs...)
			}()
			if admissionErr != nil {
				return s.toolError(ctx, req, name, admissionErr)
			}
			defer s.releaseSlot()
			defer func() {
				if recovered := recover(); recovered != nil {
					s.logger.Error("MCP tool panicked", "tool", name, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()), "audit_id", auditID(ctx))
					response, output = nil, nil
					err = fmt.Errorf("internal error in %s: %v; the server recovered and stays available, retry with a narrower scope and report this to the server administrator", name, recovered)
				}
			}()
			value, runErr := run(toolCtx, input)
			if runErr != nil {
				logs, usable := value.(fortinet.LogSearchResult)
				if name != "search_fortianalyzer_logs" || !usable || !service.LogResultUsable(logs) {
					return s.toolError(ctx, req, name, runErr)
				}
				// Return a constructed error result with a nil Go error: the SDK
				// otherwise replaces it with a plain error and loses task state.
				s.toolError(ctx, req, name, runErr)
				value = logs
			}
			response, output, err = s.encodeResult(name, value)
			if response != nil && runErr != nil {
				response.IsError = true
			}
			if err != nil {
				return s.toolError(ctx, req, name, err)
			}
			return response, output, nil
		})
	s.auditTools[name] = struct{}{}
}

func (s *Server) registerTools() {
	addReadTool(s, "investigate_traffic", "Investigate a traffic flow",
		"Investigate ownership, configured paths and policy across hops/destinations. In current mode, url adds a FortiGate category lookup and local filter checks without visiting the site. Requires source_ip/destination_ip. A destination_port or explicit ICMP, ICMPv6, GRE or ESP enables policy lookup. For ICMP, provide icmp_type and icmp_code when known. Scope profile/adom/device/vdom. Read hops for every supported hop and path.end for the stopping reason. Compact removes duplicates/raw live payloads but retains fallback policy when no hops exist. include_logs searches the known tuple and source-side analyzer identity with a unique serial match and logged name; inspect scope warnings and next_action. Keep ambiguous scopes and DNS alternatives separate. Routing alone proves neither delivery nor policy permission. For one destination IP use trace_nat for current sessions, include_return_path for inferred return-path routing and reverse policy, and per_hop_logs for verified device searches. Check hop notes and errors. Only a unique exact session without unresolved competitors can supply translation. Compare reported_fields with assumed_unchanged. For traffic to or from a firewall choose mode=local, one device and vdom, concrete addresses, protocol and applicable ports. Check interface permissions, local-in candidates, possible VIP overlap and optional scoped local logs. For past incidents choose mode=historical to correlate scoped logs only. Supply historical_hops in order. Check first_missing_link and competing traffic events.",
		func(ctx context.Context, input investigateToolInput) (any, error) {
			start, err := parseTime(input.LogStart)
			if err != nil {
				return nil, err
			}
			end, err := parseTime(input.LogEnd)
			if err != nil {
				return nil, err
			}
			if input.Detail != "" && input.Detail != "full" && input.Detail != "compact" {
				return nil, fmt.Errorf("detail must be full or compact")
			}
			serviceInput := service.InvestigateInput{VRF: input.VRF, TraceNAT: input.TraceNAT, IncludeReturnPath: input.IncludeReturnPath, PerHopLogs: input.PerHopLogs,
				SourceIP: input.SourceIP, DestinationIP: input.DestinationIP, DestinationPort: input.DestinationPort,
				Protocol: input.Protocol, SourcePort: input.SourcePort, SourceInterface: input.SourceInterface,
				ICMPType: input.ICMPType, ICMPCode: input.ICMPCode,
				Profile: input.Profile, ADOM: input.ADOM, Device: input.Device, VDOM: input.VDOM, URL: input.URL,
				IncludeLogs: input.IncludeLogs, LogProfile: input.LogProfile, LogADOM: input.LogADOM,
				LogStart: start, LogEnd: end,
			}
			if input.Mode == "historical" {
				return s.app.InvestigateHistory(ctx, serviceInput, input.HistoricalHops, input.InspectionType)
			}
			if input.Mode == "local" && input.HistoricalHops == nil && input.InspectionType == "" {
				return s.app.InvestigateLocal(ctx, serviceInput)
			}
			if input.Mode != "" && input.Mode != "current" || input.HistoricalHops != nil || input.InspectionType != "" {
				return nil, fmt.Errorf("use mode=historical for historical_hops or inspection_type, otherwise use current or local")
			}
			full, err := s.app.Investigate(ctx, serviceInput)
			if err == nil && input.Detail == "compact" {
				return service.CompactInvestigate(serviceInput, full), nil
			}
			return full, err
		})
	addReadTool(s, "resolve_ip_ownership", "Resolve connected IP ownership",
		"Find connected-network candidates for ip in cached inventory, most-specific first; no appliance calls. Filter profile/adom/device/vdom. Returns scoped interfaces, zones, packages, status, timestamps and freshness/errors. Overlaps stay ambiguous; no match does not prove absence. Establishes neither endpoint ownership, routing, ingress/egress nor policy permission. ready=false with refresh_in_progress: retry shortly. Offline devices retain manager data under unavailable_devices; do not refresh solely for them.",
		func(ctx context.Context, input inventory.OwnershipQuery) (any, error) {
			return s.app.ResolveIPOwnership(ctx, input)
		})
	addReadTool(s, "resolve_route", "Resolve configured routing for a destination",
		"Resolve configured forwarding: ordered policy routes, SD-WAN rules, then connected/static routes by prefix, distance and priority. Supply known source/ingress/protocol/ports; missing conditions stay tentative. With follow=true, inspect every supported hop. Explicit profile and ADOM limit next_hops throughout the path. scope_boundary means the gateway owner is outside scope. Read path.end before last_managed_device. Keep egress pairs together. local_in/local_out need local service or NAT checks. live=true adds active routing-table evidence for an explicit device, VDOM and one destination IP. Select vrf when known. Read live_route status and comparison for scoped prefix and next-hop differences. Check carrying policies, live SD-WAN health, NAT and return-path coverage separately.",
		func(ctx context.Context, input service.RouteLookupInput) (any, error) {
			return s.app.ResolveRoute(ctx, input)
		})
	addReadTool(s, "inventory_status", "FortiGate inventory status",
		"Read scoped background inventory. Filter by profile, adom or exact device. Check totals, assignments_paged and next. Pass next unchanged to inventory_status until absent, even on a page without devices. On restart_required discard earlier pages. ADOM-level read failures mark profiles stale; offline devices in unavailable_devices do not. Check data_error, data_as_of and individual routing table times. Retention requires a matching serial. Interfaces, routes and raw records are opt-in. Use view=exceptions for offline, retained and sync issues plus safe profile details. Only explicitly selected checks read additional package, HA, logging, support, certificate or monitor evidence.",
		func(ctx context.Context, input service.InventoryQuery) (any, error) {
			if input.View == "exceptions" {
				return s.app.InventoryExceptions(ctx, input, s.config.MaxResultBytes)
			}
			return s.app.InventoryStatus(input, s.config.MaxResultBytes)
		})
	addReadTool(s, "refresh_inventory", "Refresh FortiGate inventory",
		"Refresh all FortiManager profiles and clear their object, policy, monitor, live-lookup, web-filter and rating caches; FortiAnalyzer TTLs stay unchanged. Use only for requested current data or known manager changes, not offline devices, timestamps within the refresh interval or loading inventory. Returns the first inventory page. Use its next arguments with inventory_status for further pages. Reuses an overlapping refresh; work continues after the caller stops waiting. Check refresh_in_progress with inventory_status.",
		func(ctx context.Context, _ refreshInput) (any, error) {
			return s.app.RefreshInventory(ctx, s.config.MaxResultBytes)
		})
	addReadTool(s, "get_fortigate_interfaces", "Get FortiGate interfaces",
		"Read one device's interfaces from cached FortiManager inventory, optionally one VDOM: addresses/networks, IPv6, alias/type, status/role, parent and zone. Check data_as_of; fresh=true verifies ADOM membership and reads the manager database now. Omitted adom is inferred from inventory. With include_live and vdom also compare scoped link counters (30s cache).",
		func(ctx context.Context, input interfacesInput) (any, error) {
			if input.IncludeLive {
				return s.app.InterfacesWithLive(ctx, service.DeviceScope{Profile: input.Profile, ADOM: input.ADOM, Device: input.Device, VDOM: input.VDOM}, input.IncludeRaw, input.Fresh)
			}
			return s.app.GetInterfaces(ctx, input.Profile, input.ADOM, input.Device, input.VDOM, input.IncludeRaw, input.Fresh)
		})
	addReadTool(s, "get_fortigate_settings", "Get FortiGate settings",
		"GET a live FortiGate monitor/CMDB resource through FortiManager; requires device and an allowed resource (aliases in field schema). Infer omitted ADOM from inventory. Stable monitors cache 30s; sessions do not. Silent appliances time out before the request deadline. Prefer resolve_route for configured routes and focused session/VPN/HA/routing-neighbor tools for operational evidence.",
		func(ctx context.Context, input settingsInput) (any, error) {
			return s.app.GetFortiManagerSettings(ctx, input.Profile, input.ADOM, input.Device, input.VDOM, input.Resource)
		})
	addReadTool(s, "get_fortimanager_status", "Get FortiManager status",
		"GET FortiManager status, tasks, devices/ADOMs/groups, packages/objects, install status or security-console state. Only /sys, /dvmdb, /pm, /task and /securityconsole paths are allowed; no writes.",
		func(ctx context.Context, input managerReadInput) (any, error) {
			return s.app.GetFortiManagerRead(ctx, input.Profile, input.Resource, input.Data)
		})
	addReadTool(s, "list_firewall_policies", "List firewall policies",
		"List ADOM IPv4/IPv6 policies in package order; filter package, device packages or policy_id. Device can infer ADOM. Preserves package/policy provenance, match conditions, UUID, NAT, pools, logging, inspection references and install-on scope. limit/offset page across selected policies (default 100); inspect total/truncated. Shares lookup_firewall_policy cache.",
		func(ctx context.Context, input policiesInput) (any, error) {
			return s.app.ListPolicies(ctx, service.PolicyListInput{
				Profile: input.Profile, ADOM: input.ADOM, Package: input.Package, Device: input.Device, IPVersion: input.IPVersion,
				PolicyID: input.PolicyID, Limit: input.Limit, Offset: input.Offset, IncludeRaw: input.IncludeRaw,
			})
		})
	addReadTool(s, "list_policy_objects", "List policy objects",
		"Read an ADOM firewall object table or named object, e.g. addresses, groups, VIPs or services. Use list_firewall_policies for policy entries. object_type follows /obj/ and must start firewall/. Appliance-paged limit/offset (default 100); dynamic_mapping is opt-in.",
		func(ctx context.Context, input objectsInput) (any, error) {
			return s.app.ListObjects(ctx, service.ObjectListInput{
				Profile: input.Profile, ADOM: input.ADOM, Device: input.Device, ObjectType: input.ObjectType, Name: input.Name,
				Limit: input.Limit, Offset: input.Offset, IncludeDynamicMappings: input.IncludeDynamicMapping,
			})
		})
	addReadTool(s, "lookup_firewall_policy", "Lookup firewall policy across ADOMs",
		"Find configured first-match flow verdicts. Requires source_ip and destination_ip, plus destination_port except for ICMP, ICMPv6, GRE (47) or ESP (50). For ICMP, provide icmp_type and icmp_code when known. Scope profile/adom/device/vdom and known source port/ingress; omitted scope searches inventory candidates. Evaluate DNS alternatives separately. decisions gives scoped package/destination/protocol verdicts; matches preserves order. Unresolved service, identity, schedule and mapping constraints stay tentative. VIPs use scoped mappings, protocol, port and ingress. uncertain_egress can leave the verdict unknown. Local candidates skip transit lookup. Compare live lookups only for the same scope and protocol (max 4, 10s each). ambiguous_configured_verdict: check installed packages. complete=false: missing matches prove nothing; implicit_deny requires verified package assignment and successful reads, including interfaces, zones and routes.",
		func(ctx context.Context, input service.PolicyLookupInput) (any, error) {
			return s.app.LookupPolicies(ctx, input)
		})
	ratingDescription := "Get the FortiGuard category (id/name/group) via a managed FortiGate through FortiManager. Only the host and escaped path go to the rating service. The server never visits the site or auto-selects a device. Cached 15m: inspect rating.cached/rated_at and attempt_errors for failures. Pass category and url to check_web_filter for filtering decisions."
	if device := s.app.RatingDevice(); device != "" {
		ratingDescription += " Configured rating FortiGate: " + device + "; device is optional. Rating can run during path discovery."
	} else {
		ratingDescription += " No dedicated rating FortiGate: device is required."
	}
	addReadTool(s, "rate_url", "FortiGuard category of a URL",
		ratingDescription,
		func(ctx context.Context, input service.RateURLInput) (any, error) {
			return s.app.RateURL(ctx, input)
		})
	addReadTool(s, "check_web_filter", "Where a web category is blocked or allowed",
		"Evaluate URL and category rules locally against FortiManager configuration. This checks profile applicability without visiting the site or proving live enforcement. Get category via rate_url and include url for static entries and local overrides. Use the carrying device, VDOM, package, table and policy_id. Check policy_candidates for repeated IDs and stored package status per VDOM. Inspect coverage for profiles, URL rules, category actions and policy usage. complete=false can mean pending reads, unresolved dependencies or ambiguity. Missing evidence cannot establish no filtering.",
		func(ctx context.Context, input service.CheckWebFilterInput) (any, error) {
			return s.app.CheckWebFilter(ctx, input)
		})
	addReadTool(s, "fortianalyzer_status", "Get FortiAnalyzer status",
		"Retrieve system status from /sys/status on the selected FortiAnalyzer profile via JSON-RPC. The response may include sensitive appliance details.",
		func(ctx context.Context, input analyzerInput) (any, error) {
			return s.app.FortiAnalyzerStatus(ctx, input.Profile)
		})
	addReadTool(s, "search_fortianalyzer_logs", "Search FortiAnalyzer logs",
		"Search Log View in verified analyzer profile/ADOM, logged devname (map_analyzer_device), filter and absolute time window. Returns scope/time, task/progress, newest-first rows and next_action. Validate callable tool/arguments: poll the SAME partial page, page a task or restart an exhausted budget; separate searches may see different snapshots. Submit limit is a match budget. complete requires task_complete and page_readable. Retry unreadable pages at the same offset. total_count may count scanned logs. Partial failures retain evidence with isError=true; unfinished searches are resumable. Correct unknown task scope/persistent permission errors before retrying. Only readable, completed empty pages at offset 0 can attach bounded receipt evidence.",
		func(ctx context.Context, input logSearchInput) (any, error) {
			start, err := parseTime(input.Start)
			if err != nil {
				return nil, err
			}
			end, err := parseTime(input.End)
			if err != nil {
				return nil, err
			}
			return s.app.SearchLogs(ctx, input.Profile, fortinet.LogSearchRequest{
				ADOM: input.ADOM, LogType: input.LogType, Filter: input.Filter, StartTime: start, EndTime: end,
				Device: input.Device, Limit: input.Limit, Offset: input.Offset, TaskID: input.TaskID,
			})
		})
	addReadTool(s, "get_fortianalyzer_data", "Get FortiAnalyzer data",
		"GET analyzer data under /sys, /dvmdb, /task, /logview, /fortiview, /report, /event, /eventmgmt or /incidents only. Existing logsearch/<task_id> reads return progress/records. Status, device lists, logfields and logstats cache 5m. Prefer map_analyzer_device for logged identity and get_log_receipt for last-received times.",
		func(ctx context.Context, input analyzerReadInput) (any, error) {
			return s.app.FortiAnalyzerRead(ctx, input.Profile, input.Resource, input.Data)
		})
	addReadTool(s, "get_firewall_sessions", "Filtered live firewall sessions",
		"Read an uncached live session sample. Request supported source, destination, port, protocol and policy filters from FortiOS and check all requested fields locally. Count defaults to 50, max 200. Check read_at, inspected, indeterminate_rows, unreadable_rows, limit_reached and appliance_filter_status before relying on a sample. Returns tuples, policy and translation. Duration, expiry, total bytes and directional bytes are independent fields.",
		func(ctx context.Context, input service.SessionQuery) (any, error) {
			return s.app.GetFirewallSessions(ctx, input)
		})
	addReadTool(s, "resolve_address_identity", "Who holds an address now",
		"Match one IPv4 or IPv6 address exactly in live DHCP, ARP, FSSO and firewall-user bindings. Returns selected fields for every matching row, including shared addresses. Check partial, errors and read_at per source. Empty results do not prove past absence. Use resolve_ip_ownership for connected-subnet ownership.",
		func(ctx context.Context, input service.AddressIdentityQuery) (any, error) {
			return s.app.ResolveAddressIdentity(ctx, input)
		})
	addReadTool(s, "compare_configuration_revisions", "Check device revisions before manual comparison",
		"Verify two device revision IDs and available timestamps in one device and VDOM context. Metadata only. Check comparison, errors and next_action for FortiManager Revision Diff. Never exports configurations or establishes rule changes or installation.",
		func(ctx context.Context, input service.RevisionQuery) (any, error) {
			return s.app.CompareConfigurationRevisions(ctx, input)
		})
	addReadTool(s, "get_device_health", "FortiGate health and session capacity",
		"Read selected current CPU, memory, uptime, conserve mode, session and HA evidence. For an HA member supply its serial. Check scope, partial and read_at. Missing limits leave utilization unknown. One sample cannot establish sustained overload or session loss.",
		func(ctx context.Context, input service.HealthQuery) (any, error) {
			return s.app.GetDeviceHealth(ctx, input)
		})
	addReadTool(s, "get_vpn_status", "IPsec and SSL-VPN status",
		"Read one FortiGate's IPsec tunnel status/gateway/bytes and SSL-VPN user/host, duration and separate last_login when available. Monitors cached 30s. With tunnel, omit users and compare phase-2 selectors, reported associations and counters. Add an exact inner TCP/UDP tuple to check routes and policy. Check partial, errors and read_at.",
		func(ctx context.Context, input service.VPNQuery) (any, error) {
			return s.app.VPNStatus(ctx, input)
		})
	addReadTool(s, "get_ha_status", "HA role, peers and checksums",
		"Read device-wide HA peers, checksums and configuration, cached 30s. Check partial, errors and read_at. checksum_sync requires at least two distinct peers with matching checksums for every reported scope. Check checksum_status and checksum_reason for mismatch or unknown coverage. Role, mode and priority are separate.",
		func(ctx context.Context, input service.DeviceScope) (any, error) {
			return s.app.GetHAStatus(ctx, input)
		})
	addReadTool(s, "get_package_install_status", "Package install state of one FortiGate",
		"Read manager-stored package install state (installed/modified/unknown), not running FortiGate checksum. Empty vdom covers inventoried VDOMs, max 48. Shares check_web_filter cache.",
		func(ctx context.Context, input service.DeviceScope) (any, error) {
			return s.app.GetPackageInstallStatus(ctx, input)
		})
	addReadTool(s, "count_fortianalyzer_logs", "Count FortiAnalyzer matches before rows",
		"Run a Log View search plus its count read. Retain the absolute window, page state and warnings without log rows. focus selects all/deny/webfilter/ips. Submit limit is a match budget (default/max 500), so counts may understate matches; total_count may count scanned logs. If count fails, retain search total_count with count_error. Not an exhaustive log answer. Use map_analyzer_device for device.",
		func(ctx context.Context, input service.LogFocusQuery) (any, error) {
			return s.app.CountFortiAnalyzerLogs(ctx, input)
		})
	addReadTool(s, "map_analyzer_device", "Map a FortiGate to its FortiAnalyzer devname",
		"Map an inventoried FortiGate to its analyzer devname. Use verified_devname only when verified is true. Otherwise inspect reason and candidate matches for serial conflicts or duplicate names. analyzer_adom defaults to the profile's sole allowed ADOM, or root for unrestricted profiles. Device list caches 5m.",
		func(ctx context.Context, input service.AnalyzerDeviceQuery) (any, error) {
			return s.app.MapAnalyzerDevice(ctx, input)
		})
	addReadTool(s, "get_nat_for_flow", "Central SNAT, IP pool and VIP for a flow",
		"Find configured central SNAT, pool and VIP candidates by address, reference and destination port. Use one address family. IPv6 checks VIP6 and pool6 only, leaving central SNAT incomplete. Check coverage and errors (up to 1000 objects per table). Confirm with get_firewall_sessions or traffic logs.",
		func(ctx context.Context, input service.NATQuery) (any, error) {
			return s.app.GetNATMapping(ctx, input)
		})
	addReadTool(s, "get_routing_neighbors", "Routing neighbors and learned prefixes",
		"Read BGP/OSPF neighbors and SD-WAN SLA. Filters skip SLA. Supply an exact prefix to compare BGP paths, peer state and installed routes by VRF. Peer filters learned-from, never gateway. Established does not prove selection or advertisement. Check source_status, partial and read_at (30s cache). For a host use resolve_route.",
		func(ctx context.Context, input service.RoutingNeighborQuery) (any, error) {
			return s.app.RoutingNeighbors(ctx, input)
		})
	addReadTool(s, "get_sdwan_status", "Check SD-WAN members, probes and forwarding",
		"Compare configured SD-WAN rules and candidates with link counters, health checks and SLA samples. Filter by member, rule_id or a complete TCP/UDP tuple. Only a unique exact session can show observed egress. Check partial, errors and read_at. Probe health alone cannot establish forwarding.",
		func(ctx context.Context, input service.SDWANQuery) (any, error) {
			return s.app.GetSDWANStatus(ctx, input)
		})
	addReadTool(s, "get_package_history", "Package oid, install state and device revision",
		"Return inventory package oid, stored install status, device conf_status and best-effort revision for one FortiGate. Up to 100 revision IDs and available times only. Failed reads appear in errors. No exec-based install history.",
		func(ctx context.Context, input service.PackageHistoryQuery) (any, error) {
			return s.app.GetPackageHistory(ctx, input)
		})
	addReadTool(s, "get_policy_inspection", "Inspect protection profiles and related events",
		"Read one assigned rule by device, vdom, package, table and policy_id. Resolve individual or grouped application control, IPS, DNS and antivirus actions. Supply incident only to join scoped traffic with one inspection log type. Check partial, errors and observed.link. A configured block action alone cannot explain a connection failure.",
		func(ctx context.Context, input service.PolicyInspectionQuery) (any, error) {
			return s.app.GetPolicyInspection(ctx, input)
		})
	addReadTool(s, "get_policy_usage", "Policy hit counts and where an object is used",
		"Read uncached policy hits, packets, bytes and last-used separately. Check partial, errors and read_at. With name, scan direct ADOM firewall/IPv6/security/proxy fields. object_type selects reference fields and address family. Omit it for all supported fields. Use recursive=true with name and object_type for bounded dependency paths, exclusions, targets and direct/indirect coverage. Zero hits or no references cannot prove safe deletion.",
		func(ctx context.Context, input service.PolicyUsageQuery) (any, error) {
			return s.app.GetPolicyUsage(ctx, input)
		})
	addReadTool(s, "get_ssl_ssh_profile", "SSL/SSH inspection profile",
		"Read an ADOM ssl-ssh profile: inspection mode, HTTPS/SSH settings, untrusted-certificate action, separate anomaly logging and raw object. Determines certificate versus deep inspection per protocol; distinct from policy inspection-mode.",
		func(ctx context.Context, input service.SSLProfileQuery) (any, error) {
			return s.app.GetSSLSSHProfile(ctx, input)
		})
	addReadTool(s, "get_log_receipt", "When a device last sent logs",
		"Read analyzer /logview/adom/<adom>/logstats (5m cache); optionally match device by name/serial/devname. Missing or old receipt may explain empty searches as logging gaps. Completed empty pages at offset 0 can attach up to 10 receipt rows (8 KiB) with read_at and truncation metadata.",
		func(ctx context.Context, input service.LogReceiptQuery) (any, error) {
			return s.app.GetLogReceipt(ctx, input)
		})
}

func parseTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed, nil
	}
	return time.Time{}, &timeParseError{value: value}
}

type timeParseError struct{ value string }

func (e *timeParseError) Error() string {
	return "invalid time " + e.value + "; use RFC3339 with an explicit timezone, for example 2026-09-22T14:05:00+02:00"
}
