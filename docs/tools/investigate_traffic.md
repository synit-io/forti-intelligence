# `investigate_traffic`

Trace a forwarded connection, check traffic to or from a firewall interface, or reconstruct an incident from scoped logs.

**Evidence and freshness:** Local mode compares exact inventory addresses, scoped device configuration and manager objects with optional local logs. Historical mode correlates incident logs using current identity mappings. Current mode combines inventory, configured routing, policy reads/live lookup, optional URL rating and web-filter configuration, and optional FortiAnalyzer traffic logs.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `mode` | string | No | `current` (default), `local` or `historical`. Historical mode uses incident logs only. |
| `historical_hops` | array | Conditional | Up to eight ordered manager scopes. Supply all four top-level scope fields instead for one hop. |
| `inspection_type` | string | No | Historical inspection log type, `webfilter` (default), `attack` (IPS), `app-ctrl`, `virus`, `dns` or `ssl`. |
| `detail` | string | No | `full` (default) or `compact`; compact removes duplicate first-hop/route-hop copies and raw live payloads while preserving diagnostic evidence. |
| `source_ip` | string | Yes | Source IPv4 or IPv6 address of the flow |
| `destination_ip` | string | Yes | Destination IP address. Current mode also accepts a hostname. |
| `destination_port` | integer | No | Destination port. Omit for ICMP, ICMPv6, GRE or ESP. Otherwise supply it for policy lookup. |
| `protocol` | string | No | tcp, udp, sctp, icmp, icmpv6, gre, esp, any, or an IP protocol number. Omitted or any evaluates TCP and UDP separately in policy lookup. |
| `source_port` | integer | No | Source port for configured routing, service matching and live policy lookup. Omit when unknown or when the flow uses ICMP, ICMPv6, GRE or ESP. |
| `icmp_type` | integer | No | ICMP or ICMPv6 message type, 0–255, when known. |
| `icmp_code` | integer | No | ICMP or ICMPv6 message code, 0–255, when known. |
| `source_interface` | string | No | Ingress interface or zone in current mode. Use an exact interface name for local ingress. |
| `profile` | string | No | FortiManager profile name. In current mode all inventoried profiles are searched when omitted. |
| `adom` | string | No | Limit candidates to one ADOM |
| `device` | string | No | Limit candidates to one managed FortiGate. Required in local mode. |
| `vrf` | integer | No | Select a routing instance across the trace, including zero |
| `trace_nat` | boolean | No | Use exact live sessions to propagate reported translations |
| `include_return_path` | boolean | No | Trace inferred replies and evaluate reverse policy separately |
| `per_hop_logs` | boolean | No | Search each verified hop instead of one source-side search |
| `vdom` | string | No | Limit ownership, routing, policy and web-filter scope to this VDOM |
| `url` | string | No | Optional hostname or URL for current mode (up to 4,096 bytes after trimming). Invalid addresses leave routing evidence available. Local filters use the query. |
| `include_logs` | boolean | No | Also submit a FortiAnalyzer traffic log search for this flow |
| `log_profile` | string | No | Required in historical mode and for local logs. Current log searches default to the configured analyzer. |
| `log_adom` | string | No | Required in historical mode and for local logs. For current log searches, use the FortiAnalyzer ADOM. Omit for the single configured ADOM or root on unrestricted profiles. Required with multiple ADOMs. |
| `log_start` | string | No | Log search start as RFC3339 with an explicit offset. Required in historical mode and for local logs. Current mode defaults to one hour ago. |
| `log_end` | string | No | Log search end as RFC3339 with an explicit offset. Required in historical mode and for local logs. Current mode defaults to now. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "source_ip": "10.1.0.10",
  "destination_ip": "10.30.0.20",
  "destination_port": 443,
  "protocol": "tcp",
  "include_logs": true,
  "log_profile": "example-faz",
  "log_adom": "example-adom",
  "log_start": "2026-10-02T10:00:00Z",
  "log_end": "2026-10-02T10:10:00Z"
}
```

## Behavior and limits

### Investigate local traffic

When a ping, management request or VPN connection targets the firewall itself, select `mode: "local"` with a single inventoried `device` and `vdom`. Use two concrete IP addresses in the same family and one explicit protocol. Include `vrf` when several routing instances share a VDOM. Supply the ingress interface if known. This synthetic example also requests observed local logs.

```json
{
  "mode": "local", "profile": "fmg", "adom": "test-adom-fleet",
  "device": "edge-0000", "vdom": "root", "source_interface": "lan",
  "source_ip": "10.1.0.10", "source_port": 54321,
  "destination_ip": "10.1.0.1", "destination_port": 443, "protocol": "tcp",
  "include_logs": true, "log_profile": "faz", "log_adom": "test-adom-logs",
  "log_start": "2026-09-22T14:00:00Z", "log_end": "2026-09-22T14:02:00Z"
}
```

Omit the five log options for configuration only. For ping, omit both ports and use `icmp` or `icmpv6` with type and code when known. GRE and ESP also omit ports. Other protocols require a destination port and, for logs, the source port. Omit current tracing, return-path, per-hop, URL and historical options. Both detail settings return the same local summary.

| `classification` | What to check |
| --- | --- |
| `local_in` | The destination exactly matches an interface address. Check `allowaccess` for that address, `vip_overlap` for possible destination translation, then `local_in_candidates` in device order. A value of `none_found` covers only the objects and conditions checked. |
| `local_out` | The source matches an interface address. Check the originating service, routing and possible source NAT. The server skips inbound permissions and rules. |
| `ambiguous` | Multiple addresses or both endpoints match. Verify the direction, VDOM and VRF. |
| `no_local_match` | Neither endpoint matches. Use current mode to investigate possible forwarding. Membership in an interface subnet is insufficient. |

For local-in, the server reads scoped interface permissions and up to 100 [local-in rules](https://docs.fortinet.com/document/fortigate/7.4.11/administration-guide/363127/local-in-policy) from `local-in-policy` or `local-in-policy6`. It returns up to 25 candidates and 25 virtual IP (VIP) names. A secondary address needs its own permissions. The server skips disabled rules and checks interface or zone, addresses, services and negation using manager objects. `conditions: "match"` covers the evaluated conditions only. `tentative` flags unresolved conditions. Verify schedule, listener, custom port, installed objects and possible translation separately. An empty list or a permitted service alone gives no access verdict. Administrator accounts and credential resources are excluded.

For logs, supply the explicit analyzer scope and two absolute RFC3339 times. The server needs a unique logged device name and searches for [local traffic](https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/371960/local-in-and-local-out-traffic-matching) with `subtype=local`. It rechecks device, VDOM, direction when reported, endpoints, time, protocol and applicable ports. It excludes conflicting rows. A full or incomplete 25-row page leaves a gap. Check `observed_local.events`, `partial`, `errors` and `read_at`. Missing policy direction or requested VRF or ICMP details leave candidate events. A snapshot change during the reads requires a retry. Narrow the window or use a [scoped search](search_fortianalyzer_logs.md) to verify missing evidence.

### Reconstruct a past incident

Use `mode: "historical"` when you know the original TCP or UDP addresses and ports, analyzer scope and two absolute times with offsets. Get any missing source port from a [scoped traffic search](search_fortianalyzer_logs.md). The hop order is a hypothesis supplied by the operator.

```json
{
  "mode": "historical",
  "source_ip": "10.1.0.10", "source_port": 54321,
  "destination_ip": "10.30.0.20", "destination_port": 443, "protocol": "tcp",
  "log_profile": "example-faz", "log_adom": "test-adom-logs",
  "log_start": "2026-09-22T14:00:00Z", "log_end": "2026-09-22T14:02:00Z",
  "historical_hops": [
    {"profile": "example-fmg", "adom": "test-adom-network", "device": "branch", "vdom": "root"},
    {"profile": "example-fmg", "adom": "test-adom-network", "device": "core", "vdom": "root"}
  ]
}
```

Each hop needs a unique inventory device, listed VDOM, serial and unique analyzer `devname`. The server verifies each returned event against that scope, the absolute window and the incoming tuple. It accepts Unix `eventtime` in seconds, milliseconds, microseconds or nanoseconds, or an RFC3339 `time`. Traffic at subsequent hops must be within 60 seconds of the first event. Inspection events must also match the local session, policy and endpoints within 60 seconds of that hop. Session IDs can differ across devices. The analyzer device list can be cached for five minutes. Verify any identity changes since the incident.

Read `original`, `hops[].before`, `traffic[].after`, `inspection`, `gaps`, `first_missing_link` and `stop`. References include event time, session, policy, action and available log ID, policy UUID, policy type and inspection profile. Explicit local traffic cannot establish a forwarded hop. Compare a specific rule and event with [policy inspection](get_policy_inspection.md). Each search has a 25-row budget. A full, unreadable or conflicting page stops traffic propagation. Multiple traffic records remain alternatives, even if they could be session start and end. Narrow the window or inspect individual records. Missing inspection evidence leaves a gap but does not erase a verified traffic observation.

An explicit `noop` preserves the tuple. Source translation needs `transip` and `transport`. Destination translation needs `tranip` and `tranport`. A deny ends the trace. Unknown dispositions, missing translated ports and unsupported action formats cannot establish an outgoing tuple. No live session, configured route, current policy or DNS lookup supplies historical evidence. Reaching the last supplied hop does not prove delivery.

Omit `trace_nat`, `include_return_path`, `per_hop_logs`, `vrf`, `source_interface`, ICMP and URL options. Logs are automatic. Both detail settings return the same historical summary.

### Current mode

For each hop, compare `route.egress` with the candidate policies. Keep each interface paired with its gateway, family and routing instance. A tentative route or multiple exits can leave the policy `unknown`. Do not treat `uncertain_egress` as a confirmed match. A `local_in` or `local_out` stop skips transit filtering. Use [local mode](#investigate-local-traffic) to check permissions, local rules and possible VIP overlap. See [route endings](resolve_route.md#behavior-and-limits).

In current mode, the server routes to `destination_ip`. It uses the optional [web address](rate_url.md) for a FortiGate category lookup and local filter checks without visiting the site. Rating uses only the host and escaped path. Local filtering keeps the query string. Avoid sensitive values in tool inputs.

Omit `url` when you only have a path, query or fragment. If the address is invalid or too long, the investigation keeps available ownership, routing and policy evidence and reports the rating failure in `errors`. Compact results omit the rejected address from `flow.url`. A valid address stays in the compact flow, including its query string.

`investigate_traffic` accepts a source, destination, protocol and ports, plus optional explicit scope and `url`. Its `hops` array joins route, policy, web-filter, warnings and errors for each traced hop and destination address. In the full view, top-level `policy` and `web_filter` duplicate the first hop's evidence when hops exist; a policy lookup without traced hops remains at top level. With `url`, the server rates once and reuses the category across scoped hop checks. A configured denial skips web filtering on that policy; its confidence and unresolved conditions still apply; an unresolved carrying policy returns candidate profiles with a warning. One hop's failure does not suppress other evidence.

Omitting `detail` or using `full` retains the existing JSON shape. `compact` keeps ordered evidence in `hops`, path endings and alternative destinations in `route`, inventory timestamps/freshness, all policy decisions/matches and live/configured disagreements, warnings/errors, web-filter evidence and optional log task state. It adds `flow`, `evidence_sources`, `coverage`, `omitted` counts and an omission notice. Read the canonical top-level `hops`: compact mode sets the duplicate `route.path.hops` and corresponding `other_addresses` path-hop arrays to null while retaining path endings. When routing has no scoped hop, the fallback top-level policy remains available. Omission counts describe representation, not evidence completeness; raw live lookup payloads can be requested with `detail: full` or focused tools.

Check `evidence_sources` in compact results. FortiAnalyzer appears when a search returns evidence at the top level or on a hop. A task identifier alone does not establish a match. The return path is an inference. Both views include unfinished hop searches and errors in the reverse direction in the [result metrics](../operations.md#diagnose-a-slow-tool-call).

Oversized investigations return `isError: true`, `representation_truncated` and narrowing guidance. Request `detail: compact`, one destination and device/VDOM, or focused tools. The first fallback places retained compact results under `evidence`; smaller fallbacks may retain only flow, coverage, errors and log recovery metadata. Inspect the actual fields and omission notices before drawing conclusions. Any omitted log rows need the same offset with a smaller limit when a callable recovery action is available; otherwise follow the scope/permission recovery hint.

Explicit `profile` and `adom` apply throughout the path. A `scope_boundary` stop leaves downstream routing and filtering unverified.

### Trace a current flow

The three optional checks below require a concrete destination IP. For a hostname, first select the address used by the client. The following example asks about a current TCP connection. Replace the addresses, ports and scope with verified values.

```json
{
  "profile": "example-fmg", "adom": "test-adom-primary",
  "device": "branch", "vdom": "root", "vrf": 0,
  "source_ip": "10.1.0.10", "source_port": 55001,
  "destination_ip": "192.0.2.1", "destination_port": 443, "protocol": "tcp",
  "trace_nat": true, "include_return_path": true, "per_hop_logs": true,
  "log_profile": "example-faz", "log_adom": "test-adom-logs"
}
```

- **Translation.** By default downstream checks use the original addresses and ports. `trace_nat` checks up to 50 current sessions per hop for a unique match on protocol, both addresses and both ports. Use TCP or UDP. An explicit VRF or a nonzero routing instance requires a matching session VRF. Read `hops[].route.flow` for the incoming tuple and `translation.before`, `after`, `source` and `read_at` for reported changes. Destination NAT affects the current route. Source NAT affects subsequent hops. Policy and log searches use the incoming tuple. The top-level route candidates still describe the original query. Check the followed path for translated routing.
- **Uncertainty.** For a changed forward tuple, `translation.reported_fields` lists supplied fields from `snat`, `snat_port`, `dnat` and `dnat_port`. `assumed_unchanged` lists those the session omitted. For example, a reported source address alone does not confirm the outgoing source port. A second compatible row missing a requested field prevents selection. A definite mismatch excludes that row. Failed, ambiguous, truncated or unreadable samples, conflicting VRFs and invalid translations leave the tuple unchanged and add notes. There is then no translation to invert for that hop. Check those notes before relying on downstream results. A current session cannot establish a historical translation. Verify historical flows with incident logs and repeat affected lookups. Configured NAT pools never supply an observed address.
- **Reply.** `include_return_path` starts a separate routing and policy investigation at the last managed egress when the forward trace ends on a connected destination or leaves inventory through one interface. Read `return_path.hops`, errors and path ending. The tool swaps endpoints and ports, maps known echo types and infers inverse translations only on matching devices and tuples. If the reverse trace cannot undo every forward translation, check `return_path.warnings` before drawing conclusions about delivery. The reverse trace stays in the last manager profile and ADOM. An unresolved boundary or ambiguous egress produces a warning. A reverse policy check models a new connection. It cannot prove how an established session handles replies or what happens beyond inventory.
- **Correlation.** `per_hop_logs` replaces the single source search even if `include_logs` is set. Each forward hop needs a unique serial-to-device mapping, unique logged name and VDOM in the selected analyzer scope. An unresolved identity skips that search. Inspect each hop's `logs`, `errors`, filter, completion and recovery action. Searches share one window and request deadline, with a 25-row budget per hop and up to eight hops. Separate searches may observe different snapshots. Both current-mode searches check returned addresses, requested ports and protocol, and any verified device and VDOM scope. Unverifiable rows are omitted from `records` and `count`. Read the warnings and treat `complete: false` as a gap even if the remaining count is zero. Keep the analyzer’s original `next_action`. Verify VRF independently. Use focused searches for hops recorded on other analyzers.

If a result exceeds the size limit, check the per-hop log actions or the shorter `hop_logs` list for a retry at the same offset. When even those details do not fit, repeat a narrower investigation.

Use [routing instance selection](resolve_route.md#routing-instances-and-comparison) when addresses overlap. The same `vrf` selector applies across the trace. Verify changes of routing instance separately.

`source_ip` and `destination_ip` are required. For ICMP, specify `protocol: "icmp"` or `protocol: "icmpv6"` and omit both ports. Set `icmp_type` and `icmp_code` when known. GRE (`gre` or `47`) and ESP (`esp` or `50`) also enable policy lookup without ports. For other protocols, omitting `destination_port` skips the policy step. Provide ingress when known and keep unresolved scopes separate.

`include_logs` adds one traffic search with a 25-row budget, using the analyzer profile, ADOM and time window. The default window is the last hour. The search uses the source IP and the concrete destination IPs evaluated for the source's address family. Known source and destination ports and the numeric IP protocol constrain the filter. An unresolved destination skips the search and reports the gap. The source serial must match `sn`, `serial` or `devid` on exactly one analyzer record. All populated serial identifiers, including `serial_no` when present, must agree. Verify differing cluster and member identities manually. Its `devname` must also be unique across the analyzer ADOM. Only then does the tool filter by that name and add `vd` when the source VDOM is known. A missing serial or a name-only match leaves this single search ADOM-wide. With `per_hop_logs` the server skips the unverified hop and explains the mapping failure. If either scope cannot be verified, warnings identify the broader search and the rows that need scope verification. The result retains partial task state and `next_action`. Check `task_complete` and `page_readable` on each search. A finished task with no readable page leaves an evidence gap. A readable, completed empty first page can attach bounded receipt evidence. Search each downstream hop separately when the tuple may have changed. [Fortinet Log View API examples](https://community.fortinet.com/fortianalyzer-6/technical-tip-api-calls-to-search-logs-from-analytics-database-logview-in-fortianalyzer-188625) · [Flow guide](../use-cases.md)

When checking a website, the investigation passes the carrying rule’s package path, table and ID to [check_web_filter](check_web_filter.md) in that hop’s device and VDOM. Review `coverage`, `policy_candidates` and unresolved dependencies before attributing an inspection block. Keep configured actions, stored package status and observed logs separate.

## Related tools

[`resolve_route`](resolve_route.md), [`lookup_firewall_policy`](lookup_firewall_policy.md), [`get_firewall_sessions`](get_firewall_sessions.md), [`map_analyzer_device`](map_analyzer_device.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
