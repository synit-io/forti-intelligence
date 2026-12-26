# Operations, freshness, and diagnostics

Use this reference to diagnose stale, partial, denied, offline or slow reads in Forti Intelligence. See [configuration](configuration.md) for setup and [individual tools](tools/README.md) for tool-specific behavior.

## Deployment acceptance checklist

Use a known test flow and the same environment as the deployed process. Skip HTTP probes for stdio and appliance steps for products you do not use. Check enabled tools only.

| Step | Check and expected result | If the check fails |
| --- | --- | --- |
| 1. Build | Run `./bin/forti-intelligence --version` or pass `--version` to the image. Expect the release version, or `dev` for an unversioned build. | Verify the executable path or deployed image tag and the build's `VERSION`. |
| 2. Configuration | Run [`--check-config`](configuration.md#validate-before-startup) with the intended flags. Expect exit 0, the correct source, profile defaults and ADOMs. | Check path precedence, environment variables, profile names and listener authentication. Fix validation errors before starting. |
| 3. HTTP | Start the service. Use the deployment's normal authentication for `GET /healthz` and `GET /ready`. Expect 200 on both after initialization. Read `inventory_ready`, `refresh_errors` and `stale_profiles` on `/healthz`. | Check the bound address and authentication for connection failures or 401. For persistent 503 inspect refresh errors and manager access. |
| 4. MCP | Connect the client, complete `initialize` and `notifications/initialized`, then request `tools/list`. Expect `serverInfo.name` to be `forti-intelligence`, its version to match step 1 and enabled tools to appear. | Check transport, `server.mcp_path`, client compatibility and `server.tools`. Reconnect after changes. |
| 5. Inventory | Call `inventory_status` for the expected manager profile and ADOM. Confirm the device, snapshot time and successful refresh. | Check ADOM permissions and stale or partial reads. A ready server can still serve retained data. |
| 6. Configuration evidence | Run `resolve_route` for a known destination and `lookup_firewall_policy` for the same flow with explicit profile, ADOM, device, VDOM, protocol and applicable ports. Compare the configured next hop and policy ID with the known configuration. | Check source interface, package assignment, table coverage and refresh time. Separate live discrepancies from configured results. |
| 7. Optional live evidence | If authorized, call `get_fortigate_settings` with `resource: interfaces` on the same target. Expect the known interface in the proxy response. | Check device connectivity and proxy permissions separately from database read access. |
| 8. Analyzer | Check `fortianalyzer_status`. If FortiManager is configured, verify `map_analyzer_device` against the known serial and logged name. Run `search_fortianalyzer_logs` with a known analyzer device name, a short absolute time window around a known event and `limit: 5`. Verify scope, progress and records. | Check analyzer ADOM, timezone, `get_log_receipt` and `next_action`. Empty results alone cannot establish that traffic was absent. |
| 9. Access and audit | Verify a successful tool call in the [audit log](#mcp-audit-records). On a test profile with an ADOM allowlist, request a generic device read for an excluded synthetic ADOM. Expect a tool error, no data and an audit record for the failed call. | If data is returned, stop and check the selected profile and allowlist. For missing records check the configured audit destination and syslog forwarding. |

For a **FortiAnalyzer-only deployment**, skip steps 5–7. A successful `/ready` probe confirms that the first snapshot exists. Verify analyzer access separately in step 8. For log searches and counts, pass the analyzer `adom` unless the profile allows exactly one ADOM. An unrestricted profile also requires an explicit `adom` for these calls.

The automated checks use synthetic appliance responses. Run `go test -race ./cmd/forti-intelligence -run 'TestCLI|TestDeployment'` to exercise the CLI and deployment workflow locally. Run `go test -race ./internal/mcpserver -run TestToolSchemasCarry` to compare published input schemas with the tool pages.

## Shared tool contract

Every tool input field carries a schema description, so an MCP client can see accepted values without consulting this file. Input and scope errors can include accepted alternatives and an operator hint. Data results are sent once as compact JSON text; execution errors can be plain text or retained JSON evidence marked with MCP `isError: true`. Inspect retained evidence and its limitations even when the call reports an error. Inventory, interface and policy-list tools omit raw records unless `include_raw` is set; generic reads, logs and some diagnostic tools return appliance data without that flag. A result larger than `server.max_result_bytes` (default 512 KiB) returns an explicit overflow error. Log and investigation errors preserve bounded scope, coverage and recovery metadata where it fits; omitted records are counted separately from delivered records. Generic reads return narrowing advice. The cap applies to the inner JSON text, not the complete MCP wire response. An overflow may retain compact evidence under `evidence`, a smaller scope/recovery summary, or only narrowing guidance when essential metadata cannot fit. Interpret omissions separately from appliance completion. Tools that act on one FortiGate take the ADOM from the inventory when only `device` is given.

For analyzer scope, use `adom` with log search, count and receipt, `analyzer_adom` with device mapping and `log_adom` with traffic investigation. Manager and analyzer ADOMs may differ. [Device mapping](tools/map_analyzer_device.md) checks the serial and logged name against the full selected analyzer ADOM. Use `verified_devname` only when `verified` is true.

Raw appliance responses preserve the digits of large JSON integers. Recognized credential fields in decoded appliance data are returned as `<redacted>`. Appliance HTTP redirects are refused. Clients that correlate log timestamps or counters should parse the result text with an integer type that can hold those values.

## MCP audit records

Each client action that reaches MCP dispatch produces one JSON line at completion. This includes discovery, tool listing, and tool calls that succeed, fail validation, or return an MCP error. A call to an unknown or disabled tool records the failed `tools/call`. Printable names up to 128 bytes are included with `tool_unregistered: true`. An explicit `refresh_inventory` call produces one record. Scheduled refreshes, appliance retries, HTTP probes, and requests rejected before MCP dispatch fall outside this log.

| Field | Meaning |
| --- | --- |
| `timestamp` | UTC completion time. |
| `audit_id` | Server-generated identifier for this action. Search tool diagnostics for the same ID. |
| `transport` | `http` or `stdio`. |
| `method`, `tool` | MCP method and requested tool name when it passes audit validation. |
| `outcome` | `ok` or `error`. A tool result marked `isError` counts as an error. |
| `duration_ms` | Elapsed action time before audit output, in milliseconds. |

The base record excludes credentials, arguments, results, and error messages. A shared bearer token alone cannot identify an operator.

**Additional fields in syslog.** Use the syslog envelope's `HOSTNAME` to find the MCP service IP. The following fields can appear in the forwarded JSON.

| Field | When it appears |
| --- | --- |
| `system_id` | On HTTP and stdio records when a deployment identifier is configured. |
| `user` | On HTTP records when the configured header contains one nonempty, printable identity of up to 256 bytes. The server omits this field for missing, repeated, comma-separated or invalid values. |

By default, local audit records contain the base fields above. With `server.audit.syslog.suppress_http_stdout: true`, HTTP sends directly to syslog. If the send fails, stderr receives the full JSON payload, including any `user` and `system_id`, and forwarding warnings are limited to one every 30 seconds. Stdio writes the base record to stderr once, including when forwarding fails.

Each record has a one-second budget for syslog, including waiting for the connection. Later records can reconnect after a failure. There is no replay or acknowledgment of collector storage. A process killed during an action may leave no completion record for that action. [Configure syslog forwarding](configuration.md#audit-forwarding) · [Trace a failed MCP call](use-cases.md#example-3-trace-a-failed-mcp-call)

## Inventory freshness and scope

Inventory and its ownership index are built only in the background: the first refresh starts at process start and later ones run every `server.refresh_interval`, each bounded by `server.refresh_timeout`. The MCP transport answers immediately, so stdio clients do not hit their startup timeout. Until the first snapshot is published, `resolve_ip_ownership` and `resolve_route` return `ready: false` with `refresh_in_progress: true`, and inventory-based lookups return a "still loading" error that says to retry shortly. The only other refresh trigger is an explicit `refresh_inventory` call; nothing refreshes because data looks old or a device is offline.

`/ready` returns 503 until a snapshot has devices or a FortiManager profile has completed a successful refresh. A partial refresh or retained snapshot with devices can serve queries. For a FortiAnalyzer-only configuration, the first snapshot is enough. An empty profile list fails at startup. `/healthz` stays at HTTP 200 while serving. Its `inventory_ready` field and the inventory readiness metric use the same readiness rule as `/ready`.

For one firewall, pass `profile`, `adom` and `device` to [`inventory_status`](tools/inventory_status.md#following-a-large-inventory). For a fleet, both inventory tools return the first page. Pass `next` unchanged to `inventory_status` until it is absent. A page can contain only assignments, errors or offline notices. When `assignments_paged` is true, use the separate `assignments` rows. If `restart_required` is true, discard previous pages and use the restart arguments in `next`. Refreshing again can interrupt this traversal.

Pages default to 50 rows per collection, with a maximum of 100. The server reduces the page size to fit `server.max_result_bytes`. For a single oversized device, omit raw data, interfaces and routes and use the dedicated tools for details.

FortiAnalyzer profiles are used by the analyzer tools and are not treated as FortiManager inventory sources. Inventory refresh failures are written to stderr as structured `inventory refresh stage failed` records and remain available in `inventory_status`; direct MCP tool failures are written as `MCP tool failed` records without logging request credentials or arguments.

Interfaces use the device's `global/system/interface` resource; zones use `vdom/<vdom>/system/zone` for each discovered interface VDOM. Configured routing uses the same device database: `vdom/<vdom>/router/static` and `router/policy` (plus `static6`/`policy6` for VDOMs with IPv6 addresses) and `vdom/<vdom>/system/sdwan` with members, zones and rules. These inventory reads use FortiManager alone. For an installed route, `resolve_route` with `live: true` reads the FortiGate routing monitor through the manager proxy and can reuse that device/VDOM result for 30 seconds. Route reads share the interface batching, retries and permission hints; each table keeps its last-known-good data independently, and failures appear as `list_routes` errors. Missing policy-route or SD-WAN tables mean "not configured".

JSON-RPC `get` reads retry eligible transient failures (timeouts, connection errors, HTTP 5xx/429) for up to three total attempts with 300ms/600ms backoff inside the caller's deadline. Task-creating calls such as a FortiAnalyzer search submission retry only after DNS or connection-dial failures establish that the request was not sent. A reset or missing response after sending does not permit automatic resubmission. A `refresh_inventory` request that arrives while a refresh is already running returns that refresh's snapshot instead of repeating the appliance reads.

`server.refresh_interval` controls how often the background refresh runs; it defaults to one hour. `server.refresh_timeout` gives that fan-out its own deadline, separate from the shorter per-request `request_timeout`.

Within this server, each FortiManager and FortiAnalyzer client profile permits at most one in-flight JSON-RPC request at a time, shared by inventory refreshes, tool calls and web filter lookups. Tool requests normally take priority. A queued background request gets priority once it has waited at least two seconds and the lane next opens. The queue cannot interrupt an active request. Each tool call logs `MCP tool completed` with its duration, the appliance requests it made (`fortinet_requests`), lane wait, wire time, retries and the slowest resource. The reason for the single lane: FortiManager answers overlapping requests of one API key or session with spurious `code -11: No permission for the resource` results for random ADOMs. `max_concurrent_calls` bounds inventory work across profiles. Separately, the MCP server runs up to 16 tool calls at once. Time spent waiting for a slot counts toward the request deadline.

ADOMs of one profile are refreshed one after another, never interleaved: FortiManager evaluates ADOM-less device database paths (`/pm/config/device/<dev>/…`) in the ADOM of the preceding request, so interleaving made reads of healthy devices fail at random.

When a device database read is still denied, the client pauses, sends one read scoped to the device's ADOM (`/dvmdb/adom/<adom>/device`), and re-reads the denied items (in one request when several were denied, falling back to single reads), holding the lane from the pause through the re-read so no other request can slip in between; only a denial that survives this is reported.

Other reads denied with `-11` are re-checked once after 500ms; a denial that disappears on the re-check is counted under `transient_permission_denials` in `/healthz` and can indicate credential/session contention; it does not prove another client is using the credential. Give each server process its own API account.

Each interface, zone or route batch carries up to eight reads. The RPC client shares one three-attempt budget between transient failures of the whole request and failures of individual GET items. After a partial answer, only failed transient items are retried. A persistent HTTP 503 or 429 therefore makes three attempts at that read. A failed zone read preserves the interfaces already retrieved. Inventory still retries transient failures from adapters that have no RPC retry loop. Splitting an unusable batch and checking a permission denial are separate recovery paths.

ADOMs are refreshed oldest data first, so an ADOM a timed-out refresh did not reach is read first next time, and the refresh error names the skipped ADOMs. After successful ADOM discovery, only skipped ADOMs and failed device lists retain earlier device lists. A later timeout preserves deletions confirmed by completed reads. Discovered ADOMs restricted to other Fortinet products (FortiMail, FortiWeb, ...) are skipped.

An offline FortiGate (FortiManager reports `conn_status` down) is not a refresh failure: FortiManager serves its device database regardless of connectivity, so its interfaces and routing are read like any other device. It is listed under `unavailable_devices` with the reason, `data_source` (`fortimanager_database`, `retained` or `none`), `data_as_of` and any read error, and it never marks the profile stale.

Check `status_as_of` for the last offline observation. If discovery fails or an ADOM is skipped, a retained notice has `stale: true` and keeps the original observation time. Profile totals and the `forti_intelligence_unavailable_devices` gauge include these last-known outages. Current connectivity is unknown until a fresh device list is available. A confirmed reconnect clears the notice. A successful removal can also clear it, so a falling count alone cannot establish recovery.

A profile is `stale` when an ADOM-level FortiManager read fails or the refresh budget runs out. A malformed inventory page preserves the previous snapshot for that scope with its original age. A readable empty list can confirm removal.

When a device list succeeds, fallback to earlier interfaces, routes, groups or package assignments requires a matching profile, ADOM, name and nonempty serial. A replacement, a changed HA serial or a missing serial leaves unavailable fields unknown. A change in the device roster or unverified identity also separates live caches from the previous inventory. The next requests may make more appliance reads.

A failed interface, zone or routing read sets `data_error` on the device. Online failures count toward `device_read_errors`. Offline failures appear under `unavailable_devices`. Inspect `failed_zone_vdoms` and `failed_route_vdoms` where available. An unscoped stage failure affects the whole device. Failed zones remain unknown. Retained routing tables keep their original `routes_as_of`, `policy_routes_as_of` and `sdwan_as_of` times. If only some VDOMs fail, the current partial route set preserves successful VDOMs. Every device carries `data_as_of`.

Policy lookups still evaluate offline devices against their FortiManager configuration and skip only the live FortiOS lookup through them. `inventory_status` exposes each failure's stage, kind, FortiManager code/HTTP status, request path without query values, retry attempts, retryability, and operator hint. `refresh_inventory` triggers an immediate refresh on client request.

Appliance diagnostics use fixed messages and numeric status codes. HTTP error pages, raw appliance exceptions and response excerpts are omitted. Use the operation, resource path, status, retry hint and audit ID to investigate. Successful evidence may still contain sensitive network data.

Interface and zone read envelopes contain at most eight requests, including multi-VDOM devices. Batch results are matched by resource URL when supplied; missing results remain errors rather than being assigned to another device. Ambiguous responses are rejected. An expired session allows one renewal. When only some reads report expiry, the server retries those reads and keeps the other results even if renewal fails. An ordinary permission denial does not trigger renewal.

## Requests, caching, and diagnosis

Requests within each configured FortiManager or FortiAnalyzer client profile share one serial request lane. This lane does not coordinate other profiles or server processes using the same credential. Overlapping requests have caused spurious `-11` denials and mixed ADOM contexts. Scheduled inventory, policy prefetch and detached web filter loads use background priority. Each background wire attempt is limited to 20 seconds. Waiting for the lane, additional attempts and operations that must hold the lane across related requests can extend the total delay. A caller can stop waiting for a shared load. Shutdown cancels detached work.

An automatic refresh can change a package under the same name. Policy reads use the package object ID when available and the inventory timestamp otherwise. An identity change during a read requires a retry. Web-filter lookups use the refreshed package list even if web objects remain cached.

Enable `server.prefetch_cached_policies` to check previously cached tables after a scheduled refresh. Prefetch applies the same age and package checks as interactive reads. An entry expires after five minutes, even when the object ID is unchanged. With no object ID, reuse also requires the same inventory snapshot. An object ID cannot establish the installed revision. Explicit `refresh_inventory` clears the caches without running prefetch.

- Reads that share a URL prefix are multiplexed into one JSON-RPC request (at most eight items): the object tables of a policy lookup (addresses and services), the web filter objects of an ADOM, the policy tables of one package, device group members, interface, zone and route reads. A multiplexed request that times out or answers unusably is split into single reads.
- Caches: policy tables for 5 minutes while the package `oid` is unchanged (objects stay on the 5-minute TTL; both are shared by `lookup_firewall_policy`, `list_firewall_policies`, `resolve_route` and `check_web_filter`, and concurrent calls share one read), web filter configuration and package status for 5 minutes, FortiGate category lists for an hour, successful ratings by requesting profile, resolved rating and fallback scopes, host and escaped path for 15 minutes, FortiAnalyzer status, device lists, log fields and logstats for 5 minutes, FortiManager status and the ADOM list for 5 minutes, and stable monitor reads (interfaces, routing, HA, VPN, BGP, OSPF, SD-WAN SLA, license) for 30 seconds. The session table and a partial log page are not cached. A log search can reuse a task for three minutes when the query, absolute times and submitted time representation agree. The server keeps original query metadata for up to an hour per analyzer, ADOM and task ID. [Receipt summaries](tools/get_log_receipt.md) retain the original `read_at` on cache hits. Automatic attachments are capped at 10 rows and 8 KiB of row data. Once FortiAnalyzer reports the task missing, the next fresh search can submit immediately. Tables that do not exist in an ADOM's schema (for example the legacy IPv6 policy table on FortiOS 6.4+) are cached as empty. `refresh_inventory` drops the FortiManager caches and separates subsequent reads from pre-refresh in-flight work. Existing callers may finish their original reads; those results cannot repopulate cleared caches. FortiAnalyzer reads keep their TTL.
- [Live counters](tools/get_fortigate_interfaces.md#live-counters) compare distinct scoped samples up to five minutes apart. Explicit inventory refresh clears this baseline. [SD-WAN status](tools/get_sdwan_status.md) combines the cached interface and SLA sources with uncached health checks and optional session evidence. A failed monitor leaves the other sources available.
- [Device health](tools/get_device_health.md) reads system resources and status without caching. HA peers and IPsec state can be up to 30 seconds old. [Named tunnel checks](tools/get_vpn_status.md#named-tunnel-and-inner-flow) read phase-2 configuration separately without caching. Compare `read_at` per source. Reused samples add no evidence of a trend. The server’s `/healthz` and `/ready` endpoints cannot diagnose a FortiGate overload.
- [Learned routes](tools/get_routing_neighbors.md) use up to four IPv4 or three IPv6 monitor reads for a prefix. The 30-second cache separates manager, ADOM, device, VDOM and resource including its query. Only the path query sends the optional VRF. Only the active-route query sends `ip_mask`. Local filtering checks the returned scope and limits each list to 32 matches. A full BGP table can still exceed the RPC response limit. Compare `source_status` and `read_at` before treating a missing path as evidence.
- [Device revision metadata](tools/compare_configuration_revisions.md) is read without caching. Current package assignments come from inventory. Verify the contents in FortiManager before attributing an incident to a change.
- [Historical investigations](tools/investigate_traffic.md#reconstruct-a-past-incident) can request two log searches per supplied hop, up to eight hops. The analyzer device list and ordinary task reuse rules apply. [Recursive policy usage](tools/get_policy_usage.md#trace-a-dependency) uses the object list and policy caches. Monitor hits remain scoped to one device and VDOM.
- [Policy inspection](tools/get_policy_inspection.md) reuses the five-minute policy cache. It reads at most one group and four named profiles on demand. An explicit incident adds analyzer mapping and at most two log searches. A missing inspection event leaves independently verified traffic evidence available.
- [Local mode](tools/investigate_traffic.md#investigate-local-traffic) uses inventory for address ownership. For local-in it reads one scoped interface and one local rule table without caching and uses the manager object cache. A local log request adds one verified search. Check `partial` before interpreting missing permissions, rules or logs.
- [Maintenance exceptions](tools/inventory_status.md#review-maintenance-exceptions) use the existing snapshot unless `checks` are selected. With checks, each page scans at most five devices. Package status covers up to four VDOMs each. The server reuses package, analyzer mapping and receipt reads for five minutes and license and HA monitors for 30 seconds. System status and public certificate dates are uncached. A changed snapshot requires restarting the scan. Live samples can still differ between pages.
- Policy evaluation keeps VIP protocol, port forwarding, ingress and device mappings across cache hits. `get_nat_for_flow` can issue another uncached page read for omitted mappings when the selected device is known.
- Live policy-lookup tuples are cached for 30 seconds, with at most 1,024 entries. New inserts prune expired tuples and evict the oldest remaining entry when full.
- Retries are bounded: reads retry transient failures with backoff; proxied FortiGate reads retry rate limits or eligible transport unavailability, not appliance-reported failures; an automatic retry of a FortiAnalyzer submission requires evidence that the request never left the server. A denied read is re-checked once after 0.5 s with the lane held, so another request from that client cannot interleave with the re-check.

### Diagnose a slow tool call

After schema validation, `MCP tool completed` measures the whole call from entry to the handler, including admission. Match `audit_id` to the separate [audit record](#mcp-audit-records). With `--log-json`, diagnostic durations are in nanoseconds, rounded to milliseconds. The metrics below are cumulative per tool. Each suffix follows `forti_intelligence_tool_`.

| Where the call spent time | Diagnostic fields | Prometheus metric suffixes |
| --- | --- | --- |
| Waiting for one of 16 tool slots | `admission_wait`, `admitted` | `admission_wait_seconds_sum`, `admission_failures_total` |
| Waiting for a profile's serial connection | `lane_wait`, `lane_wait_failures` | `lane_wait_seconds_sum`, `lane_wait_failures_total` |
| Waiting on sent requests | `wire_time`, `fortinet_requests`, `retries`, `slowest_resource` | `wire_seconds_sum`, `fortinet_requests_total` |
| Whole call | `duration`, `outcome` | `duration_seconds_sum`, `calls_total` |

A tool that times out before admission records an error with `admitted: false`. A canceled or timed-out lane wait can have zero requests and zero wire time. Neither case establishes an appliance outage. Work on different profiles can overlap, so the component times need not add up to the total. At five seconds on the wire a request generates a `slow Fortinet request` diagnostic. Inventory and detached web filter loads report their own request statistics.

HTTP metrics include `forti_intelligence_http_unauthorized_total`, which counts requests rejected by the bearer-token check on `/mcp`, `/healthz`, `/ready` and `/metrics`. A rising counter means a client is using a wrong or missing token; the value is a counter without labels, so use the rate-limited HTTP diagnostics to see the peer address. Rejected requests do not reach MCP audit logging.

Result metrics add `forti_intelligence_tool_results_total`, `forti_intelligence_tool_result_bytes_sum` (attempted JSON before overflow) and `forti_intelligence_tool_returned_bytes_sum` (returned JSON text). Labels are restricted to tool, serialization outcome (`ok`, `overflow`, `serialization_error`) and typed evidence state (`unspecified`, `complete`, `incomplete`, `partial`). Investigation state includes the forward and inferred return paths, per-hop logs, policy and inspection evidence. An explicit read error makes the result `partial` even if another task is unfinished. Pending logs or a missing requested return path make it `incomplete` in the absence of an error. Full and compact views use the same classification. Historical investigations with a missing link report `partial`. Local mode, policy inspection, maintenance exceptions and other summaries report `unspecified` in these metrics. Check their own `partial` and error or availability fields. Log `complete` requires a finished task and a readable page. It does not establish delivery, exhaustive matches or return-path coverage. A web-filter check can stay incomplete when a dependency cannot be resolved. Check `coverage` and scope before retrying. Conventional errors before serialization do not contribute a result sample; existing call counters still include them. Explicit `isError` results count as call errors even when the Go handler returns nil to preserve their payload.

These metrics contain no payload values or tokenizer estimates. Use [the evaluation procedure](mcp-evaluation.md) to prepare catalog/result fixtures and compare byte sizes. Host token usage, selection quality and follow-up costs require separate host measurements.

## Interpret evidence

Keep inventory, FortiManager configuration, current FortiGate lookup, and observed analyzer logs separate. Inspect per-source errors, coverage, timestamps, and scope even when the tool call succeeds. A configured permit does not prove delivery, and missing rows do not prove absence. [SYSTEM.md](../SYSTEM.md) defines the investigation and reporting process.

[Project overview](../README.md) · [Tool reference](tools/README.md) · [Investigation flow guide](use-cases.md)
