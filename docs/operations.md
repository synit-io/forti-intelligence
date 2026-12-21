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

For analyzer scope, use `adom` with log search, count and receipt, `analyzer_adom` with device mapping and `log_adom` with traffic investigation. Manager and analyzer ADOMs may differ.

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

FortiAnalyzer profiles are used by the analyzer tools and are not treated as FortiManager inventory sources. Inventory refresh failures are written to stderr as structured `inventory refresh stage failed` records and remain available in `inventory_status`; direct MCP tool failures are written as `MCP tool failed` records without logging request credentials or arguments.

Interfaces use the device's `global/system/interface` resource; zones use `vdom/<vdom>/system/zone` for each discovered interface VDOM. Configured routing uses the same device database: `vdom/<vdom>/router/static` and `router/policy` (plus `static6`/`policy6` for VDOMs with IPv6 addresses) and `vdom/<vdom>/system/sdwan` with members, zones and rules. These inventory reads use FortiManager alone. For an installed route, `resolve_route` with `live: true` reads the FortiGate routing monitor through the manager proxy and can reuse that device/VDOM result for 30 seconds. Route reads share the interface batching, retries and permission hints; each table keeps its last-known-good data independently, and failures appear as `list_routes` errors. Missing policy-route or SD-WAN tables mean "not configured".

JSON-RPC `get` reads retry eligible transient failures (timeouts, connection errors, HTTP 5xx/429) for up to three total attempts with 300ms/600ms backoff inside the caller's deadline. Task-creating calls such as a FortiAnalyzer search submission retry only after DNS or connection-dial failures establish that the request was not sent. A reset or missing response after sending does not permit automatic resubmission. A `refresh_inventory` request that arrives while a refresh is already running returns that refresh's snapshot instead of repeating the appliance reads.

`server.refresh_interval` controls how often the background refresh runs; it defaults to one hour. `server.refresh_timeout` gives that fan-out its own deadline, separate from the shorter per-request `request_timeout`.

Within this server, each FortiManager and FortiAnalyzer client profile permits at most one in-flight JSON-RPC request at a time, shared by inventory refreshes, tool calls and web filter lookups. Tool requests normally take priority. A queued background request gets priority once it has waited at least two seconds and the lane next opens. The queue cannot interrupt an active request. Each tool call logs `MCP tool completed` with its duration, the appliance requests it made (`fortinet_requests`), lane wait, wire time, retries and the slowest resource. The reason for the single lane: FortiManager answers overlapping requests of one API key or session with spurious `code -11: No permission for the resource` results for random ADOMs. `max_concurrent_calls` bounds inventory work across profiles. Separately, the MCP server runs up to 16 tool calls at once. Time spent waiting for a slot counts toward the request deadline.

ADOMs of one profile are refreshed one after another, never interleaved: FortiManager evaluates ADOM-less device database paths (`/pm/config/device/<dev>/…`) in the ADOM of the preceding request, so interleaving made reads of healthy devices fail at random.

When a device database read is still denied, the client pauses, sends one read scoped to the device's ADOM (`/dvmdb/adom/<adom>/device`), and re-reads the denied items (in one request when several were denied, falling back to single reads), holding the lane from the pause through the re-read so no other request can slip in between; only a denial that survives this is reported.

Other reads denied with `-11` are re-checked once after 500ms; a denial that disappears on the re-check is counted under `transient_permission_denials` in `/healthz` and can indicate credential/session contention; it does not prove another client is using the credential. Give each server process its own API account.

FortiGates are queried in batches of eight interface/zone/route reads; if a FortiManager rejects a multi-device PM/config batch, the client verifies those reads individually. Transient failures get up to three total attempts with 300ms/600ms backoff inside the client; the inventory does not add a second retry loop around it.

ADOMs are refreshed oldest data first, so an ADOM a timed-out refresh did not reach is read first next time, and the refresh error names the skipped ADOMs. After successful ADOM discovery, only skipped ADOMs and failed device lists retain earlier device lists. A later timeout preserves deletions confirmed by completed reads. Discovered ADOMs restricted to other Fortinet products (FortiMail, FortiWeb, ...) are skipped.

An offline FortiGate (FortiManager reports `conn_status` down) is not a refresh failure: FortiManager serves its device database regardless of connectivity, so its interfaces and routing are read like any other device. It is listed under `unavailable_devices` with the reason, `data_source` (`fortimanager_database`, `retained` or `none`), `data_as_of` and any read error, and it never marks the profile stale.

A profile is `stale` when an ADOM-level FortiManager read fails or the refresh budget runs out. A failed group membership read keeps the previous membership and records a refresh error. A failed interface, zone or routing read of one device is device-level: that device keeps its last-known-good data, names the failed stages in `data_error`, and is counted in the profile's `device_read_errors`, while the error stays listed. Every device carries `data_as_of`.

Policy lookups still evaluate offline devices against their FortiManager configuration and skip only the live FortiOS lookup through them. `inventory_status` exposes each failure's stage, kind, FortiManager code/HTTP status, resource URL, retry attempts, retryability, and operator hint. `refresh_inventory` triggers an immediate refresh on client request.

Interface and zone read envelopes contain at most eight requests, including multi-VDOM devices. Batch results are matched by resource URL when supplied; missing results remain errors rather than being assigned to another device. Ambiguous responses are rejected. Expired sessions in read-batch items permit one session renewal; ordinary permission denials do not.

## Requests, caching, and diagnosis

Requests within each configured FortiManager or FortiAnalyzer client profile share one serial request lane. This lane does not coordinate other profiles or server processes using the same credential. Overlapping requests have caused spurious `-11` denials and mixed ADOM contexts. Each background wire attempt is bounded to 20 s; active requests, retries and permission re-checks can still delay tool calls, within the caller's deadline. Speed therefore comes from fewer and lighter requests:

- Reads that share a URL prefix are multiplexed into one JSON-RPC request (at most eight items): the object tables of a policy lookup (addresses and services), the web filter objects of an ADOM, the policy tables of one package, device group members, interface, zone and route reads. A multiplexed request that times out or answers unusably is split into single reads.
- Caches: policy tables for 5 minutes while the package `oid` is unchanged (objects stay on the 5-minute TTL; both are shared by `lookup_firewall_policy`, `list_firewall_policies`, `resolve_route` and `check_web_filter`, and concurrent calls share one read), web filter configuration and package status for 5 minutes, FortiGate category lists for an hour, successful ratings by requesting profile, resolved rating and fallback scopes, host and escaped path for 15 minutes, FortiAnalyzer status, device lists, log fields and logstats for 5 minutes, FortiManager status and the ADOM list for 5 minutes, and stable monitor reads (routing, HA, VPN, BGP, OSPF, SD-WAN SLA, license) for 30 seconds. The session table and a partial log page are not cached. An identical log search can reuse its task for three minutes. Once FortiAnalyzer reports the task missing, the next fresh search can submit immediately. Tables that do not exist in an ADOM's schema (for example the legacy IPv6 policy table on FortiOS 6.4+) are cached as empty. `refresh_inventory` drops the FortiManager caches and separates subsequent reads from pre-refresh in-flight work. Existing callers may finish their original reads; those results cannot repopulate cleared caches. FortiAnalyzer reads keep their TTL.
- Live policy-lookup tuples are cached for 30 seconds, with at most 1,024 entries. New inserts prune expired tuples and evict the oldest remaining entry when full.
- Retries are bounded: reads retry transient failures with backoff; proxied FortiGate reads retry rate limits or eligible transport unavailability, not appliance-reported failures; an automatic retry of a FortiAnalyzer submission requires evidence that the request never left the server. A denied read is re-checked once after 0.5 s with the lane held, so another request from that client cannot interleave with the re-check.

Every tool call logs `MCP tool completed` with its duration, the appliance requests it made, the time spent waiting for the lane and on the wire, retries and the slowest resource. Requests slower than 5 s are logged as `slow Fortinet request`, and web filter loads and inventory refreshes log their own request counts, so a slow call can be traced to its cause. A call that times out while waiting for the lane says so in its hint instead of blaming appliance reachability.

HTTP metrics include `forti_intelligence_http_unauthorized_total`, which counts requests rejected by the bearer-token check on `/mcp`, `/healthz`, `/ready` and `/metrics`. A rising counter means a client is using a wrong or missing token; the value is a counter without labels, so use the rate-limited HTTP diagnostics to see the peer address. Rejected requests do not reach MCP audit logging.

Result metrics add `forti_intelligence_tool_results_total`, `forti_intelligence_tool_result_bytes_sum` (attempted JSON before overflow) and `forti_intelligence_tool_returned_bytes_sum` (returned JSON text). Labels are restricted to tool, serialization outcome (`ok`, `overflow`, `serialization_error`) and typed evidence state (`unspecified`, `complete`, `incomplete`, `partial`). Log/investigation state comes from their typed fields; other tools report `unspecified`. `complete` does not establish delivery, exhaustive log matches, or return-path coverage. Conventional errors before serialization do not contribute a result sample; existing call counters still include them. Explicit `isError` results count as call errors even when the Go handler returns nil to preserve their payload.

These metrics contain no payload values or tokenizer estimates. Use [the evaluation procedure](mcp-evaluation.md) to prepare catalog/result fixtures and compare byte sizes. Host token usage, selection quality and follow-up costs require separate host measurements.

## Interpret evidence

Keep inventory, FortiManager configuration, current FortiGate lookup, and observed analyzer logs separate. Inspect per-source errors, coverage, timestamps, and scope even when the tool call succeeds. A configured permit does not prove delivery, and missing rows do not prove absence. [SYSTEM.md](../SYSTEM.md) defines the investigation and reporting process.

[Project overview](../README.md) · [Tool reference](tools/README.md) · [Investigation flow guide](use-cases.md)
