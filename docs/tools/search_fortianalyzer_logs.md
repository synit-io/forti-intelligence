# `search_fortianalyzer_logs`

Retrieve observed traffic, security, or event evidence in a bounded incident window.

**Evidence and freshness:** FortiAnalyzer ADOM-scoped Log View search; submits a read-oriented task and polls until completion or the request deadline.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiAnalyzer profile name from the server configuration. The default profile is used when omitted. |
| `adom` | string | No | FortiAnalyzer ADOM (not the FortiManager ADOM). Required unless the profile allows exactly one ADOM, which is then used by default. |
| `log_type` | string | No | traffic (default), event, webfilter, app-ctrl, attack (IPS), virus, dns, ssl, emailfilter, dlp, or another Log View log type of the FortiAnalyzer release |
| `filter` | string | No | FortiAnalyzer Log View filter, for example srcip=10.0.0.5 and dstport=443 and action!=accept. Field names are listed by get_fortianalyzer_data /logview/adom/<adom>/logfields |
| `start` | string | No | Range start as RFC3339 with explicit offset, for example 2026-09-22T14:00:00+02:00; one hour ago when omitted |
| `end` | string | No | Range end as RFC3339 with explicit offset; now when omitted |
| `device` | string | No | Logged device name (devname) to filter on; all devices when omitted |
| `limit` | integer | No | Match budget of the submit; omitted, zero or negative uses 25, and values above 500 clamp to 500. FortiAnalyzer stops collecting once it has this many matches. A later page of the same task exists only when this budget is larger than the page. |
| `offset` | integer | No | Record offset. On a new search this is where collection starts. With task_id it pages inside the budget of the original submit. |
| `task_id` | string | No | Task ID of a search that has not reached 100%, or of a submit whose limit is larger than one page. A full page that used up the submit limit needs a new search without task_id at the next offset. Keep profile and adom the same. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-faz",
  "adom": "example-adom",
  "start": "2026-10-02T10:00:00Z",
  "end": "2026-10-02T10:10:00Z",
  "device": "Branch-FW-logged",
  "log_type": "traffic",
  "filter": "srcip=10.1.0.10 and dstip=10.30.0.20 and dstport=443",
  "limit": 25
}
```

## Behavior and limits

Check both fields before interpreting a zero count.

| `task_complete` | `page_readable` | Interpretation |
| --- | --- | --- |
| `false` | Either | The search is unfinished. Any rows are partial. Poll the same page. |
| `true` | `false` | The task ended but the page is missing, null or malformed. Follow `next_action` at the same offset. A reported total cannot fill this gap. |
| `true` | `true` | `complete` is true. An explicit empty collection means zero rows retrieved at this offset. Check delivery, scope, time, retention and logging before drawing conclusions. |

Task summaries do not count as log rows. An empty page with a task ID and unfinished progress still needs polling. Explicit progress must reach 100%. A synchronous readable collection can finish without progress. A status message of "succeeded" alone is insufficient. Direct and nested arrays retain row fields such as `id` and `data`. `count` counts retrieved rows. `total_count` can count scanned lines.

Log View search creates a search task (JSON-RPC method `add`), so the FortiAnalyzer API administrator needs an admin profile with Log View access, assignment to the searched ADOM, and JSON API access that permits task creation. On many releases that means JSON API Read-Write; keep every other admin-profile permission at None or Read so the account still cannot change configuration. When FortiAnalyzer refuses it, the tool reports `permission_denied` with `Access denied … userfrom=JSON(<admin>)`, while status and other reads with the same key may still work.

### Scope and time

The selector is `All_Devices` within the analyzer ADOM. A `device` argument adds a `devname` filter. Use `verified_devname` from [map_analyzer_device](map_analyzer_device.md) when `verified` is true. Discover available filter fields with `get_fortianalyzer_data` and `/logview/adom/<adom>/logfields`.

The server converts bounds to the configured analyzer `timezone` when set. It first tries ISO timestamps with offsets. A time-format rejection allows a retry without the offset and then with a space separator. Check `start_time`, `end_time`, `time_range_sent` and `appliance_timezone`. A legacy format without a configured zone keeps the timezone warning on automatic and explicit resumes.

An equivalent search can reuse a task for three minutes. The analyzer, ADOM, log type, device, filter, absolute instants, formatted bounds, time format, zone, limit and offset must agree. Equal instants can produce different legacy wall clocks. Different instants can share a wall clock when daylight saving time ends. Neither case should merge those searches. Task recovery uses the analyzer profile, ADOM and task ID together.

### Polling and match budget

The server polls after 0.5 s, then 1 s, then every 2 s until the task ends or the deadline approaches. A running task can return `timed_out: true` with progress, partial rows and a `task_id`. Follow `next_action`. Pages default to 25 rows and allow up to 500. The submission `limit` is also the match budget. A full page may need a new search if the task has collected its budget.

A readable page can still have `has_more: true` even if it is short. Use `next_action` for continuation. An empty page with a continuation flag cannot advance the offset. Narrow the query instead.

When a completed, readable page at offset 0 is empty, the appliance reports no continuation and scope is known, the server attempts a [log receipt check](get_log_receipt.md). With a device selector the summary is limited to matching logged names. Automatic summaries include up to 10 rows and 8 KiB of encoded row data. Check `read_at`, `matched_count`, `returned` and `truncated`. Receipt time is independent of the incident window.

## Continuation and partial errors

`next_action` recommends one action when continuation or recovery is needed. For `poll`, `page`, `new_search` or overflow recovery `smaller_page`, verify that its tool and scope match the investigation, then call its `tool` with the exact `arguments` within a bounded retry policy. These include profile, ADOM, original filter/device, log type, original absolute `start`/`end`, limit, offset and task ID where valid. Polling never advances a partial page. Next-page arithmetic uses the original submit offset plus its match budget. A restart preserves the original window even when the initial call omitted both times; separate searches need not share a snapshot.

A `recover_scope` action has no invented arguments: retrieve the original query after task metadata expires (one hour), after process restart, or when no matching submission exists in the selected analyzer and ADOM. Repeated task IDs in different ADOMs keep separate histories. `correct_request` means input, scope or appliance permissions need correction before retrying. These actions omit `tool` and `arguments`; resolve their `reason` rather than attempting a tool call. Persistent permission/input failures do not advertise automatic retries. A completed short page normally has no `next_action`; this does not establish coverage beyond the original search budget.

If execution fails after a task exists, the result retains useful typed state, records and `error_details`, with MCP `isError: true`. Inspect `task_complete` and `page_readable` alongside any failure. When FortiAnalyzer reports a task missing, the server stops automatically reusing it. Follow `new_search` without a task ID to repeat the original query. Failure before a useful task/result remains an ordinary tool error. A normal polling-budget end is resumable and does not set `isError`.

A size overflow sets `isError: true`, `error: result_too_large` and `representation_truncated`. `returned_records: 0` and `omitted_records` distinguish delivery from appliance retrieval (`count`). For omitted rows, follow `smaller_page` at the **same offset**. Receipt-only overflow drops the attachment without asking for a smaller page. At limit 1, `narrow_query` has no callable arguments. If one record or essential scope still cannot fit, narrow the original filter/window. Resolve unknown scope or permission errors before retrying. The fallback itself obeys the cap, and may omit additional diagnostic metadata explicitly. If essential metadata cannot fit, the minimal error can omit `next_action`; recover the original query from prior evidence and follow its narrowing hint.

For a known hop order and exact TCP or UDP tuple, [historical investigation](investigate_traffic.md#reconstruct-a-past-incident) checks each traffic and inspection event before following a logged translation.

For an exact flow and assigned rule, [policy inspection](get_policy_inspection.md) compares one inspection log type with a traffic event. Use [local mode](investigate_traffic.md#investigate-local-traffic) to distinguish requests to a firewall interface from forwarded traffic.

## Related tools

[`map_analyzer_device`](map_analyzer_device.md), [`count_fortianalyzer_logs`](count_fortianalyzer_logs.md), [`get_log_receipt`](get_log_receipt.md), [`get_fortianalyzer_data`](get_fortianalyzer_data.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
