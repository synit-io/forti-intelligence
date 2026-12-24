# `count_fortianalyzer_logs`

Get a bounded match count without returning log rows, with optional deny, web-filter, or IPS focus.

**Evidence and freshness:** FortiAnalyzer Log View search plus `/logview/adom/<adom>/logsearch/count/<task_id>`. The `count` field contains the count endpoint data. Rows are omitted.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiAnalyzer profile. The default profile is used when omitted. |
| `adom` | string | No | FortiAnalyzer ADOM. Required unless the profile allows exactly one ADOM. |
| `device` | string | No | Logged device name (devname). Use map_analyzer_device to translate a FortiManager FortiGate name. |
| `filter` | string | No | Extra Log View filter, ANDed with the focus filter |
| `start` | string | No | Range start as RFC3339 with an explicit offset; one hour ago when omitted |
| `end` | string | No | Range end as RFC3339 with an explicit offset; now when omitted |
| `focus` | string | No | all (default), deny (traffic action deny), webfilter, or ips |
| `limit` | integer | No | Match budget of the count search, default 500, at most 500. The rows are not returned. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-faz",
  "adom": "example-adom",
  "start": "2026-10-02T10:00:00Z",
  "end": "2026-10-02T10:10:00Z",
  "device": "Core-FW-logged",
  "focus": "deny",
  "filter": "srcip=172.16.0.1 and dstip=10.30.0.20 and dstport=443"
}
```

## Behavior and limits

`focus` accepts `all` (default), `deny` (traffic with action deny), `webfilter`, or `ips` (attack logs). With `deny`, the server groups the entire additional filter before adding `AND action="deny"`. This applies the action condition to every branch of an `OR` expression. Map the logged device name before filtering.

Use this tool when a bounded count answers the question. It uses the normal search/poll path before reading the count resource, so omitting rows from the response does not guarantee less appliance work. Use `search_fortianalyzer_logs` directly when incident records are needed.

`limit` is a match budget, default and maximum 500. FortiAnalyzer can stop collecting at that budget, so this is not an exhaustive count. `total_count` can count scanned lines rather than matching logs.

For a task, inspect `start_time`, `end_time`, `timezone`, `appliance_timezone` and `time_range_sent` alongside `match_budget` and `warnings`. The count endpoint’s `count` is separate from the retrieved `page_count`. A zero page count on an unreadable page proves nothing. Check `task_complete`, `page_readable`, `complete`, `progress`, `timed_out` and `next_action`. A completed empty page can include a bounded `log_receipt`.

`count_error` leaves search metadata available if the count read fails. Check `search_error` separately. Without a task ID the server returns the row-free search under `search` and skips the count endpoint. Do not treat incomplete or bounded counts as a complete incident answer. Retrieve rows with `search_fortianalyzer_logs` and follow its task and pagination rules.

Search task creation requires the same [Log View permissions](search_fortianalyzer_logs.md#behavior-and-limits) as a row search.

## Related tools

[`map_analyzer_device`](map_analyzer_device.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md), [`get_log_receipt`](get_log_receipt.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
