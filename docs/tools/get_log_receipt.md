# `get_log_receipt`

Check whether FortiAnalyzer has recent log-receipt evidence for a device before interpreting an empty search.

**Evidence and freshness:** FortiAnalyzer `/logview/adom/<adom>/logstats`; cached for five minutes.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiAnalyzer profile. The default profile is used when omitted. |
| `adom` | string | No | FortiAnalyzer ADOM. Omit for the single configured ADOM or root on unrestricted profiles. Required with multiple ADOMs. |
| `device` | string | No | Keep the logstats row whose name, serial or devname matches. All rows when omitted. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-faz",
  "adom": "example-adom",
  "device": "Branch-FW-logged"
}
```

## Behavior and limits

Returns `devices` from the selected ADOM's logstats resource. With `device`, keeps a row when any supported analyzer identity field (`devname`, `name`, `device`, `sn`, `serial`, `devid`) matches. With no selector, it returns all rows.

A response marked as a partial collection cannot establish a missing row. A missing row on a readable list or an old last-received time can indicate an ingestion gap. It does not prove that traffic never occurred. Resource availability and row fields depend on the analyzer release.

`read_at` records when the server read the statistics. A cached reply keeps that timestamp and reports `cache_ttl_seconds` (300). Compare the device’s reported receipt time with the incident separately.

For a completed, readable empty search at offset 0 with known scope, automatic `log_receipt` evidence uses the logged device name when supplied. A matching serial alone cannot select another device. Automatic summaries stop at 10 rows or 8 KiB of encoded row data. Compare `matched_count` with `returned` and check `truncated`. Use this tool directly for a specific device if a summary was truncated or omitted. Check scope, filters, retention, completion, and logging availability before drawing conclusions from missing logs.

For a [maintenance scan](inventory_status.md#review-maintenance-exceptions), the `logging` check requires a verified logged name. It compares the last receipt with the sample time and a configurable threshold. It keeps missing, old, conflicting and unreadable evidence separate.

## Related tools

[`map_analyzer_device`](map_analyzer_device.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md), [`fortianalyzer_status`](fortianalyzer_status.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
