# `get_policy_inspection`

A firewall can accept a connection and still inspect its contents. Use this tool to see which protections a rule references and, when you have incident details, which actions FortiAnalyzer recorded.

**Evidence and freshness** — FortiManager inventory supplies the assignment. The policy table can be cached for five minutes. The server reads referenced profiles on demand. Only the optional `incident` starts log searches. A matching rule today does not establish which revision ran during an incident.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only if the device scope identifies one manager. |
| `adom` | string | No | Manager ADOM. Supply it when the device name is ambiguous. |
| `device` | string | Yes | Exact managed FortiGate name |
| `vdom` | string | Yes | One inventoried VDOM for the rule and any incident search |
| `package` | string | Yes | Exact assigned package name, including any folder path |
| `table` | string | Yes | `policy`, `policy6`, `security-policy` or `proxy-policy`. Use `policy` for consolidated IPv4 and IPv6 rules. |
| `policy_id` | integer | Yes | Positive rule ID from this table. For implicit deny (ID 0), check traffic logs. |
| `incident` | object | No | Include all fields in the incident example to request traffic and one inspection log type. Omit the object for configuration only. |

## Example

These synthetic calls inspect policy 44 on a branch firewall. First check its current configuration.

```json
{
  "profile": "fmg", "adom": "test-adom-fleet", "device": "edge-0000",
  "vdom": "root", "package": "shared", "table": "policy", "policy_id": 44
}
```

To investigate an intrusion prevention system (IPS) event, supply the flow as seen at this firewall. Use concrete same-family IP addresses, TCP or UDP, both ports from 1 to 65535, an explicit analyzer profile and ADOM, and an increasing RFC3339 time window with offsets.

```json
{
  "profile": "fmg", "adom": "test-adom-fleet", "device": "edge-0000",
  "vdom": "root", "package": "shared", "table": "policy", "policy_id": 44,
  "incident": {
    "source_ip": "10.1.0.10", "source_port": 54321,
    "destination_ip": "10.30.0.20", "destination_port": 443, "protocol": "tcp",
    "log_profile": "faz", "log_adom": "test-adom-logs",
    "log_start": "2026-09-22T14:00:00Z", "log_end": "2026-09-22T14:02:00Z",
    "inspection_type": "attack"
  }
}
```

## Behavior and limits

The tool needs a unique package assignment and rule in the selected device, VDOM and table. Inspect `snapshot_at`, `rule`, `profile_group` and `references`. A profile group supplies its own references. A missing group never falls back to individual references. Check rule status, unified threat management (`utm_status`), inspection mode and [stored package status](get_package_install_status.md) separately.

`configured_engines` lists selected actions and any reported entry IDs, status and selectors. These are parts of the configured profiles, without first-match evaluation or a prediction of which signature would trigger.

| FortiManager object | Projected settings | `incident.inspection_type` |
| --- | --- | --- |
| `application/list` | [Application control](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/382620/config-application-list) entries and other or unknown application actions | `app-ctrl` |
| `ips/sensor` | [IPS](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/353620/config-ips-sensor) entry actions and malicious URL setting | `attack` |
| `dnsfilter/profile` | [DNS filter](https://docs.fortinet.com/document/fortigate/7.4.11/cli-reference/111629848/config-dnsfilter-profile) botnet setting and FortiGuard category actions | `dns` |
| `antivirus/profile` | [Antivirus](https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/490620/config-antivirus-profile) scan setting by protocol | `virus` |
| `webfilter/profile` | Reference only. Use [web filter checks](check_web_filter.md) for URL and category actions. | `webfilter` |
| `firewall/ssl-ssh-profile` | Reference only. Use [SSL/SSH inspection](get_ssl_ssh_profile.md) for details. | `ssl` |

Read `partial`, `errors` and `read_at`. Limits are 32 actions per engine and 16 values per selector. Check unreadable or limited entries, static domain filter tables, global objects and per-device mappings separately. Field availability depends on firmware and access.

### Interpret incident evidence

1. The server requires a [verified logged name](map_analyzer_device.md) from the manager serial. It searches for one traffic event matching the device, VDOM, time, flow and policy ID. Explicit policy type or UUID conflicts prevent the link. `observed.link` is `matching_uuid` when the rule and traffic UUID agree. `candidate_by_id` leaves a gap because IDs can be reused.
2. It searches one [analyzer log type](https://docs.fortinet.com/document/fortianalyzer/7.4.0/sql-query-documentation/299061/log-types-and-subtypes) for the same session, policy and endpoints within the supplied window and 60 seconds of the traffic event. Inspect `observed.traffic` and `observed.inspection` separately. A logged profile different from the current reference warrants a revision check.
3. Each search has a 25-row budget. Full, incomplete or conflicting pages cannot establish a unique link. Narrow the window or inspect [individual logs](search_fortianalyzer_logs.md). A missing log cannot exclude inspection. A configured block action alone cannot establish the cause of the reported failure.

## Related tools

[Policy rows](list_firewall_policies.md) · [Policy dependencies](get_policy_usage.md) · [Historical flow](investigate_traffic.md#reconstruct-a-past-incident) · [Revision comparison](compare_configuration_revisions.md)

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
