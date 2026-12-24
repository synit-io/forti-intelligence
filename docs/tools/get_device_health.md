# `get_device_health`

Check a FortiGate or one high availability (HA) member for resource pressure and available session capacity.

**Evidence and freshness:** Uncached FortiGate system resource and status monitors through FortiManager. The HA peer monitor can be reused for 30 seconds. Each successful source has its own `read_at` timestamp.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | Manager ADOM for the device. |
| `device` | string | Yes | One managed FortiGate. |
| `member` | string | No | Exact HA member serial. Reads only the peer monitor and requires a unique match. |
| `checks` | array | No | Choose unique values from `cpu`, `memory`, `uptime`, `conserve_mode`, `sessions` and `ha`. Omit for all six. |

## Example

```json
{
  "profile": "example-fmg",
  "adom": "test-adom-branch",
  "device": "branch",
  "checks": ["cpu", "memory", "conserve_mode", "sessions"]
}
```

## Behavior and limits

| Check | What to read |
| --- | --- |
| `cpu`, `memory` | `cpu_percent` and `memory_percent` use a unique current reading between 0 and 100. A historical average or peak cannot supply a missing sample. |
| `uptime` | `uptime` and `uptime_unit` are separate. A missing unit leaves duration uncertain. |
| `conserve_mode` | Only an explicit state supports true or false. High memory usage alone is insufficient. |
| `sessions` | `sessions.current`, `limit` and `utilization_percent` use the same reported scope. Missing or zero capacity leaves the limit and utilization unknown. A historical peak or sampled session list cannot supply the limit. |
| `ha` | Compare member serials, roles and reported state. Use [HA status](get_ha_status.md) for checksum evidence. |

The request addresses one device. Use `resource_vdom`, `status_vdom` and `sessions.scope` to distinguish device and VDOM observations. A CPU or memory percentage tagged for a single VDOM inside an otherwise device-wide sample is withheld. Never add a VDOM count to a device total. A member request uses only that peer's data. If a counter is missing, a cluster aggregate cannot replace it. The member serial remains visible in `member`.

Check `partial` and `errors` for missing fields, scope conflicts and denied or unsupported reads. Compare distinct samples with the same scope before diagnosing sustained overload. For suspected session loss, correlate the incident window with [traffic logs](search_fortianalyzer_logs.md). A single sample cannot establish packet loss, dropped sessions or cause.

For a bounded status check across several devices, use [maintenance exceptions](inventory_status.md#review-maintenance-exceptions) with `checks: ["monitor"]`. A readable monitor alone cannot establish health.

## Related tools

[HA state](get_ha_status.md) · [Session samples](get_firewall_sessions.md) · [Interface counters](get_fortigate_interfaces.md#live-counters)

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md)
