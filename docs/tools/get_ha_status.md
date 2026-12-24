# `get_ha_status`

Check HA roles and see whether comparable member checksums match, differ or remain unknown.

**Evidence and freshness:** FortiGate HA peer/checksum monitors and system HA configuration through FortiManager; stable monitor reads are reused for 30 seconds.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | Accepted for compatibility. HA evidence covers the whole device. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root"
}
```

## Behavior and limits

The result identifies profile, ADOM and device with `scope="device"` and an empty `vdom`. HA reads are device-wide. The optional VDOM input does not filter cluster members. Check `partial` and `errors` before interpreting missing records. The `read_at` map gives the original read time of each successful monitor source.

Read `peers` and `ha` configuration separately. A configured `mode` or election `priority` cannot establish a member’s current `role`. A missing role stays unknown.

`checksum_sync` stays boolean for existing clients. Read `checksum_status` and `checksum_reason` for the interpretation.

| Status | Meaning |
| --- | --- |
| `match` | At least two distinct peers were identified by serial. Each has one checksum for each reported field, scope and VDOM, and the values agree within those scopes. Only this status sets `checksum_sync` to true. |
| `mismatch` | The same scopes were available for all identified members and at least one comparison differed. |
| `unknown` | Peer or checksum evidence is unavailable, truncated, duplicated, anonymous or ambiguous. Check source errors before retrying. |

The server compares `checksum`, `global_checksum` and `all` separately. The flat `checksums` list retains reported values. Its order does not identify a member.

Treat HA members as one cluster context unless evidence establishes separate traffic boundaries. Peer state and equal checksums do not prove flow delivery or complete cluster health.

Use [device health](get_device_health.md) with `member` set to one reported serial to check that peer’s available resource counters.

To check several devices for comparable checksum mismatches, use [maintenance exceptions](inventory_status.md#review-maintenance-exceptions) with `checks: ["ha"]`.

## Related tools

[`inventory_status`](inventory_status.md), [`get_fortigate_settings`](get_fortigate_settings.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
