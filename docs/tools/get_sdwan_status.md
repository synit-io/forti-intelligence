# `get_sdwan_status`

Compare configured SD-WAN preferences, interface state and performance probes. For an exact flow, check which outgoing interface appears in the current session sample.

**Evidence and freshness:** FortiManager inventory supplies members, rules and routing candidates. FortiGate interface and SLA log reads can be cached for 30 seconds. Health checks and sessions are uncached.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | FortiManager ADOM for the device. |
| `device` | string | Yes | Managed FortiGate name. |
| `vdom` | string | No | VDOM; root when omitted |
| `member` | string | No | Configured interface name, for example `wan1`. |
| `rule_id` | integer | No | Positive SD-WAN service rule ID. |
| `source_ip` | string | Conditional | Original source IP for an exact flow. |
| `destination_ip` | string | Conditional | Destination IP of the same family. |
| `source_port` | integer | Conditional | Original source port, 1–65535. |
| `destination_port` | integer | Conditional | Destination port, 1–65535. |
| `protocol` | string | Conditional | `tcp` or `udp`. |

Choose one member, one rule, or all five flow fields. Omit all selectors for a VDOM overview.

## Example

```json
{
  "profile": "example-fmg",
  "adom": "test-adom-branch",
  "device": "branch",
  "vdom": "root",
  "source_ip": "10.1.0.10",
  "destination_ip": "10.30.0.20",
  "source_port": 54321,
  "destination_port": 443,
  "protocol": "tcp"
}
```

## Behavior and limits

1. Read `configured_at`, `rules`, `members` and `configured_probes`. Use available rule `health_checks` and probe server names to identify relevant targets. Keep `sla_map` separate from an explicit `sla_targets_met` result. In rule mode `eligible_members` follows the configured order of enabled candidates. Only flow mode also tests the destination route. In a member or overview query, eligibility refers only to the configured member and SD-WAN status. Check `configured_decisions` for an earlier policy route, tentative match or alternative exits. Inventory can lag the appliance.
2. Compare `links` with `health` and `sla`. A working physical link can fail a service-level agreement (SLA) for a particular probe. Compare the server, latency, jitter, packet loss, reported target state and sample timestamp. `read_at` records when the server read each monitor. See [counter comparisons](get_fortigate_interfaces.md#live-counters).
3. Only a single matching session in a readable, untruncated sample with explicit egress can populate `observed_selection`. A null value leaves the choice unknown. A session on the backup link and a failed primary probe do not by themselves establish why the device chose that link or whether the packet arrived.

Check `partial` and `errors`. Missing fields, permissions and unsupported response shapes leave gaps. If a probe target or timestamp is unavailable, compare the raw scoped monitor before attributing the result to this incident. For older flows use [historical mode](investigate_traffic.md#reconstruct-a-past-incident).

## Related tools

[Interface counters](get_fortigate_interfaces.md) · [Routing](resolve_route.md) · [Sessions](get_firewall_sessions.md) · [Monitor reads](get_fortigate_settings.md)

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
