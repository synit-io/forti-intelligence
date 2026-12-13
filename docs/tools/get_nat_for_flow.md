# `get_nat_for_flow`

Find configured central SNAT, IP pool, and VIP candidates for a flow.

**Evidence and freshness:** FortiManager ADOM object tables, using cached pages of 200 objects up to 1,000 per table.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile name. The default profile is used when omitted. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | VDOM; root when omitted |
| `source_ip` | string | No | Source address of the flow, matched against central SNAT and IP pools when those objects carry an address |
| `destination_ip` | string | No | Destination address, matched against central SNAT destinations and VIP external addresses |
| `port` | integer | No | Destination port, 0 to omit or 1 to 65535 for central SNAT and VIP external ports |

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
  "port": 443
}
```

## Behavior and limits

An empty dynamic mapping list leaves the base object usable. An omitted nonempty mapping or a referenced pool missing from the selected scope makes coverage incomplete. A matching central SNAT rule can still appear without its pool.

Supply literal IP addresses. The tool checks central SNAT source and destination fields against IPs, subnets, ranges and resolvable named addresses or groups. It includes pools referenced by matching rules and pools containing the supplied source IP. VIPs match external IPs or ranges. A supplied destination port narrows rules and VIPs with configured port constraints. Comments and unrelated numeric fields do not select rows. Omit all flow fields for a bounded table listing.

Explicit object assignments must match the device or its group and VDOM. Objects without assignments are ADOM-wide candidates. The tool skips unresolved references and omitted dynamic mappings. It does not evaluate rule order, interfaces, protocols or installation state.

Read `coverage` for the scanned, matched and unresolved counts for `central_snat`, `ippool` and `vip`. A full fifth page sets `truncated` because more objects may exist. Unresolved data, truncation or a read failure makes `complete` false. Earlier matches survive page errors. Inspect `errors` and use `list_policy_objects` for further pages or per-device mappings.

These are candidate mappings, not the address or port written on the wire. Verify translation with a session or traffic log before changing downstream routing, policy, or log queries. Do not select a single translated address from a pool without evidence.

## Related tools

[`get_firewall_sessions`](get_firewall_sessions.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md), [`list_policy_objects`](list_policy_objects.md), [`lookup_firewall_policy`](lookup_firewall_policy.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
