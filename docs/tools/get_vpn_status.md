# `get_vpn_status`

Check IPsec and SSL-VPN status, or investigate why a named tunnel is up while an inner connection fails.

**Evidence and freshness:** FortiGate IPsec and SSL-VPN monitors through FortiManager can be reused for 30 seconds. The named view also reads current phase-2 configuration. Flow checks use inventory, policy caches and available live lookups.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | VDOM; root when omitted |
| `tunnel` | string | Conditional | Exact IPsec tunnel name. Required with a flow. Omit with no flow for the original IPsec and SSL-VPN overview. |
| `direction` | string | No | `outbound` (default) or `inbound` relative to the tunnel. Requires a flow. |
| `source_ip` | string | Conditional | Inner source IP. Supply all five flow fields together. |
| `destination_ip` | string | Conditional | Inner destination IP of the same family. |
| `source_port` | integer | Conditional | Original inner source port, 1–65535. |
| `destination_port` | integer | Conditional | Original inner destination port, 1–65535. |
| `protocol` | string | Conditional | `tcp` or `udp`. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "tunnel": "hub",
  "direction": "outbound",
  "source_ip": "10.1.0.10",
  "destination_ip": "10.40.0.20",
  "source_port": 54321,
  "destination_port": 443,
  "protocol": "tcp"
}
```

## Behavior and limits

The response identifies the effective profile, ADOM, device and VDOM. The default VDOM is `root`. A conflicting device, VDOM or mixed-scope response excludes that entire source before caching. Check `partial` and `errors` before interpreting missing records. The `read_at` map gives the original read time of each successful monitor source.

### Overview without a tunnel name

Returns short `ipsec_tunnels` rows with tunnel name, remote gateway, status, and reported byte counters. Counters labeled only `incoming` or `outgoing` keep those names because the unit is unknown. The response also includes `ssl_vpn` rows with user, remote host, `duration` and `last_login` when available. A login timestamp does not supply a missing duration. Use `duration_unit` and `last_login_unit` when reported. Leave units unknown when absent.

The two reads fail independently; inspect `errors` before treating a missing tunnel or login as absence. This is monitor state, not the configured phase1 object.

A tunnel reported up does not establish that this flow uses it, matches policy, or reaches the remote application. Relate tunnel evidence to routing and the flow tuple; keep tunnel inner traffic separate from its outer transport.

### Named tunnel and inner flow

The named view omits SSL-VPN reads and users. It returns only the named tunnel, its reported phase-2 associations and matching `phase2-interface` configuration. A duplicate tunnel name leaves the observation ambiguous. Check `read_at.tunnel` and `read_at.phase2` separately.

1. Compare `tunnel_state` with `associations`. One child security association can be down while another is up. Only a unique phase-2 name links the configured selector to an observation. Missing or competing associations leave the state unknown.
2. With a flow, check each selector’s `flow_match`. The [phase-2 traffic selectors](https://docs.fortinet.com/document/fortigate/7.4.8/cli-reference/252893715/config-vpn-ipsec-phase2-interface) compare local and remote subnets, protocol and ports. Explicit zero means unrestricted for the protocol or port. Inbound comparisons reverse the flow for selector matching only. Named objects, ranges, unsupported representations and missing fields can leave a match unknown. The output is bounded to 100 selectors and 100 associations.
3. Compare tunnel and child `incoming_bytes` and `outgoing_bytes` separately. `outgoing_only` or `incoming_only` describes cumulative counters. They cannot establish that the specific connection crossed the tunnel or that the reverse path failed.
4. Inspect `configured_routes`, `configured_policies` and `live_policy_lookups` for the original inner flow. Outbound checks compare a unique configured egress with the tunnel. Inbound policy checks use the tunnel as ingress. Verify tentative paths, multiple packages and omitted live lookups with [routing](resolve_route.md) and [policy lookup](lookup_firewall_policy.md). Check the peer and incident logs before concluding that traffic arrived.

## Related tools

[`resolve_route`](resolve_route.md), [`get_firewall_sessions`](get_firewall_sessions.md), [`get_fortigate_settings`](get_fortigate_settings.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
