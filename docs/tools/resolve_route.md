# `resolve_route`

Explain the configured forwarding decision for a destination and follow the path across inventoried FortiGates.

**Evidence and freshness:** FortiManager device-database configuration from the inventory snapshot. Hostname resolution uses the MCP host DNS resolver. Optional `live_route` evidence comes from the FortiGate routing monitor and shares a 30-second cache with `get_fortigate_settings`.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `ip` | string | Yes | Destination IPv4 or IPv6 address, or a hostname resolved with the MCP host's DNS (up to 4 addresses of the source's family are evaluated), for example 8.8.8.8 or www.example.com |
| `source_ip` | string | No | Source address of the flow; needed to evaluate policy routes and SD-WAN rules with source conditions |
| `source_interface` | string | No | Ingress interface or zone; derived from source_ip ownership when omitted |
| `protocol` | string | No | tcp, udp, sctp, icmp, icmpv6 or an IP protocol number; rules with a protocol condition stay tentative when omitted |
| `destination_port` | integer | No | Destination port for rules with a port range |
| `source_port` | integer | No | Source port for policy-route source-port conditions; matching restricted rules remain tentative when omitted |
| `profile` | string | No | Limit to one FortiManager profile name |
| `adom` | string | No | Limit to one ADOM name |
| `device` | string | No | Limit to one managed FortiGate name; use the source-side FortiGate from resolve_ip_ownership |
| `vrf` | integer | No | Select one configured and installed routing instance, including zero |
| `vdom` | string | No | Limit to one VDOM name |
| `follow` | boolean | No | Walk the configured path through inventoried FortiGates. Read path.end before interpreting the last managed device; identify filtering from policies at each hop. Needs an unambiguous device/VDOM or source_ip. |
| `live` | boolean | No | Add active IPv4 or IPv6 routing-table evidence. Requires one concrete IP, an unambiguous inventoried `device` and explicit `vdom`. Use `profile` and `adom` to resolve a duplicate device name. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "ip": "10.30.0.20",
  "source_ip": "10.1.0.10",
  "destination_port": 443,
  "protocol": "tcp",
  "live": true,
  "follow": true
}
```

## Behavior and limits

Interface state and zone membership apply within one VDOM. A down interface cannot supply a connected, static, policy or SD-WAN egress in that VDOM. An interface with the same name in another VDOM is independent.

`resolve_route` applies FortiOS precedence to each device VDOM in scope: policy routes in sequence order, then SD-WAN rules when the destination is routed over SD-WAN, then connected/static routes by longest prefix, lowest distance and lowest priority. Only routes equal on all three criteria form an equal-cost tier. Administratively down interfaces are excluded, with a warning. Pass `source_ip`, `source_interface`, `protocol`, `destination_port` and `source_port` when known; missing rule conditions make the decision tentative. Hostnames are resolved with the host's DNS, and up to four same-family addresses have separate results under `other_addresses`.

Explicit `profile` and `adom` constrain every hop and the returned gateway owners. `device` and `vdom` select the starting point. When the only downstream owners are outside the selected scope, the walk ends at `scope_boundary`. Verify adjacency before expanding scope.

Each decision lists `next_hops`: inventoried FortiGate interfaces whose own address exactly matches a gateway, including an interface in another VDOM on the same device. With `follow: true`, supply a unique starting device scope or source-side ingress. Duplicate device names require `profile`/`adom`; overlapping VDOMs require `vdom` or an unambiguous ingress selector. The ordered `path.hops` preserve scope, interfaces, gateways, confidence and explanatory `notes`. The walk stops at ambiguity or a tentative decision before claiming a terminal outcome. `path.end` can be `not_resolved`, `scope_boundary`, `leaves_managed_network`, `local_gateway`, `destination_connected`, `no_route`, `blackhole`, `ambiguous_next_hop`, `tentative_decision`, `loop` or `max_hops`.

Read `path.end` before interpreting `last_managed_device`. An unowned gateway marks the boundary of visible inventory; it does not establish the internet edge or successful delivery. Check carrying policy and web filtering at every relevant hop. Dynamic routes, live SD-WAN health, NAT translations and return routing need separate evidence.

The followed trace is bounded to eight managed hops. It does not evaluate per-hop policy, security inspection, NAT, or the return path. See the [traffic flow guide](../use-cases.md#example-1-find-a-block-across-two-firewalls) for the reads that complete an investigation.

### Routing instances and comparison

`vrf` selects a virtual routing and forwarding instance. Zero selects the default instance explicitly. Interfaces without a reported instance default to zero. A static route without an explicit instance uses its outgoing interface when known, otherwise zero. For an SD-WAN zone with known enabled members, only instances with matching members can use the zone route. If a VDOM has several configured instances and the selector is omitted, the tool withholds that VDOM's configured decision and warns about ambiguity. A followed path can stop at `ambiguous_vrf` or `vrf_boundary`. The selector applies to every managed hop. Check transitions between different local VRF numbers separately.

With `live: true`, read `comparison` alongside the configured decisions and monitor rows. It identifies the destination, manager, ADOM, device, VDOM and routing instance, with `configured_at` for the inventory snapshot and `installed_at` for the monitor read. Cache hits preserve the original read time. A `match` means the same prefix and set of interface/gateway pairs. A `different` result lists `prefix` or `next_hops` in `differences`. Check dynamic routing, installation state and timestamps before attributing a cause. Missing evidence, ambiguous selections, stale data, partial reads and unsupported forwarding decisions produce `inconclusive`. The comparison does not establish traffic delivery or compare route metrics.

With `live: true`, `live_route.matches` shows the longest matching prefix and all reported next hops per routing instance (`vrf`). `equal_cost: true` marks distinct hops with the same reported route type, distance, metric and priority within that prefix and VRF. The monitor can report routes with unequal costs for the same prefix. Missing routing-instance or cost fields, or unreadable rows, can yield `status: partial`. A hostname or missing `device` or `vdom` makes a live request invalid. If the device cannot be uniquely resolved, the VDOM is absent from inventory, or the monitor read fails, `live_route.status` is `unavailable` and the result retains configured evidence. An available empty result means no matching prefix appeared in the monitor response. Firmware and permissions affect monitor coverage. Without a selector, keep reported instances separate. Confirm source-based routing, live SD-WAN policy and return routing independently. [Fortinet monitor reference](https://ansible-galaxy-fortios-docs.readthedocs.io/en/latest/fortios_monitor_fact.html) · [Fortinet routing concepts](https://docs.fortinet.com/document/fortigate/7.4.3/administration-guide/139692/routing-concepts)

## Related tools

[`lookup_firewall_policy`](lookup_firewall_policy.md), [`get_routing_neighbors`](get_routing_neighbors.md), [`get_fortigate_settings`](get_fortigate_settings.md), [`investigate_traffic`](investigate_traffic.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
