# `get_routing_neighbors`

Which peer supplied this network, which path did BGP select and what route is active? Start with the exact network prefix and routing instance (VRF). Leave `peer` out of the first call so you can see competing paths.

FortiManager reads current FortiGate monitors. Successful reads can be reused for 30 seconds. The samples can have different timestamps.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate. Taken from inventory when omitted. |
| `device` | string | Yes | Managed FortiGate name as shown in `inventory_status`. |
| `vdom` | string | No | VDOM; root when omitted |
| `peer` | string | No | Exact neighbor IP. For BGP paths this matches `learned_from`. A router ID or next hop cannot identify the peer. |
| `prefix` | string | No | Exact network in CIDR form, such as `10.30.0.0/24` or `2001:db8:30::/48`. Clear host bits. Only this input adds path and active-route reads. |
| `family` | string | No | `ipv4` or `ipv6`. The prefix or peer supplies the family when omitted. Otherwise filters default to IPv4. All three inputs must agree. |
| `vrf` | integer | No | One routing instance from 0 to 511. Zero selects VRF 0. Omit to keep reported instances separate. |

Any filter requires a unique inventoried device and VDOM. Use literal IPs without zone suffixes or IPv4-mapped IPv6 addresses. [FortiOS 7.6.1 expanded the VRF range](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/72202/extended-vrf-id-range-for-enhanced-network-scalability-7-6-1). Check the device release before using a higher ID.

## Example

Compare all paths to one network on a fictional FortiGate.

```json
{
  "profile": "fmg",
  "adom": "test-adom-fleet",
  "device": "edge-0000",
  "vdom": "root",
  "prefix": "10.30.0.0/24",
  "vrf": 0
}
```

In the [synthetic comparison](../forti-intelligence-review.md#phase-6-verification), both peers are `Established`. BGP reports the path from `192.0.2.2` as selected. Its next hop `192.0.2.20` also appears on the active BGP route through `wan2`. Local preferences are 110 and 90. Those values alone cannot establish why BGP chose that path.

To check the expected peer on its own, add its address.

```json
{
  "profile": "fmg",
  "adom": "test-adom-fleet",
  "device": "edge-0000",
  "vdom": "root",
  "peer": "192.0.2.1",
  "prefix": "10.30.0.0/24",
  "family": "ipv4",
  "vrf": 0
}
```

Here `selection` is `not_selected` for that peer. The active route via `192.0.2.20` remains visible. A peer filter never removes a competing protocol or gateway from `installed_routes`.

## Behavior and limits

- **Overview.** Omit all four filters to keep the original `bgp_neighbors`, `ospf_neighbors` and `sdwan_sla` samples. For detailed probes, link counters and session egress, see [SD-WAN status](get_sdwan_status.md).
- **Filtered neighbors.** Any filter skips SLA reads. IPv4 checks BGP and OSPF neighbors. IPv6 checks BGP neighbors only. A peer filter matches the neighbor address for each protocol. Without a prefix, the tool stops here.
- **Exact prefix.** The tool adds discovered `bgp_paths` and `installed_routes` for the same network and prefix length. When paths identify peers, it narrows the BGP neighbor list to those addresses before limiting rows. With no identified peer, it keeps the filtered neighbor list. An OSPF adjacency alone cannot identify the source of a route. For the longest matching route to a host, use [`resolve_route`](resolve_route.md) with `live: true`.

### Read the evidence

| Question | Evidence and limits |
| --- | --- |
| Is the session up? | `peer_state` requires a unique BGP neighbor with the same address and VRF. An established session alone tells you nothing about a particular prefix. |
| Was a path discovered or received? | A path may report `learned_from`, `next_hop`, origin, AS path, local preference, MED or weight. `received` requires an explicit path flag. A discovered path is insufficient to reconstruct all updates before import policy. |
| Did BGP select it? | `selected` records the reported best-path flag. For one VRF, `selection` is `selected` if any matching path won, `not_selected` if all explicitly lost, or `no_matching_path` for a complete empty result. Incomplete path data or paths across VRFs give `unknown`. |
| Is a route active? | Check `installed_routes` for the protocol, interface, gateway and reported costs. `active_next_hop_match` compares a path’s next hop to active BGP gateways in that VRF. Recursive resolution and shared gateways limit that comparison. Only an explicit path flag sets `installed`. Neither observation proves packet delivery. |
| Was it advertised? | `advertised` requires an explicit flag. It cannot identify an outbound peer. Verify the destination peer separately on FortiGate. |

Missing path flags are `null`. A missing VRF stays unknown. Such rows cannot participate in joins and are excluded when a VRF is requested. An explicit VRF on the enclosing table can supply the scope. Conflicting labels, multiple response tables or incomplete pages leave a gap. A conflicting protocol label prevents a gateway match.

Check `partial`, `errors` and the original `read_at` per successful source. Filtered results report `source_status` for each requested monitor. `available` can include an empty list. `partial` means some evidence is missing or unreliable. `unavailable` means the source could not be used. Each filtered list returns at most 32 matching rows. Narrow paths by peer or VRF if a list was cut short. Only VRF can narrow the active routes for that prefix. Absence from a partial response cannot establish absence on the firewall.

[Fortinet’s monitor reference](https://ansible-galaxy-fortios-docs.readthedocs.io/en/latest/fortios_monitor_fact.html) lists discovered paths and active routes. The path monitor can return an entire routing table even for a single prefix. The server filters locally and retains its response size limits. Per-peer received and advertised route reads have not been verified through these monitors. Follow [Fortinet’s BGP checks](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/55339/troubleshooting-bgp) for the correct VDOM, VRF, family and peer. [Received routes](https://community.fortinet.com/fortigate-3/technical-tip-how-to-check-bgp-advertised-and-received-routes-on-a-fortigate-98156) can depend on existing soft reconfiguration. The MCP makes no changes.

## Related tools

[`resolve_route`](resolve_route.md), [`get_fortigate_settings`](get_fortigate_settings.md), [`get_vpn_status`](get_vpn_status.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
