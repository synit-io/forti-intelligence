# `lookup_firewall_policy`

Find the configured first-match policy for a flow and compare it with bounded live FortiGate lookups.

**Evidence and freshness:** FortiManager policy/object configuration plus live policy lookup through the FortiManager proxy; live tuples are cached for 30 seconds.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile name; all inventoried FortiManager profiles are searched when omitted |
| `adom` | string | No | Limit candidates to one ADOM |
| `device` | string | No | Limit candidates to one managed FortiGate name |
| `vrf` | integer | No | Select one configured routing instance for interface and egress matching |
| `vdom` | string | No | Limit candidates to one VDOM; overlapping VDOMs remain separate when omitted |
| `source_ip` | string | Yes | Source IPv4 or IPv6 address of the flow |
| `destination_ip` | string | Yes | Destination IP address or FQDN; FQDNs use the MCP host's DNS. Up to 16 addresses matching the source IP family are evaluated. |
| `source_port` | integer | No | Source port for configured service constraints and live lookup. Constrained services remain tentative when omitted. Omit for ICMP, ICMPv6, GRE and ESP. |
| `destination_port` | integer | Conditional | Destination port, 1-65535. Omit for ICMP, ICMPv6, GRE and ESP. |
| `protocol` | string | No | tcp, udp, sctp, icmp, icmpv6, gre, esp, any, or an IP protocol number 1-255. Omitted or any evaluates TCP and UDP separately. |
| `icmp_type` | integer | No | ICMP or ICMPv6 message type, 0–255, when known. |
| `icmp_code` | integer | No | ICMP or ICMPv6 message code, 0–255, when known. |
| `source_interface` | string | No | Ingress interface or zone name when inventory cannot infer it, for example for routed sources |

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
  "destination_port": 443,
  "protocol": "tcp"
}
```

## Behavior and limits

Each destination address and protocol gets its own forwarding check, including when a source lies outside all connected subnets. A conflicting device or VDOM, truncated live response, or ambiguous live policy ID cannot confirm a configured decision.

If the interface, zone or route read failed for a candidate, `complete` is false. Matching policies are tentative. With no match the decision is `unknown` and `inconclusive`. Other verified devices and VDOMs keep their own verdicts. Check `inventory_status` for the failed stage and retained table times.

Package assignments and policy install targets inherit VDOM limits from every nested device group. A conflicting VDOM excludes that membership path.

Use `vrf` to select the routing instance for configured interface and egress matching. A VDOM with multiple configured instances requires a selection. The FortiGate live lookup uses the selected ingress interface. Compare `live_lookups[].agreement`, `configured_package`, policy IDs and `read_at` with the inventory snapshot time, matching device, VDOM, VRF, destination and protocol. A cache hit retains the original read time.

The lookup first uses refreshed managed-FortiGate interface addresses, canonical networks/subnets, and device-zone membership to identify candidate FortiGates, source/destination interfaces or zones, ADOMs, and policy-package targets, including direct and nested FortiManager device-group membership. `destination_ip` may be a literal address or an FQDN. FQDNs are resolved with the host system's DNS resolver, CNAME targets are recorded when available, duplicate A/AAAA results are removed, and each selected address is evaluated independently. A DNS failure is returned as a lookup error.

For example, this request automatically selects the inventoried FortiGate and ADOM whose interface contains `10.0.0.42` (such as `10.0.0.0/24`) and derives the source interface:

```json
{
  "source_ip": "10.0.0.42",
  "destination_ip": "8.8.8.8",
  "destination_port": 53,
  "protocol": "udp"
}
```

For each address and protocol the lookup uses the same [configured forwarding calculation](resolve_route.md) as the route trace. It considers policy routes, SD-WAN, interface state and more specific routes even on a connected subnet. A simple connected match can omit `routing`. Overlapping VDOMs remain separate. Supply the actual ingress interface for a routed source. A zone label on that interface does not add its siblings.

```json
{
  "profile": "fmg-prod",
  "adom": "test-adom-primary",
  "device": "branch-1",
  "source_ip": "10.0.0.42",
  "destination_ip": "dns.example.com",
  "destination_port": 53
}
```

The live FortiOS lookup always sends the ingress interface as `srcintf`, never a zone: FortiOS rejects a zone name with HTTP 400, which FortiManager relays as `code -6: Invalid url`. An explicit physical ingress interface can also be used for a routed source outside its subnet. Zones are used only for static policy matching, and each live result reports the interface and its `source_zone`. An explicit `source_interface` that names a zone is resolved to the member interface holding the source address. The lookup selects the IPv4 or IPv6 policy package automatically, resolves static address groups, VIPs, and service objects, and returns uncertainty warnings for dynamic/FQDN/interface-derived objects. If neither IP matches a known interface subnet, it transparently falls back to all inventoried devices and marks that resolution explicitly.

One assignment must match both the device (directly or through a group) and the applicable VDOM. A package without members is unassigned. If assignment cannot be verified, known targets remain tentative, group targets may be missing, and a non-match gives `unknown`.

Read `decisions` per profile, ADOM, device, VDOM, package, destination and protocol. `matches` preserves evaluation order and `position`. A matched policy and its decision identify the originating `table` (`policy` or legacy `policy6`). Pass its full `package` path, `table` and `policy_id` within the same device and VDOM to [check_web_filter](check_web_filter.md). A verified assignment with complete reads and no match can yield a likely `implicit_deny`. When `complete` is false, a missing match proves nothing.

- **Forwarding.** A tentative route cannot exclude policies by fallback egress. Multiple possible exits also prevent a unique choice. When the first candidate has `uncertain_egress`, no rule gets `first_match` for that decision. The action is `unknown` and confidence is `inconclusive`. Resolve the condition or check installed forwarding.
- **Local traffic.** An exact firewall address can indicate `local_in` or `local_out`. The server skips configured and live transit policy selection for that flow. Use [local mode](investigate_traffic.md#investigate-local-traffic) to check service access, local rules and possible address translation.
- **Addresses.** IPv4 and IPv6 policy columns are evaluated separately, including the legacy `policy6` table for IPv6. Excluded group members and policies installed only elsewhere are skipped. A verified device and VDOM mapping takes precedence over the ADOM default. Unresolved overrides stay tentative.
- **Virtual IPs.** The lookup checks ingress and, for port forwarding, protocol and external port. An omitted protocol or `any` evaluates TCP and UDP separately. One configured target can inform egress. A range cannot select its first address as evidence. In [a current trace](investigate_traffic.md#trace-a-current-flow), observed destination NAT takes precedence over configured targets for routing. See [Fortinet's static VIP examples](https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/510402/static-virtual-ips).
- **Services.** ADOM definitions take precedence over built-ins. Custom TCP, UDP and SCTP services support destination and source ranges such as `443:1024-65535`, including groups and negation. Missing required source ports, unresolved internet services, users, groups and schedules keep a match tentative.

For GRE (`gre` or `47`) and ESP (`esp` or `50`), omit both ports. The service matches IP protocol numbers and sends the live lookup without port parameters. Check live errors for appliance support. Other numeric protocols outside these and ICMP still require a destination port in this tool. Avoid substituting an invented port.

For ICMP, omit both ports and provide the message type and code when known, including a code of zero. An omitted type or code leaves services that restrict that value tentative. The name `icmp` follows the IP family of the flow. Explicit protocol numbers `1` and `58` select IPv4 ICMP and ICMPv6 respectively. The live request sends the specified ICMP type and code without ports. [Fortinet custom service reference](https://docs.fortinet.com/document/fortigate/7.6.3/cli-reference/198499981/config-firewall-service-custom) · [Fortinet policy lookup parameters](https://ansible-galaxy-fortios-docs.readthedocs.io/en/latest/fortios_monitor_fact.html#parameters)

Live FortiOS policy lookups run afterwards, at most four per call, each bounded to 10 seconds. Timed-out and skipped attempts are reported. Each answer compares its `policy_id` with the configured verdict in the same profile, ADOM, device, VDOM, destination and protocol. `agreement` is `agrees` or `differs` when exactly one configured package verdict exists, `ambiguous_configured_verdict` when several packages remain, or `no_configured_verdict` when none exists. Ambiguous packages are retained for an installed-package check; the first package is never selected as a substitute. Differences warn that installed state may differ from FortiManager.

The result always includes provenance (`profile`, ADOM, device, VDOM, package, policy ID), inventory timestamp, live lookup results, static matches, evaluated counts, and warnings. Nested FortiManager policy-package paths are preserved. A DNS response is capped at 16 same-family addresses per lookup to bound fan-out; excluded or untested addresses are listed explicitly.

## Related tools

[`resolve_ip_ownership`](resolve_ip_ownership.md), [`resolve_route`](resolve_route.md), [`list_firewall_policies`](list_firewall_policies.md), [`get_package_install_status`](get_package_install_status.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
