# `get_policy_usage`

Check live counters and trace direct and nested policy references by object name, type and address family.

**Evidence and freshness:** Uncached FortiGate policy monitor for hits, plus cached FortiManager ADOM policy tables for references.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | VDOM for live hit counts, root when omitted. Object references cover the entire ADOM. |
| `recursive` | boolean | No | Follow typed dependencies with `name` and `object_type`. Defaults to false. |
| `max_depth` | integer | No | Recursive group levels, 1–12. Defaults to 6. |
| `limit` | integer | No | Each recursive list, including live hits, defaults to 50 when omitted or nonpositive. Values above 200 use 200. |
| `policy_id` | integer | No | Limit live hit counts to this positive ID. For implicit deny (ID 0), search the traffic logs. |
| `object_type` | string | No | Select a supported reference type below. Requires `name`. Omit to check all supported fields. |
| `name` | string | No | Object name to find in the ADOM policy tables |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "policy_id": 44,
  "object_type": "firewall/address",
  "name": "branch-clients",
  "recursive": true
}
```

## Behavior and limits

The response identifies the effective profile, ADOM, device and VDOM. The default VDOM is `root`. A conflicting device, VDOM or mixed-scope response excludes that entire source before caching. Check `partial` and `errors` before interpreting missing records. The `read_at` map gives the original read time of each successful monitor source.

The `policy_id` response field is null when the filter is omitted. `hit_counts` preserves `hit_count`, `packets`, `bytes`, `last_used` and `last_session` separately. Missing counters stay unknown. A reported zero remains zero. `policy_id` narrows only the live hits. An aggregate cannot prove this incident tuple matched.

When `name` is set, `where_used` scans firewall, legacy IPv6, security, and proxy policy tables across the ADOM's packages. It lists references by package, table, policy ID, and matching fields. The server reads tables without executing a manager command.

`object_type` requires `name`. An unsupported type returns an input error. Omit the type for a broad search by exact name.

| Type | Direct policy fields searched |
| --- | --- |
| `firewall/address`, `firewall/addrgrp` | IPv4 source and destination addresses |
| `firewall/address6`, `firewall/addrgrp6` | IPv6 source and destination, including normalized legacy `policy6` fields |
| `firewall/service/custom`, `firewall/service/group` | Services |
| `firewall/ssl-ssh-profile` | SSL/SSH profile |
| `webfilter/profile` | Web filter profile |
| `application/list` | Application control list |
| `ips/sensor` | IPS sensor |
| `dnsfilter/profile` | DNS filter profile |
| `antivirus/profile` | Antivirus profile |
| `firewall/profile-group` | Security profile group |
| `firewall/vip`, `firewall/vip6` | Destination references in the corresponding address family |
| `firewall/ippool`, `firewall/ippool6` | Policy pool names, including legacy IPv6 `poolname` |

By default `where_used_scope` is `direct_policy_fields` and `recursive` is false. Individual objects and groups can share a policy column. Verify object definitions and group membership separately before planning a change.

`where_used_complete` is true only when a requested scan succeeds for every table. Without `name`, or when a table read fails, it is false. Successful references remain available alongside errors naming the failed profile, ADOM, package, and table. An incomplete empty result does not prove the object is unused.

### Trace a dependency

With `recursive: true`, read `dependencies` for group paths, including those without a policy match. Each `where_used` row links a `path` from the object through its groups to a package, policy table, ID, fields, status and install targets. A policy scope overrides package targets. An `exclude-member` entry is a dependency even though it removes members from a group. A disabled policy still references its objects.

Check `direct_complete` and `indirect_complete` separately. These describe reference coverage. An unreadable group member or exclusion makes indirect coverage incomplete. Check `partial` and `errors` for a separate hit counter limit or monitor failure. The scan covers same-family address groups, service groups and web, SSL/SSH, application control, IPS, DNS and antivirus references through profile groups. For actions on an assigned rule, see [policy inspection](get_policy_inspection.md). It inspects up to 1,000 objects per participating table. Duplicate names make references candidates. Failed reads, cycles, omitted group overrides and depth or result limits leave coverage gaps. Pools and profile groups have direct policy coverage only. Central NAT, VIP groups, other object tables and per-device overrides require separate review. Use [NAT mapping](get_nat_for_flow.md) for a specific flow.

Live counters remain separate because a device policy ID can appear in several packages or tables. Verify the installed revision and targets before attributing hits. Neither zero hits nor a search without references establishes safe deletion.

## Related tools

[`list_firewall_policies`](list_firewall_policies.md), [`list_policy_objects`](list_policy_objects.md), [`get_firewall_sessions`](get_firewall_sessions.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
