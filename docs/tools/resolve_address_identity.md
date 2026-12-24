# `resolve_address_identity`

Find exact current IP bindings in DHCP, ARP, FSSO and firewall-user records, including shared addresses.

**Evidence and freshness:** Live FortiGate monitor reads through FortiManager; not cached.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | VDOM; root when omitted |
| `ip` | string | Yes | IPv4 or IPv6 address to look up in DHCP leases, ARP, FSSO and firewall user tables |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "ip": "10.1.0.10"
}
```

## Behavior and limits

The response identifies the effective profile, ADOM, device and VDOM. The default VDOM is `root`. A conflicting device, VDOM or mixed-scope response excludes that entire source before caching. Check `partial` and `errors` before interpreting missing records. The `read_at` map gives the original read time of each successful monitor source.

Supply a single IPv4 or IPv6 address without a prefix or zone. Invalid input fails before monitor reads. Equivalent IPv6 spellings and IPv4-mapped addresses compare by their address value. The search ignores comments, nested metadata and partial strings.

`matches` groups exact bindings by source and retains each matching row, including multiple users of a shared address. Check the canonical `ip`, `matched_field` and available source details. DHCP can include hostname, MAC, interface and expiry. ARP can include MAC, interface and state. FSSO and firewall-user rows can include names and authentication details. These are selected fields. Other appliance data is omitted.

Each failed source is listed under `errors`; other sources still return. Review failures alongside an empty `matches` entry.

This is current identity evidence, not connected-subnet ownership or a historical assignment. Empty records do not prove the address was never used. Start with `resolve_ip_ownership` when the relevant device is unknown.

## Related tools

[`resolve_ip_ownership`](resolve_ip_ownership.md), [`get_firewall_sessions`](get_firewall_sessions.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
