# Tool reference

Tool availability is configurable through [`server.tools`](../configuration.md#enable-or-disable-mcp-tools). Only enabled tools are advertised and callable; internal operations of enabled combined tools remain independent.

Forti Intelligence provides 33 read-only MCP tools. Each page documents its inputs, example call, evidence source, freshness, and limits. The live tool descriptions and schemas remain authoritative for your running server.

Start with the [investigation guide](../use-cases.md) for task-oriented examples. For setup and appliance permissions, see [configuration and deployment](../configuration.md). Operators can trace completed tool calls using the [MCP audit records](../operations.md#mcp-audit-records).

## Traffic, ownership, and routing

Start with the exact source, destination, protocol and ports when known. Check `path.end` before naming a blocking rule. For `local_in` or `local_out`, verify the firewall’s own services and possible translation. For multiple exits or tentative forwarding, keep candidate policies separate.

| Tool | When to use it |
| --- | --- |
| [`investigate_traffic`](investigate_traffic.md) | Trace a configured path, check [local firewall traffic](investigate_traffic.md#investigate-local-traffic) or follow historical translations through verified logs. |
| [`resolve_ip_ownership`](resolve_ip_ownership.md) | Find the FortiGate interfaces whose configured networks contain an IP address. Start here when the site, device, or VDOM is unknown. |
| [`resolve_route`](resolve_route.md) | Follow the configured path or compare it with the installed route for one destination IP, FortiGate and VDOM. |
| [`get_fortigate_interfaces`](get_fortigate_interfaces.md) | Inspect interfaces and zones with optional live link counters. |
| [`get_sdwan_status`](get_sdwan_status.md) | Compare member preference, link counters, target health and observed session egress. |
| [`get_routing_neighbors`](get_routing_neighbors.md) | Check BGP, OSPF and SD-WAN health. Supply an exact prefix to compare BGP paths, peer state and active routes by VRF. |
| [`get_nat_for_flow`](get_nat_for_flow.md) | Check IPv4 central SNAT and family-specific pool and VIP candidates. IPv6 central SNAT remains unverified. |
| [`get_firewall_sessions`](get_firewall_sessions.md) | Find current sessions for a flow or policy and check reported translations, indeterminate rows and sample limits. |
| [`resolve_address_identity`](resolve_address_identity.md) | Find exact current IP bindings in DHCP, ARP, FSSO and firewall-user records, including shared addresses. |

## Policies, installation, and inspection

| Tool | When to use it |
| --- | --- |
| [`lookup_firewall_policy`](lookup_firewall_policy.md) | Find the first matching policy for a flow or ping and compare it with live lookups for the same protocol. |
| [`list_firewall_policies`](list_firewall_policies.md) | Review the policy rows behind a decision, including UUID, address translation, logging and inspection references. |
| [`list_policy_objects`](list_policy_objects.md) | Inspect address, service, VIP, IP pool, or other firewall objects referenced by a policy. |
| [`get_policy_inspection`](get_policy_inspection.md) | Compare a rule’s configured application control, IPS, DNS and antivirus actions with optional traffic and inspection events. |
| [`get_policy_usage`](get_policy_usage.md) | Check live counters and trace typed dependencies through groups to policies and install targets. |
| [`get_package_install_status`](get_package_install_status.md) | Check whether FortiManager reports a device policy package as installed, modified, or unknown. |
| [`get_package_history`](get_package_history.md) | Compare inventory package identity, stored installation state, device configuration state, and readable device revision IDs and times. |
| [`compare_configuration_revisions`](compare_configuration_revisions.md) | Verify two device revision IDs and follow the FortiManager Revision Diff steps. The tool cannot read the changes. |
| [`rate_url`](rate_url.md) | Get the FortiGuard category of a concrete URL once, then reuse it for every filtering FortiGate on the path. |
| [`check_web_filter`](check_web_filter.md) | Check URL rules, category actions and profile usage for a specific package, table and rule, or compare profiles across a wider scope. |
| [`get_ssl_ssh_profile`](get_ssl_ssh_profile.md) | Inspect the SSL/SSH profile referenced by the policy carrying a website or encrypted flow. |

## Inventory and appliance state

| Tool | When to use it |
| --- | --- |
| [`inventory_status`](inventory_status.md) | Page through inventory or [review maintenance exceptions](inventory_status.md#review-maintenance-exceptions) with optional checks. |
| [`refresh_inventory`](refresh_inventory.md) | Request a fresh snapshot after a known change or on request. Continue with `inventory_status`. |
| [`get_fortigate_settings`](get_fortigate_settings.md) | Read a supported FortiGate monitor or CMDB resource when focused tools leave a specific operational question unanswered. |
| [`get_fortimanager_status`](get_fortimanager_status.md) | Inspect FortiManager system status, tasks, device-management records, or package state through a supported read-only resource. |
| [`get_vpn_status`](get_vpn_status.md) | Check IPsec and SSL-VPN state, or compare one tunnel’s selectors and active associations with a flow, route and policy. |
| [`get_device_health`](get_device_health.md) | Check resource use, session capacity and HA state on one device or member. |
| [`get_ha_status`](get_ha_status.md) | Check HA roles and see whether comparable member checksums match, differ or remain unknown. |

## FortiAnalyzer evidence

| Tool | When to use it |
| --- | --- |
| [`fortianalyzer_status`](fortianalyzer_status.md) | Check a configured FortiAnalyzer connection and its system status before investigating analyzer-specific failures. |
| [`map_analyzer_device`](map_analyzer_device.md) | Check whether a serial maps to one verified logged name in the analyzer ADOM. |
| [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md) | Retrieve traffic, security or event logs in a bounded window. Check task completion and page readability separately. |
| [`count_fortianalyzer_logs`](count_fortianalyzer_logs.md) | Get a bounded count with its actual search window, warnings and optional deny, web-filter or IPS focus. |
| [`get_log_receipt`](get_log_receipt.md) | Check whether FortiAnalyzer has recent log-receipt evidence for a device before interpreting an empty search. |
| [`get_fortianalyzer_data`](get_fortianalyzer_data.md) | Read analyzer device lists, filter fields, existing task state, reports, events, or incidents when a focused tool does not cover the required resource. |

[Project overview](../../README.md) · [Example assistant instructions](../../SYSTEM.md)
