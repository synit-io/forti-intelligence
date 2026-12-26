# `inventory_status`

Find a device, page through assignments or review maintenance exceptions across a fleet.

**Evidence and freshness:** The default view uses the latest background FortiManager snapshot. Only explicit `checks` in the exceptions view request additional reads. Neither view starts a refresh.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `view` | string | No | `inventory` (default) or `exceptions` |
| `profile` | string | No | One FortiManager profile. The exceptions view also supports FortiAnalyzer profile metadata. |
| `checks` | array | No | Exceptions only. Select one or more distinct values from `packages`, `ha`, `logging`, `support`, `certificates` and `monitor`. Requires one manager profile and ADOM. |
| `log_profile` | string | Conditional | Explicit analyzer profile for `logging` |
| `log_adom` | string | Conditional | Explicit analyzer ADOM for `logging` |
| `receipt_minutes` | integer | No | Only for `logging`. Flag last receipt older than this many minutes, 1–10080. Default 60. |
| `expiry_days` | integer | No | Only for `support` or `certificates`. Flag expiry within this many days, 1–365. Default 30. |
| `certificate_vdom` | string | No | Only for `certificates`. One inventoried VDOM. Default `root`. |
| `adom` | string | No | Limit to one ADOM name |
| `device` | string | No | Exact FortiGate name. Combine with profile and ADOM to distinguish duplicate names. |
| `limit` | integer | No | Maximum rows per collection. Default 50, maximum 100. The server may shrink a page to fit the result limit. |
| `offset` | integer | No | Start at zero. For later pages use the value in `next` with its `snapshot_at`. |
| `snapshot_at` | string | Conditional | Exact generation timestamp from `next`. Required with a nonzero offset. |
| `include_interfaces` | boolean | No | Include every device's interface list (large). Prefer resolve_ip_ownership or get_fortigate_interfaces for one device. |
| `include_routes` | boolean | No | Include every device's configured static routes, policy routes, and SD-WAN (large). Prefer resolve_route for one destination. |
| `include_raw` | boolean | No | Include the raw appliance records (large). Parsed fields already carry the evidence; leave false unless a field is missing. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network"
}
```

## Behavior and limits

The default `inventory` summary includes ADOMs, devices and VDOMs, device groups, policy-package associations, snapshot time, refresh state, offline devices, and refresh errors. Interfaces, configured routes, and raw records are opt-in because they can be large.

A profile, ADOM or device absent from the published inventory returns a scope error. A device filter keeps its own assignments and relevant errors. It excludes the ADOM-wide package lists. The profile summary still describes the whole profile. Check the names and the last refresh before concluding that the scope has no devices.

A profile is `stale` when an ADOM-level inventory read fails. A failed device read sets `data_error`. Check `data_as_of` for interfaces, `routes_as_of` for static routes, `policy_routes_as_of` for policy routes and `sdwan_as_of` for SD-WAN. A new device record must have the same nonempty serial and scope to inherit earlier evidence. Missing zone membership is unknown after a failed read. Check `failed_zone_vdoms` and `failed_route_vdoms` for affected VDOMs. An offline FortiGate is informational and does not make the profile stale; FortiManager can still serve its device database.

For an offline device, `data_source: retained` means the server reused earlier interface or routing data. A failed zone read can leave fresh interfaces marked `fortimanager_database`. Check `unavailable_devices[].status_as_of` for the last reported outage. A notice with `stale: true` came from an earlier device list after discovery failed or an ADOM was skipped. It remains in the count. Verify current connectivity separately. A fresh device list replaces earlier notices for its scope.

Errors preserve the failed stage, kind, FortiManager code or HTTP status, request path without query values, retry attempts, retryability, and an operator hint. `attempts` includes the initial attempt and transient retries for the failed read. An HTTP 403 by itself does not establish a FortiManager code or the cause of the denial. Inspect those details before treating a missing device or old record as absence.

### Following a large inventory

1. Start with the narrowest known scope. For one firewall, add `"device": "Branch-FW"` to the example. For a fleet check, compare `totals` with the collections returned. `returned` counts devices on this page.
2. Pass the entire `next` object as the arguments to `inventory_status`. Keep the scope, options and requested page size unchanged. The returned `limit` can be smaller to fit the server byte cap. One offset advances through devices, profiles, ADOMs, errors, offline notices and separately paged assignments in parallel. **Continue until `next` is absent**, even if a page contains no devices.
3. If `restart_required` is true, discard earlier pages. Read `restart_reason` and start again with `next`. The server does not keep old snapshots for paging.

Small assignment lists stay on their original ADOM or device. When `assignments_paged` is true, read `assignments` across all pages instead. Each row has a profile, ADOM, `kind` and `name`. `adom_package` records package metadata. `package_member` identifies a configured scope member and VDOM. `device_group`, `device_package` and `package_target` describe device associations, with a VDOM on scoped targets. `totals.assignments` counts these entries, including entries kept inline on small results. Missing inline lists on a paged result cannot establish an empty assignment.

A single detailed record can exceed the server cap even at `limit: 1`. Omit raw data, interfaces and routes and use the focused tools for details.

When routing data is included, available SD-WAN probe destinations and rule health check names describe configuration. See [SD-WAN status](get_sdwan_status.md) for measured health.

## Review maintenance exceptions

Start with `{"view":"exceptions"}` for a snapshot-only review. Add `profile`, `adom` or `device` to narrow it. Omit interface, route and raw options. `profiles` lists profile names, products, effective defaults, allowed ADOMs, whether the profile has an ADOM allowlist, configured analyzer time zones and available refresh state. A missing `timezone` means no appliance zone is configured. Verify it before comparing log windows. A FortiAnalyzer-only setup can report profile metadata without manager inventory. No endpoint URLs, credentials or raw error text are returned.

Read `exceptions[].findings` for `offline`, `last_known_offline`, `retained` and `out_of_sync`. A stale outage notice reflects an earlier device list. Compare `status_as_of` and `data_as_of`. Missing or unfamiliar configuration status stays `unavailable`. Use the default view to investigate discovery failures or individual table timestamps.

For additional evidence, choose only the relevant checks. This synthetic example requests log receipt, support dates, public certificate dates and monitor access for one firewall.

```json
{
  "view": "exceptions", "profile": "fmg", "adom": "test-adom-fleet",
  "device": "edge-0000",
  "checks": ["logging", "support", "certificates", "monitor"],
  "log_profile": "faz", "log_adom": "test-adom-logs", "receipt_minutes": 60,
  "certificate_vdom": "root", "expiry_days": 30
}
```

| Check | Evidence, scope and limits |
| --- | --- |
| `packages` | [Stored install status](get_package_install_status.md) for the first four inventoried VDOMs, cached up to five minutes. `package_out_of_sync` flags a reported change. Further targets or unknown states leave a gap. |
| `ha` | Device-wide [high availability](get_ha_status.md) peers and checksums, cached up to 30 seconds. Only comparable mismatches raise `ha_mismatch`. |
| `logging` | One analyzer device list and one [receipt](get_log_receipt.md) collection per page, cached up to five minutes. The serial must identify a unique logged name. `logging_gap` means an old receipt at `read_at` or a missing row. A missing row is also unavailable. Neither proves traffic loss. |
| `support` | Device-wide [FortiCare support metadata](https://community.fortinet.com/fortimanager-27/technical-tip-verify-fortiguard-service-status-of-managed-fortigates-through-fortimanager-api-222941) from the license monitor, cached up to 30 seconds. Only `forticare.support.*.expires` contributes, separate from FortiGuard subscriptions. |
| `certificates` | Uncached [available certificate monitor](https://community.fortinet.com/support-forum-92/monitor-local-ssl-certificates-with-prtg-194756) in the selected VDOM only. Uses [`valid_to`](https://github.com/bluecmd/fortigate/blob/master/update-fortigate-cert) when available. The linked parser uses global scope. This tool requests one VDOM. Verify the device’s VDOM coverage and response format. The summary omits names, subjects, certificate bodies and key material. |
| `monitor` | One uncached device-wide system status read. `readable` proves only that this monitor returned a recognizable sample. |

`observations` is keyed by device. Expiry summaries give counts and the earliest reported expiry. They distinguish dates at or before the read time (`support_expired`, `certificate_expired`) from upcoming dates inside the threshold (`support_expiring`, `certificate_expiring`). A date alone cannot establish which certificate is in use. Unsupported responses, insufficient access and ambiguous records leave `unavailable` checks. Review `partial` and `refresh_failures` before treating an empty list as meaningful.

Paging advances over scanned devices, including healthy devices. The default limit is 50, capped at 100, or **five devices per page with checks**. `page_counts` covers this page only. Compare `scanned` and `total_devices`, and follow `next` unchanged even on an empty page because profiles and refresh failures also page. If `restart_required` is true, discard earlier pages and start over with `next`. The cursor pins the inventory snapshot. Live readings may change across pages.

## Related tools

[`refresh_inventory`](refresh_inventory.md), [`resolve_ip_ownership`](resolve_ip_ownership.md), [`get_fortigate_interfaces`](get_fortigate_interfaces.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
