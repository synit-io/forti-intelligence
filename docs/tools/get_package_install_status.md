# `get_package_install_status`

Check whether FortiManager reports a device policy package as installed, modified, or unknown. A failed target read reports `status: "unknown"` with an `error` field and is retried on a later call.

**Evidence and freshness:** FortiManager stored package status; shares the five-minute package-status cache with web-filter checks.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | One VDOM. Omit for up to 48 inventoried VDOMs, or root if no VDOMs are known. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root"
}
```

## Behavior and limits

Returns profile, ADOM, device, `config_status`, `install_status` and `truncated`. The device-wide `config_status` remains available when you select one VDOM. An empty `vdom` reads every inventoried VDOM, capped at 48; unlike most device monitor tools, it does not restrict the read to `root`.

Rows naming a different device or VDOM, conflicting target labels and transport-only success messages cannot establish this target’s status. This is stored installation state, not the FortiGate's running checksum. An assigned package does not establish that its current revision is installed.

Use this check when a configured policy and live lookup differ, several candidate packages remain, or a web-filter result reports a modified package. Keep configuration and live evidence separate while resolving that discrepancy.

Use [device revision metadata](compare_configuration_revisions.md) to check two revision IDs separately from the package installation state.

For a fleet summary, [maintenance exceptions](inventory_status.md#review-maintenance-exceptions) checks the first four inventoried VDOMs per device when `packages` is selected. Use this tool to investigate individual targets.

## Related tools

[`lookup_firewall_policy`](lookup_firewall_policy.md), [`get_package_history`](get_package_history.md), [`check_web_filter`](check_web_filter.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
