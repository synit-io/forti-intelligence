# `get_package_history`

Compare inventory package identity, stored installation state, device configuration state, and available device revision metadata.

**Evidence and freshness:** FortiManager inventory packages, stored package-status cache, and best-effort device/revision GET reads.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | ADOM that manages the FortiGate; taken from the inventory when omitted |
| `device` | string | Yes | Managed FortiGate name as shown in inventory_status |
| `vdom` | string | No | Limit package assignments and install status to one VDOM. Omit for all assignments and up to 48 inventoried VDOMs. |
| `package` | string | No | Policy package name. The device's assigned packages are used when omitted. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "package": "branch-policy"
}
```

## Behavior and limits

Package history includes direct and nested group assignments. When the device or assignment inventory cannot be verified, `package_scope_verified` is false and `errors` includes `package_scope`. Check inventory before interpreting an empty package list. Device and revision reads can still succeed. A supplied `vdom` must match the same assignment as the device or group. Nested group membership can narrow a device-wide assignment to one VDOM. Conflicting VDOMs along the same membership path exclude that path. Packages without members are excluded.

Returns package names and `oid` values, `install_status`, a short `device_record`, up to 100 `revisions` with IDs and available timestamps, and per-source `errors`. `oid` identifies the package object in FortiManager. Verify the installed revision separately. An unchanged ID alone cannot establish which rules are running.

A missing, ambiguous or conflicting device record leaves `device_record` empty and adds a device error. The other reads can still supply evidence.

A FortiManager release can reject the device revision GET. The tool reports that gap while preserving other fields. It does not request install history timestamps that require an exec call.

Use [revision comparison](compare_configuration_revisions.md) to check two IDs and get the manual Diff steps. The server omits revision contents, comments and administrator names from this summary.

The name describes the available history evidence; this is not a complete installation audit or the FortiGate running checksum. Use it to investigate a specific configuration/live discrepancy, and state unsupported revision detail explicitly.

## Related tools

[`get_package_install_status`](get_package_install_status.md), [`lookup_firewall_policy`](lookup_firewall_policy.md), [`get_fortimanager_status`](get_fortimanager_status.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
