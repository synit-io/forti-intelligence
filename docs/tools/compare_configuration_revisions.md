# `compare_configuration_revisions`

Check whether FortiManager reports two device revision IDs and their timestamps before opening Revision Diff. **This tool cannot compare configuration contents.**

**Evidence and freshness:** One uncached FortiManager device revision metadata GET, plus the current inventory for device, VDOM and optional package assignment. No revision checkout, export or installation task is run.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `profile` | string | No | FortiManager profile. Omit only when the device scope identifies one manager. |
| `adom` | string | No | Manager ADOM. Omit only when inventory resolves the device uniquely. |
| `device` | string | Yes | One inventoried FortiGate. |
| `vdom` | string | Yes | One inventoried VDOM for the manual review. Revision IDs are device-wide. |
| `from_revision` | integer | Yes | Positive device revision ID for the baseline. |
| `to_revision` | integer | Yes | Different positive revision ID for the same device. |
| `package` | string | No | Check the current package assignment for this device and VDOM separately. |
| `policy_id` | integer | No | Positive policy ID to inspect in the manual comparison. |

## Example

```json
{
  "profile": "example-fmg",
  "adom": "test-adom-branch",
  "device": "branch",
  "vdom": "root",
  "from_revision": 7,
  "to_revision": 8,
  "package": "branch-policy",
  "policy_id": 44
}
```

## Behavior and limits

- `comparison: "metadata_only"` means each requested ID appeared once on the readable page. The `from` and `to` objects include `created_at` only when a timestamp was readable. `read_at.revision` records the manager read.
- `comparison: "unavailable"` means one or both IDs could not be verified. Inspect `errors` for permission failures, duplicate IDs, mismatched scope or a full 100-row page. An absent ID on this page does not prove that the revision is missing.
- `partial` remains true and `changes` remains null. Neither result establishes whether a rule, object or route changed. A policy ID is a review target only. `currently_assigned` describes the present inventory. Verify [stored installation state](get_package_install_status.md) separately.

The existing device revision GET has no verified contract for reading historical contents. The [documented API checkout](https://how-to-fortimanager-api.readthedocs.io/en/latest/007_device_management/007_device_management.html#device-revisions) uses an execution request. This tool limits its output to metadata and instructions.

### Complete the comparison in FortiManager

In the device database, open **Dashboard → Summary**. In the configuration and installation widget, open **Revision History** from the total revisions row. Select the baseline, choose **Revision Diff**, select the other ID and choose **Show Diff Only**. Check the requested VDOM, policy order, associated objects and routes. FortiManager and FortiGate can order entries differently. Verify apparent moves before attributing an outage to a reordered rule. See [Fortinet’s comparison procedure](https://docs.fortinet.com/document/fortimanager/7.6.3/administration-guide/154827).

Keep full configurations and sensitive diff text out of the conversation.

## Related tools

[Package history](get_package_history.md) · [Current policies](list_firewall_policies.md) · [Object dependencies](get_policy_usage.md)

[Tool index](README.md) · [Investigation flow guide](../use-cases.md)
