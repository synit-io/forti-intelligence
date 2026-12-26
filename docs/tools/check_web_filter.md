# `check_web_filter`

Explain which configured web-filter profiles allow, block, exempt, or conditionally handle a category and URL, and where they are applied.

**Evidence and freshness:** FortiManager web-filter, object, policy, and stored package-status configuration; shared configuration caches have a five-minute TTL.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `category` | string | No | Verified FortiGuard category ID or recognized name, for example 52 or Information Technology. Separate multiple values with commas. Omit unresolved categories and supply the original URL. |
| `url` | string | No | Original hostname or URL (up to 4,096 bytes after trimming). Include the query for local matching against static entries and rating overrides. |
| `profile` | string | No | FortiManager profile. The ADOM or device must identify one manager when omitted. Without either selector the default applies. |
| `adom` | string | No | Limit evaluation to one ADOM. All inventoried ADOMs of the profile are evaluated when omitted and no device is given. |
| `device` | string | No | One inventoried FortiGate. Specify profile and adom for duplicate names. Only assigned packages are read. |
| `vdom` | string | No | Limit results to this VDOM of the device. |
| `policy_id` | integer | No | Positive carrying rule ID from `lookup_firewall_policy`. For implicit deny (ID 0), check traffic logs. Requires `device`. |
| `package` | string | No | Exact assigned package path, including any folders. Requires `device` and `policy_id`. |
| `table` | string | No | Rule table, one of `policy`, `policy6`, `security-policy` or `proxy-policy`. Requires `device` and `policy_id`. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "category": "52",
  "url": "https://www.example.com/path",
  "package": "Branches/West",
  "table": "policy",
  "policy_id": 44
}
```

## Behavior and limits

Static category names work across devices. A name learned from a FortiGate is available for one hour in the same profile, ADOM, device and VDOM (root for category lookup when omitted). Use numeric IDs when checking another scope. Policy install targets can narrow a device-wide package to a VDOM through nested groups.

The server compares the [web address](rate_url.md) locally with rules read from FortiManager. It does not visit the site or request a new rating. A host wildcard matches only the hostname. An explicit path pattern is matched separately against the path and query string. Use the original URL when checking query-dependent rules. The URL returned by `rate_url` omits the query string.

Supply `category`, `url` or both. For a known carrying rule, copy the same hop’s profile, ADOM, device, VDOM, `package`, `table` and `policy_id`. IDs can repeat even within a package. If several rules match, `policy_candidates` includes rules without a filter. Resolve the scope before attributing a profile to this flow. A package outside the device and VDOM assignment is rejected.

The check uses FortiManager configuration only.

1. Per ADOM, cached for five minutes: web filter profiles, URL filter tables, FortiGuard local ratings, local categories, security profile groups and FortiManager's category list in one multiplexed request, plus the package list. Profiles, profile groups and URL filter tables that policies refer to but the ADOM lacks are read once from the global ADOM when the profile has no allowlist or includes `global`. Otherwise, global-only references remain unresolved.
2. The policies of the packages in scope, one request per package for the firewall (`policy`, which holds IPv4 and IPv6 policies since FortiOS 6.4, and the legacy `policy6`), NGFW security (`security-policy`) and explicit proxy (`proxy-policy`) tables. A device limits reads to its assigned packages. An explicit package or table narrows the reads further. An absent optional table can be empty. A denied read leaves usage unknown. The reads run one after another, so other tool calls are not queued behind the whole load.
3. Each profile is evaluated. With `url`, static URL filter entries come first, in ID order:
   - `block` ends evaluation;
   - `exempt` ends it only when its exempt list is empty or includes `fortiguard` or `all`;
   - `allow` and `monitor` continue to category filtering;
   - referrer conditions and uncompilable regexes are reported as unresolved.

   A matching FortiGuard local rating override then replaces the category. Then the category action applies: for each category, the first filter entry that names it directly or through its category group (`g01`, `g02`, `g04`-`g07`, `g21`, `g22`) decides. An unknown or ambiguous local category name leaves the action unknown if it could change the decision. A missing entry is an allow, and `ftgd-disable` turns category filtering off. Without `url`, the URL-specific steps are skipped. Without a supplied or locally resolved category, the category action stays unknown unless a prior rule or disabled category filtering settles the result.
4. Each profile is mapped to the enabled policies that reference it directly or through a profile group, with the device VDOMs from package scope or the policy's install-on list, FortiManager's stored package status (`_package/status`), and the device config and connection status.

A device-wide assignment expands to the selected or inventoried VDOMs before reading installation state. Check `package_status` for each device and VDOM separately. This field describes the manager’s stored state. A response naming another package, or giving only a short name for a folder path, leaves installation of the requested package unverified. Proving enforcement requires running-state or log evidence. HTTPS paths also depend on deep inspection.

### Reading partial results

Check `complete` and `coverage` together. `profiles`, `url_rules`, `category_actions` and `policy_usage` report `complete` or `unknown`. Without a URL, `url_rules` is `not_requested`. A readable category action can survive a missing static URL table, but the combined profile decision stays unknown. A decisive earlier block can stand without an override lookup. A missing group, inaccessible global profile or incomplete usage prevents a reliable absence claim. `unused_profiles` and `not_on_device` are withheld when profile resolution or usage is uncertain.

If a warning says reads are still running, repeat the check shortly. Shared loads can continue past `server.request_timeout` (default 30s) until `refresh_timeout`. For missing references, denied reads or ambiguous assignments, resolve the reported gap first. `refresh_inventory` clears cached configuration. See the [website flow guide](../use-cases.md#example-2-explain-a-website-block).

For a broader check of the carrying rule and optional incident events, use [policy inspection](get_policy_inspection.md).

## Related tools

[`rate_url`](rate_url.md), [`lookup_firewall_policy`](lookup_firewall_policy.md), [`get_ssl_ssh_profile`](get_ssl_ssh_profile.md), [`get_package_install_status`](get_package_install_status.md), [`search_fortianalyzer_logs`](search_fortianalyzer_logs.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
