# `rate_url`

Get the FortiGuard category of a concrete URL once, then reuse it for every filtering FortiGate on the path.

**Evidence and freshness:** FortiGuard rating through a managed FortiGate and FortiManager proxy. Successful ratings are cached by requesting profile, resolved device scopes, host and escaped path for 15 minutes. Category lists are cached for an hour.

## Inputs

| Input | Type | Required | Description |
| --- | --- | --- | --- |
| `url` | string | Yes | Hostname or URL to rate (up to 4,096 bytes after trimming). Rating omits user information, query and fragment. |
| `profile` | string | No | FortiManager profile. The ADOM or device must identify one manager when omitted. Without either selector the default applies. |
| `adom` | string | No | ADOM of the device; resolved from inventory when omitted. |
| `device` | string | No | FortiGate that filters the user's web traffic (trace the client with resolve_ip_ownership and resolve_route). Used when the server has no dedicated rating FortiGate configured, or as fallback. Without device and without a configured rating FortiGate no rating is made. |
| `vdom` | string | No | VDOM for the rating lookup; root when omitted. |

Required means required by the tool schema; conditional scope requirements are described below. Live MCP schemas are authoritative.

## Example

The identifiers and values below are fictional. Replace them with your verified scope.

```json
{
  "profile": "example-fmg",
  "adom": "example-network",
  "device": "Branch-FW",
  "vdom": "root",
  "url": "https://www.example.com/path"
}
```

## Behavior and limits

`rate_url` takes `url` and optional `profile`, `adom`, `device`, `vdom`. The configured and requested devices are resolved independently. Specify `rating.adom` or the input `adom` for names repeated in a profile. Ambiguous names fail before cache lookup. A same-name fallback remains distinct if its profile, ADOM or VDOM differs. Within the same scopes, the same host and path can reuse a successful rating made in the last 15 minutes (`rating.cached`, `rating.rated_at`). Failed lookups are not cached as ratings. The permission limits below still apply. The server rates the host and path (scheme and a bare root slash omitted) through the FortiManager proxy (`/sys/proxy/json`) on one managed FortiGate: the dedicated rating FortiGate `rating.device` when configured, otherwise the `device` given. The agent chooses that device by tracing the user's traffic ([SYSTEM.md](../../SYSTEM.md)); the server never picks an arbitrary FortiGate. If the configured device is offline or fails, the given device is tried. The result lists the categories (id, name, group), `rating.selection` and `rating.account` (which device and account answered), one short reason per failed device in `rating.attempt_errors`, and a `next_step` naming the `check_web_filter` call. It usually needs one proxy request plus the category list, which is cached for an hour.

FortiOS 7.4 serves the rating only as `POST …/utm/rating-lookup/select` (GET returns HTTP 405), and FortiManager forwards a proxied POST only for an account with JSON API Read-Write. Two ways to allow it:

- **Reuse the profile account:** give the FortiManager profile's API administrator JSON API Read-Write.
- **Dedicated rating account** (recommended): set `rating.api_key` (or `rating.username`/`rating.password`) for a separate FortiManager API administrator with JSON API Read-Write, an otherwise read-only admin profile, the ADOM of the rating device, and trusted hosts limited to this server. It uses the connection settings of `rating.fortimanager_profile` (default FortiManager profile), is not inventoried, and is used for every rating on that profile.

Either way, the server enforces its own limits before any request leaves the process. A central request allowlist permits FortiManager `get` reads and limits `exec` to login, logout, and the device proxy. Through the proxy it permits GET reads of `/api/v2/monitor/*` and `/api/v2/cmdb/*`, and POST only to `/api/v2/monitor/utm/rating-lookup/select`, carrying exactly one URL and an optional language. Sensitive administrator and credential resources are checked on their decoded URL path. Nested escapes and traversal are rejected before forwarding. The dedicated rating account may only log in, log out, send that rating lookup, and read the FortiGuard category list. FortiAnalyzer is limited to `get` and the Log View search `add`. The server tries POST first unless it remembers a working request for the same ADOM, device and VDOM. A FortiManager refusal of the proxy POST pauses POST for that client for 15 minutes. Other devices can still try GET. A refusal from a FortiGate affects only that target.

When the server cannot identify a category, `rate_url` returns a diagnostic without quoting the response. Treat the category as unknown unless independent evidence confirms it. The server uses the FortiGate’s category list and its built-in table to resolve names when possible. The proxy request asks FortiManager to wait up to 20 seconds for the FortiGate. The server allows 25 seconds per device and does not repeat a timed-out proxy request. If the device does not respond in time, the result reports "no answer within 25s".

A fresh lookup sends only the host and escaped path. The proxy request, rating cache key and returned URL omit the query string, fragment and user information. Paths can still contain sensitive data. Use the original URL for local filter matching. The server does not fetch the website. Use a hostname, IPv4 address, bracketed IPv6 address or full URL. Internal hosts and explicit ports are supported. The server trims surrounding whitespace before checking the 4,096-byte limit. The category alone does not decide access. Pass the original URL and verified numeric IDs to `check_web_filter` at each relevant hop.

If `name_source` is `unresolved`, the name has no verified ID. Ignore the placeholder `id` of 0 on that entry. A verified 0 means Unrated. Follow `next_step` for the usable IDs. If there are none, omit `category` and check the original URL for static rules and local overrides.

To hide and block this MCP tool, set `server.tools.rate_url: false`; see [tool availability](../configuration.md#enable-or-disable-mcp-tools) for combined-tool behavior.

## Related tools

[`resolve_route`](resolve_route.md), [`check_web_filter`](check_web_filter.md), [`get_ssl_ssh_profile`](get_ssl_ssh_profile.md).

[Tool index](README.md) · [Shared operation and freshness rules](../operations.md) · [Investigation flow guide](../use-cases.md)
