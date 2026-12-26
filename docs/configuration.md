# Configuration and deployment

Build and connect Forti Intelligence to your Fortinet appliances.

## Upgrade from 4.x

Version 5.0 keeps all 29 tool names from 4.1.0. Review these changes before updating clients and saved prompts.

1. Refresh the MCP tool catalog. Four new tools are enabled by default. Review `get_policy_inspection`, `get_sdwan_status`, `get_device_health` and `compare_configuration_revisions` against your [tool settings](#enable-or-disable-mcp-tools).
2. Follow [inventory paging](tools/inventory_status.md#behavior-and-limits). The default is 50 rows per collection and the maximum is 100. Pass `next` unchanged, even after an empty device page. Restart if `restart_required` is true.
3. Read the [package history summary](tools/get_package_history.md) and [automatic log receipt](tools/search_fortianalyzer_logs.md) as scoped evidence. Clients that consume raw appliance fields must adapt. Preserve `partial`, `complete`, warnings and continuation instructions.
4. Omit unused policy and port filters. Explicit policy IDs and session ports must be positive. [Policy usage](tools/get_policy_usage.md) returns `policy_id: null` when omitted. Use logs for implicit deny. Supply `profile` when several managers match. Treat missing route or policy evidence as inconclusive.
5. Remove static `Authorization` entries from profile `headers`. Set `api_key` or the profile's username and password instead. Run [configuration validation](#validate-before-startup) before restarting.
6. If building the image, check [DHI pull access](#build-the-container-locally). Docker Hub consumers need no separate base-image login. After deployment, run the [acceptance checks](operations.md#deployment-acceptance-checklist).

## Enable or disable MCP tools

Use `server.tools` to override individual tool names. Omitted names remain enabled; `false` removes a tool from `tools/list` and rejects direct calls to it. `true` explicitly enables it. Unknown names fail configuration validation. Restart the server and reconnect the MCP client after changing the map; there is no live reload.

```yaml
server:
  tools:
    rate_url: false
    investigate_traffic: false
    check_web_filter: true
```

All 33 tool names are shown in [config.example.yaml](../config.example.yaml) and the [tool index](tools/README.md). Set every name to `false` to expose no tools. An empty or omitted map preserves the full catalog.

Upgrades enable [`get_sdwan_status`](tools/get_sdwan_status.md), [`compare_configuration_revisions`](tools/compare_configuration_revisions.md), [`get_device_health`](tools/get_device_health.md) and [`get_policy_inspection`](tools/get_policy_inspection.md) by default, even with an existing override map. To hide any of them, set its name to `false` under `server.tools`.

In flow mode `get_sdwan_status` can read sessions even if `get_firewall_sessions` is hidden. A named `get_vpn_status` request with an inner flow can check routes and policies even if the corresponding standalone tools are hidden. The same principle applies to `get_fortigate_interfaces` with `include_live`, `get_policy_usage` with `recursive` and `investigate_traffic` with `mode: "historical"` or `mode: "local"`. `get_policy_inspection` can read manager profiles and, with `incident`, search analyzer logs. `inventory_status` exposes profile selection metadata in `view: "exceptions"` and makes additional reads only for explicit `checks`. Review combined tools and appliance permissions together.

These switches control MCP exposure, not internal operations or appliance permissions. For example, disabling `rate_url` alone does not stop `investigate_traffic` from rating a supplied URL, and disabling log search does not remove combined investigation log reads. Disable the combined tool too when that access path is unwanted. Background inventory, caches and generic read tools remain independent. Descriptions and result hints may reference disabled tools; clients must check the advertised catalog before following them.

## Audit forwarding

Audit logging is automatic. By default, HTTP writes one JSON record to stdout when an action handled by the MCP server completes. Stdio writes the same format to stderr, alongside diagnostics. Audit output uses JSON regardless of `--log-json`.

Add one collector under `server.audit.syslog` to also send each record there. Restart the service after changing this configuration.

```yaml
server:
  audit:
    syslog:
      target: "tls://logs.example.net:6514"
      ca_file: "/etc/forti-intelligence/syslog-ca.pem"  # optional private CA
      # suppress_http_stdout: true
      # system_id: "forti-prod-eu1"
      # user_header: "X-Authenticated-User"
```

Use an explicit host and port. With `tls://`, the server verifies the collector's hostname and certificate using system trust. For a private certificate authority (CA), mount its PEM file into the container and set `ca_file` to its path. Use `tcp://host:port` only when plaintext forwarding is intended.

Configure the receiver for RFC 5424 messages with octet counting. Each frame begins with the decimal byte length of the entire syslog message and one space. This framing applies to both TLS and plain TCP. [TLS framing](https://datatracker.ietf.org/doc/html/rfc5425#section-4.3) · [TCP framing](https://datatracker.ietf.org/doc/html/rfc6587#section-3.4.1)

To route audit records, match facility `local0`, severity `informational`, application `forti-intelligence`, and message ID `mcp-audit`. The UTF-8 message body (`MSG`) begins with a three-byte marker (`EF BB BF`) followed by the audit JSON. If your collector passes the marker through, strip it from the start of `MSG` before parsing JSON. Local audit output and the stderr fallback use plain JSON lines. [RFC 5424 message format](https://datatracker.ietf.org/doc/html/rfc5424#section-6)

If your deployment collects both stdout and syslog, set `suppress_http_stdout: true` to send HTTP audit records only to syslog. On a detected forwarding failure, the server writes the full JSON record and a warning with the same `audit_id` to stderr. Tool calls continue. Stdio always writes its local audit record to stderr.

Enabling `suppress_http_stdout` requires a valid syslog target. An invalid target or unreadable CA file prevents startup. [Audit fields and delivery limits](operations.md#mcp-audit-records)

**Source and user identity.** The syslog `HOSTNAME` field carries the local IP that accepted the MCP HTTP request. For stdio, or when the HTTP socket address is unavailable, it carries the local IP used to connect to the collector. In a container this can be a container IP. Set `system_id` to a stable deployment name such as `forti-prod-eu1` to group records across address changes. Use printable text up to 128 bytes.

To record the HTTP user, set `user_header` to the name of a dedicated identity header. Configure your reverse proxy to authenticate the user, overwrite any client-supplied value with that user's identifier, and restrict direct access to the MCP endpoint. A caller who can set this header can choose the identity that appears in the log. Forti Intelligence uses the value for auditing only. Supply an identifier suitable for logging and keep credentials out of this header.

Because of that, the server only reads the header when the listener authenticates its callers: either `http_trusted_proxy: true` or a non-empty `http_bearer_token` must be configured. Without one of the two, startup fails. With a shared bearer token every token holder can still choose the name it records, so the header is only as trustworthy as that token; use the proxy setting when per-user identity matters.

Both identity settings are optional and require a syslog target.

## Requirements

Configure at least one appliance. For inventory and FortiGate investigations, use FortiManager. For recorded events, use FortiAnalyzer. To correlate a managed device with its logs, configure both.

- Go 1.27.5 or newer and Make for the source build below, or Docker to build and run the container
- An MCP client supporting stdio or Streamable HTTP
- FortiManager 7.4.x or newer with JSON API access to the administrative domains (ADOMs) used for inventory and FortiGate investigations
- FortiAnalyzer 7.x or newer with JSON API access enabled for analyzer status and log workflows (optional for FortiManager-only use)
- A least-privilege JSON API administrator per appliance/profile
- HTTPS access from the MCP host to each configured appliance, and DNS access for hostname lookups

The official MCP Go SDK is pinned to v1.9.1, which supports MCP protocol `2026-07-28` and older negotiated versions.

Dependency maintenance is configured in [`.github/dependabot.yml`](../.github/dependabot.yml). Dependabot checks daily for Go module updates (including indirect dependencies), Docker image updates, and GitHub Actions updates, including major releases. Keep dependency pins on stable releases: Dependabot excludes prereleases when the current version is stable. Review update pull requests and their CI results before merging.

The [continuous integration workflow](../.github/workflows/ci.yml) reads the Go version from `go.mod` for tests and vet. The Docker builder uses the same Go patch version. The [Dockerfile](../Dockerfile) runs Go on the builder’s native architecture and cross-compiles a static binary with `CGO_ENABLED=0` for each target. BuildKit can reuse the Go build cache on the same builder. The release image uses [Docker Hardened Images (DHI) Static for Debian 13](https://hub.docker.com/hardened-images/catalog/dhi/static/guides), pinned to one image index digest for Linux AMD64 and ARM64. It includes the root certificates for HTTPS and time-zone data for FortiAnalyzer. The Go compiler stays in the build stage.

FortiManager 7.4.x and newer are supported for the core ADOM, device, policy-package, object, interface, and policy-read routes. IPv6 policies are read from `firewall/policy`, which holds IPv4 and IPv6 policies since FortiOS 6.4 (separate `srcaddr6`/`dstaddr6` columns), plus the legacy `policy6` table of older ADOMs, whose absence is cached; `policy64` holds NAT64 policies and is not read as IPv6 policies. Live policy lookup is proxied to the managed FortiGate, so its availability also depends on the target FortiOS release and API permissions, not only on the FortiManager version.

## Connectivity and evidence sources

Forti Intelligence opens appliance connections only to the configured FortiManager and FortiAnalyzer HTTPS endpoints. It uses their JSON-RPC APIs, not a native FortiGate MCP endpoint. Neither the assistant nor the MCP host needs direct FortiGate API reachability or separate FortiGate API credentials. This also applies to URL rating: any dedicated rating account authenticates to FortiManager.

![The MCP client queries Forti Intelligence. FortiManager supplies stored configuration and proxies live FortiGate reads. Optional FortiAnalyzer supplies retained logs.](evidence-map.svg)

For a connection problem, start with the routes and rules in FortiManager. Check the device through the manager to see what it reports now. Look for an event in FortiAnalyzer to establish what happened at the time of the incident.

| Evidence or operation | MCP host connects to | Additional dependency |
| --- | --- | --- |
| Inventory, interfaces/zones, configured routes, policies/objects, package state, and web-filter configuration | FortiManager | Readable manager database and permitted ADOM scope. These reads do not contact the FortiGate directly. |
| Historical traffic/security logs and log receipt | FortiAnalyzer | Logs must already have been forwarded and retained in the selected analyzer scope. Searching existing records does not require a live FortiGate connection. Historical investigations also require FortiManager inventory for identity checks. |
| Current policy lookup, sessions, identities, device health, VPN/HA state, IPsec phase-2 configuration, live interface counters, SD-WAN probes and operational routing monitors | FortiManager | The manager must reach the managed FortiGate and permit the requested `/sys/proxy/json` read. |
| FortiGuard URL rating and device category lists | FortiManager | The manager must reach the selected rating FortiGate; rating requires a FortiGuard answer and the documented proxy permissions. |

[Revision checks](tools/compare_configuration_revisions.md) and [package history](tools/get_package_history.md) use a best-effort GET on `/dvmdb/adom/<adom>/device/<device>/revision`. The revision list now exposes only IDs and available timestamps. No checkout or export permission is required. Verify access to Revision Diff separately in the FortiManager interface.

For [device health](tools/get_device_health.md), verify proxy GET access to `system/resource/usage`, `system/status` and `system/ha-peer` under `/api/v2/monitor/` as needed. [Named VPN checks](tools/get_vpn_status.md#named-tunnel-and-inner-flow) read `/api/v2/monitor/vpn/ipsec` and selected fields of `/api/v2/cmdb/vpn.ipsec/phase2-interface`. Support and returned fields can vary. A denied read leaves an evidence gap.

For the administrator checks below, test each selected resource against the intended ADOM and firmware. Leave unsupported reads unavailable.

| Workflow | Read paths and dependencies |
| --- | --- |
| [Policy inspection](tools/get_policy_inspection.md) | FortiManager package and policy reads, plus named ADOM objects under `/pm/config/adom/<adom>/obj/` for `firewall/profile-group`, `application/list`, `ips/sensor`, `dnsfilter/profile` and `antivirus/profile`. The optional incident needs analyzer device mapping, traffic logs and the selected inspection type. |
| [Local traffic](tools/investigate_traffic.md#investigate-local-traffic) | Manager interface inventory, address, VIP and service objects. Local-in also needs proxied GET access under `/api/v2/cmdb/` to `system/interface/<name>` and `firewall/local-in-policy` or `firewall/local-in-policy6`. Logs require analyzer mapping and local traffic visibility. No administrator account reads are needed. |
| [Maintenance exceptions](tools/inventory_status.md#review-maintenance-exceptions) | No additional access for the snapshot view. Depending on selected checks, verify stored package status, HA peers and checksums, `/api/v2/monitor/license/status`, `/api/v2/monitor/system/status` or `/api/v2/monitor/system/available-certificates` in the chosen certificate VDOM. Logging needs the analyzer ADOM device list and `logstats`. No certificate download or key access is required. |
| [Learned routes](tools/get_routing_neighbors.md) | Verify proxied GETs under `/api/v2/monitor/router/` for `bgp/neighbors` and `ospf/neighbors`, plus `bgp/paths` and `ipv4` for a prefix. IPv6 uses `bgp/neighbors6`, `bgp/paths6` and `ipv6`. Availability and VRF labels vary by release. No CLI or configuration access is needed for these reads. |

Uncached current device reads and URL rating therefore still depend on a reachable FortiGate, through FortiManager. URL rating is not the only operation with that dependency. An offline device can still contribute manager-stored configuration and previously collected analyzer logs; label their timestamps and visibility limits rather than treating them as live state.

The host also uses DNS for destination hostnames. If you enable audit forwarding, the host needs outbound access to the configured syslog collector. Model-provider connectivity and data handling belong to your MCP client, outside the appliance connections described here. See the tool pages for cache freshness, supported resources, and partial-read behavior.

## Create API accounts

For inventory and stored configuration, start with one FortiManager account per profile. For analyzer-only deployments, skip to [FortiAnalyzer permissions](#optional-features-and-permissions). **JSON API Access** (`rpc-permit`) controls which API operations the account can request. The **administrator profile** controls which resources it can access. Keep unrelated profile permissions at **None**.

### Set up the FortiManager account

1. Under **System Settings > Admin > Admin Profiles**, create a custom profile with the read permissions below.
2. Under **System Settings > Admin > Administrators**, create a **REST API Admin** for API key authentication or a regular administrator for username and password authentication. Assign the custom profile and set **JSON API Access** to **Read**.
3. Assign only the administrative domains (ADOMs) the deployment needs. Restrict **Trusted Hosts** to the MCP server's source IP as seen by the appliance. Keep automatic registration disabled if offered.
4. For a REST API Admin, generate the key and save it in your deployment secret store. In the [MCP profile](#fortimanager-and-fortianalyzer-profiles), replace the example `username` and `password` fields with `api_key: "${FMG_API_KEY}"` and supply that environment variable. For session login, keep the username and password fields.

| FortiManager profile permission | Setting | When needed |
| --- | --- | --- |
| Device Manager | Read | Device inventory, interfaces, zones and stored device configuration |
| Policy & Objects, including Policy Packages & Objects (`adom-policy-packages`) | Read | Package inventory, policies and objects |
| System Settings (`system-setting`) and Administrative Domain (`adom-switch`) | Read | Automatic ADOM discovery via `/dvmdb/adom` |

An explicit `adoms` allowlist skips discovery. Verify inventory with that scope before granting discovery permissions. The account still needs access to devices and packages in each listed ADOM.

See Fortinet's [API administrator guide](https://docs.fortinet.com/document/fortimanager/8.0.0/administration-guide/797124) and [profile settings](https://docs.fortinet.com/document/fortimanager/7.6.0/cli-reference/845251/admin). Labels and minimum permissions can vary by release.

### Optional features and permissions

| Feature | Account and permissions | What to verify on your appliances |
| --- | --- | --- |
| Live FortiGate reads | Start with the primary FortiManager account and JSON API **Read**. | Test `get_fortigate_settings` with `resource: interfaces` on an authorized device. Database reads do not establish permission to execute `/sys/proxy/json`. Verify each required live resource before widening access. |
| [FortiGuard URL rating](tools/rate_url.md#behavior-and-limits) | Prefer a separate FortiManager account with JSON API **Read-Write**, a read-only profile and access only to the rating device's ADOM. Set `rating.api_key` or `rating.username` and `rating.password`. | FortiOS 7.4 requires a proxied POST. Run `rate_url` with an approved test URL and confirm a category is returned. |
| FortiAnalyzer status and device mapping | Create a [FortiAnalyzer API administrator](https://docs.fortinet.com/document/fortianalyzer/7.6.6/administration-guide/797124/creating-administrators-for-the-fortianalyzer-api) with its own credentials, trusted hosts and ADOM assignments. Start with JSON API **Read** and **Read** for System Settings, Administrative Domain and Device Manager. | Verify `fortianalyzer_status` and `map_analyzer_device`. These profile settings are a starting point. The exact minimum depends on the release and resources used. |
| [Log searches and counts](tools/search_fortianalyzer_logs.md#behavior-and-limits) | Add **Read** for Log View/FortiView (`log-viewer`) to the analyzer profile. Search task creation (`add`) may require JSON API **Read-Write**. Keep the profile itself read-only. | Run `search_fortianalyzer_logs` around a known event. If task creation is denied, check ADOM and Log View access before increasing JSON API access. A successful status check does not test task creation. |

### Verify account access

`--check-config` runs offline. After startup, follow the [deployment acceptance checklist](operations.md#deployment-acceptance-checklist). For FortiManager, confirm a successful refresh in [`inventory_status`](tools/inventory_status.md#following-a-large-inventory) across all relevant pages and check a known policy with `list_firewall_policies`. Test the optional features you use, including those called through `investigate_traffic`.

For persistent `code -11: No permission for the resource` errors, use the profile and stage in the server error log to identify the denied request. Check the account's ADOM assignment, administrator profile and JSON API access for that operation.

## Configure

For a new installation, copy the [example configuration](../config.example.yaml) from the same checkout as the server. The first two commands check out `v5.0.4`. Skip them when you already have this checkout. Edit its appliance URLs, profile names, permitted ADOMs, and FortiAnalyzer timezone. Remove unused profiles and their environment references. For FortiAnalyzer alone, keep only the analyzer profile and set only its credential variables.

The loader rejects unknown keys and expands only references of the form `${ENV_VAR}`, **including ones in YAML comments**. Referenced variables must be present and nonempty. Remove unused references instead of commenting them out.

```sh
git clone --branch v5.0.4 https://github.com/synit-io/forti-intelligence.git
cd forti-intelligence
(umask 077; cat config.example.yaml > forti-intelligence.yaml)
export FMG_USERNAME=api-readonly
export FMG_PASSWORD='replace-with-your-FortiManager-password'
# Only if you retain the FortiAnalyzer profile:
export FAZ_USERNAME=api-readonly
export FAZ_PASSWORD='replace-with-your-FortiAnalyzer-password'
```

The variable names above match `config.example.yaml`. Set them through your shell, MCP client, or deployment secret store; a `.env` file is not loaded automatically. The copied configuration is ignored by Git. Replace the placeholder passwords before starting and keep real credentials out of commits and shared examples.

Shared YAML settings can be defined under a top-level `defaults` anchor. Use a YAML merge (`<<: *defaults`) where you want those settings applied. The loader inserts variable values before parsing YAML, so keep the resulting scalar valid YAML if a value contains quotes, backslashes, or line breaks.

### Validate before startup

Build from the release checkout. Validate with the same configuration, transport and listen address you plan to use.

```sh
make build VERSION=5.0.4
./bin/forti-intelligence --check-config --config ./forti-intelligence.yaml --transport http --listen 127.0.0.1:8080
```

For stdio, omit `--transport http` and `--listen`. Without `--config`, the loader checks `FORTI_INTELLIGENCE_CONFIG`, then `~/.config/forti-intelligence/config.yaml`, then `/etc/forti-intelligence/config.yaml`. An explicit flag or environment path must be readable. Validation and startup log the selected source, effective default for each product and ADOM scope to stderr.

A valid configuration prints `configuration valid` and exits with status 0. Configuration or transport errors exit with status 2. Validation checks YAML, variable expansion, profiles, tool settings, MCP path, HTTP listen host and port syntax, and HTTP exposure rules. Each configured profile `ca_file` must be readable and contain at least one valid PEM certificate. Both `--check-config` and startup use the same certificate check, including for FortiAnalyzer. It does not bind a socket, start inventory, open audit connections or verify appliance permissions. Continue with the [deployment acceptance checklist](operations.md#deployment-acceptance-checklist).

For structured diagnostics, pass `--log-json` or set `FORTI_INTELLIGENCE_LOG_JSON=1`. Failed health probes, slow requests, web filter loads and rejected MCP authorization attempts use the selected stderr format. [Audit records](operations.md#mcp-audit-records) keep their own output and forwarding rules.

`server.prefetch_cached_policies` defaults to `false`. When enabled, scheduled refreshes recheck only tables already in the cache and reload expired or invalidated entries. See [request timing and cache behavior](operations.md#requests-caching-and-diagnosis).

## FortiManager and FortiAnalyzer profiles

Server startup requires at least one FortiManager or FortiAnalyzer profile. A missing configuration or empty profile list exits with status 2. FortiAnalyzer-only deployments can serve log tools without a FortiManager inventory.

Every `profiles` entry is an independent named connection. Add as many FortiManager (`product: fortimanager`) and FortiAnalyzer (`product: fortianalyzer`) profiles as needed. Profile names must be unique. Mark at most one default profile per product with `default: true`. Otherwise the first profile for that product is the default. Unscoped reads such as `get_fortimanager_status` use this default.

For tools scoped to one FortiManager, supply `profile` when several managers could own the ADOM or device. Without it, the server selects the unique inventory match or falls back to the sole configured FortiManager. For `list_policy_objects`, the device can supply the ADOM, but the ADOM alone must identify the manager. `lookup_firewall_policy` is intentionally cross-profile when `profile` is omitted and searches all inventoried FortiManager profiles.

**Set scope explicitly.** On either product, omitting `adoms` or setting `adoms: []` allows every ADOM the appliance account can access. To restrict a profile, use a nonempty list such as `adoms: ["test-adom-east"]`. Set the list separately on each profile.

For FortiManager, the allowlist applies to ADOM discovery, managed-device/interface/package/object/policy reads, proxy reads, and policy lookup. When it is set, the configured names are used directly and the server does not call `/dvmdb/adom` to discover unrelated ADOMs. List only the ADOMs you want inventoried.

On either FortiManager or FortiAnalyzer profiles with `adoms` set, generic reads accept `/sys/status` and paths explicitly scoped to an allowed ADOM. Use `/dvmdb/adom/<adom>/device` to read one ADOM's device list. Appliance-wide ADOM lists, device lists, tasks, and other tenant data without an ADOM path require a profile without an allowlist. On an allowlisted FortiManager profile, web-filter lookups can read global objects only when the allowlist includes `global`.

This example uses two profiles per product. Replace the sample ADOMs and time zones with your own.

```yaml
profiles:
  - name: fmg-prod
    product: fortimanager
    adoms: ["test-adom-east"]
    url: "https://fmg-prod.example.com"
    username: "${FMG_PROD_USERNAME}"
    password: "${FMG_PROD_PASSWORD}"
    ca_file: "/etc/forti-intelligence/fmg-prod-ca.pem" # optional
    default: true

  - name: fmg-dr
    product: fortimanager
    adoms: ["test-adom-west"]
    url: "https://fmg-dr.example.com"
    api_key: "${FMG_DR_API_KEY}"
    default: false

  - name: faz-prod
    product: fortianalyzer
    adoms: ["test-adom-logs"]
    timezone: "Europe/Berlin"
    url: "https://faz-prod.example.com"
    username: "${FAZ_PROD_USERNAME}"
    password: "${FAZ_PROD_PASSWORD}"
    default: true

  - name: faz-archive
    product: fortianalyzer
    adoms: ["test-adom-archive"]
    timezone: "Europe/Berlin"
    url: "https://faz-archive.example.com"
    api_key: "${FAZ_ARCHIVE_API_KEY}"
    default: false
```

Set `timezone` to match the analyzer or ADOM (IANA name such as `Europe/Berlin`) on FortiAnalyzer profiles. With `timezone` set, the server converts RFC3339 inputs to that zone before submission. This matters when an analyzer interprets offset-free Log View times in its own or the ADOM time zone. Without a configured zone the server uses the input time zone, defaulting to UTC when neither bound is given. If the appliance requires an offset-free format, the result warns about wall-clock interpretation. The warning persists when that task is resumed. Compare `time_range_sent` with the requested incident window, especially during a daylight-saving transition. See [search scope and time](tools/search_fortianalyzer_logs.md#scope-and-time).

Use either `username` + `password` or `api_key` for each profile. A nonempty `api_key` takes precedence. Remove both `username` and `password` lines for API-key authentication so the loader does not require unused variables. Username/password uses JSON-RPC session login/logout. API-key profiles send `Authorization: Bearer` and never put the key in the request URL. Profile URLs must use HTTPS; `allow_insecure_http: true` is available only for controlled HTTP test/lab endpoints. `insecure_skip_verify` is available for lab certificates; use `ca_file` for a trusted private CA in production. Use `headers:` for optional static headers. `Authorization` is reserved for profile authentication. Offline validation and client construction reject this header in any letter case, including on profiles used to derive a dedicated rating account. Remove it and use the credential fields for each account.

Inventory starts in the background. See [inventory freshness and diagnostics](operations.md#inventory-freshness-and-scope) before interpreting an incomplete first snapshot.

### Start the MCP server

After validation, check the binary version and start the local server. The `VERSION` value sets both the CLI version and the version reported to MCP clients.

```sh
./bin/forti-intelligence --version
./bin/forti-intelligence --config "$PWD/forti-intelligence.yaml" --transport stdio
```

The process uses stdout for MCP traffic and stderr for logs. A typical client-side `mcpServers` entry is:

```json
{
  "mcpServers": {
    "forti-intelligence": {
      "command": "/absolute/path/forti-intelligence/bin/forti-intelligence",
      "args": [
        "--config",
        "/absolute/path/forti-intelligence.yaml",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

The Streamable HTTP endpoint is configured in stateless mode for MCP protocol `2026-07-28`. Therefore the SDK intentionally does not send or retain an `Mcp-Session-Id`; lifecycle log lines with `session_id=""` are normal, not a Fortinet authentication failure. Fortinet appliance sessions/API keys and the inventory cache are independent of the MCP transport session.

If the MCP client starts the process with a clean environment, add the variables referenced by the YAML to that client's `env` section. The exact configuration filename and remote-server syntax differ between MCP clients; keep the command, arguments, and absolute paths from the example.

For Streamable HTTP with bearer authentication, replace the commented empty token setting under `server` with `http_bearer_token: "${FORTI_MCP_HTTP_TOKEN}"` and export the token before starting the server:

```sh
export FORTI_MCP_HTTP_TOKEN="$(openssl rand -hex 32)"
./bin/forti-intelligence --config "$PWD/forti-intelligence.yaml" --transport http
```

Use one literal path for `server.mcp_path` (default `/mcp`). A missing leading slash is added. Root, trailing or repeated slashes, dot segments, braces, backslashes, whitespace, control characters, percent escapes, queries and fragments are rejected. The paths `/healthz`, `/ready` and `/metrics` are reserved.

The default endpoint is `http://127.0.0.1:8080/mcp`. HTTP startup fails if the address cannot be bound and logs the actual bound address on success. Shutdown drains active HTTP requests for up to 30 seconds before closing remaining connections. Allow more than 40 seconds for process termination. The 40-second total budget includes HTTP draining, background work and appliance logout. Up to four profile logouts run concurrently. At the deadline the server exits with status 1 even if work remains. A second interrupt or SIGTERM forces exit with status 130. The write timeout is at least two minutes and at least 30 seconds longer than either `server.request_timeout` or `server.refresh_timeout`. On loopback connections, the operational endpoints require a loopback Host header. A remote MCP client can use the MCP URL and send the configured bearer token. [Readiness and metrics](operations.md#inventory-freshness-and-scope)

```json
{
  "url": "http://127.0.0.1:8080/mcp",
  "headers": {
    "Authorization": "Bearer <FORTI_MCP_HTTP_TOKEN>"
  }
}
```

Keep the listener on localhost unless an authenticated reverse proxy and an explicit network policy protect it. Non-loopback HTTP requires `http_bearer_token` or the explicit `http_trusted_proxy: true` setting. Override the bind address with `--listen` or `server.listen_address`.

The MCP endpoint accepts native clients that omit `Origin`. A supplied `Origin` must be a single HTTP or HTTPS origin matching the request scheme and Host, including the port as sent. Invalid, duplicate and `null` origins receive HTTP 403 before bearer authentication. The bearer requirement still applies to accepted origins.

With `http_trusted_proxy: true`, a proxy that terminates TLS or changes Host must overwrite both `X-Forwarded-Proto` and `X-Forwarded-Host` with the public scheme and authority. For example, for `https://mcp.example.org/mcp` use `https` and `mcp.example.org`. Forward the original `Origin` unchanged. Restrict direct access to the listener and validate the public Host at the proxy. The server rejects duplicate or incomplete forwarded pairs on requests with an Origin. Without the trust setting it ignores forwarded headers. Keep the upstream Host local when proxying to a loopback listener.

### Run with Docker

Use `synitio/forti-intelligence:5.0.4` from Docker Hub, or [build this checkout locally](#build-the-container-locally). The 5.0 release image uses Docker Hardened Images (DHI). Running the published image requires no `dhi.io` account. The earlier `4.1.0` image uses Distroless.

For this example add the following setting under the **existing** `server:` block and set a nonempty `FORTI_MCP_HTTP_TOKEN` in the shell or deployment secret store. Exporting the variable alone does not enable bearer authentication.

```yaml
server:
  http_bearer_token: "${FORTI_MCP_HTTP_TOKEN}"
```

Set `server.listen_address` to `"0.0.0.0:8080"` for this container so the automatic health check uses the same address/port settings as the server. Provide the credentials for the profiles you kept. The command below publishes the authenticated service on host localhost only.

```sh
docker pull synitio/forti-intelligence:5.0.4
docker run --rm \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" \
  --publish 127.0.0.1:8080:8080 \
  --mount "type=bind,src=$PWD/forti-intelligence.yaml,dst=/etc/forti-intelligence/config.yaml,readonly" \
  --env FMG_USERNAME --env FMG_PASSWORD \
  --env FAZ_USERNAME --env FAZ_PASSWORD \
  --env FORTI_MCP_HTTP_TOKEN \
  synitio/forti-intelligence:5.0.4
```

The image starts Streamable HTTP on `0.0.0.0:8080` and loads `/etc/forti-intelligence/config.yaml` by default. The image user is UID 65532. This example uses your non-root host UID/GID to read the owner-only configuration. Mount any private CA files at their YAML paths and make them readable by the container user.

The image uses `--healthcheck=auto` to probe `/ready`. The probe reads the YAML listen address, so keep its port aligned with the running server's port. If you override the container command, set the same address in YAML and supply the configuration path through `FORTI_INTELLIGENCE_CONFIG`. Auto mode sends the token resolved from the YAML. When running it directly, pass the same `--config` and `--listen` values used by the server. An explicit probe URL uses only `FORTI_MCP_HTTP_TOKEN` and redirects fail the probe. Include the bearer token in manual requests to `/healthz`, `/ready`, and `/metrics` when authentication is enabled.

### Build the container locally

Use Docker with BuildKit. The [DHI Community registry](https://docs.docker.com/dhi/how-to/use/) requires a separate sign-in with your Docker ID, even if you already signed in to Docker Hub.

```sh
docker login dhi.io
docker build -t forti-intelligence:local .
docker run --rm --network none forti-intelligence:local --version
```

Use `forti-intelligence:local` in the run command above. Local builds report `dev` unless you pass `--build-arg VERSION=<version>`. To test without DHI access, run `docker build --build-arg RUNTIME=distroless -t forti-intelligence:local .`. [BuildKit skips the unused stage](https://docs.docker.com/build/building/multi-stage/). A failed DHI pull stops a hardened build.

The build context excludes local configurations, environment files, private keys/certificates, logs, and the ignored local `testdata/` capture directory. The image includes the project license and dependency notices at `/usr/share/doc/forti-intelligence/`.

## Deployment security

Give each deployment its own least-privilege appliance accounts and restrict its ADOM scope. FortiAnalyzer Log View task creation and FortiGuard rating can require additional JSON API permission; see the [log-search permissions](tools/search_fortianalyzer_logs.md#behavior-and-limits) and [URL-rating permissions](tools/rate_url.md#behavior-and-limits) before widening access. Use trusted TLS certificates or configured private CAs. HTTP shared across hosts needs authenticated access and HTTPS at the reverse proxy.

Tool results can contain network inventory, user identities, and traffic logs. Grant MCP access only to intended users and assistants, and review the data-sharing settings of the MCP client and any connected model provider before sending sensitive results. Source-code availability does not make your deployed MCP endpoint public.

[Tool reference](tools/README.md) · [Operations](operations.md) · [Investigation flow guide](use-cases.md)

## Container release checks

Standalone CI skips tags matching `v*.*.*`. The [container workflow](../.github/workflows/publish.yml) runs CI on the event commit after validating and resolving the release tag. Branch pushes and pull requests still run CI. A new run for the same pull request cancels the previous one. A manual run checks out the selected tag once and records its commit. Both [CI jobs](../.github/workflows/ci.yml) and the publishing job check out that same commit, even if the tag moves later. The resolver generates the image tags from the release version and sets the `org.opencontainers.image.revision` label to the resolved commit. This works with a detached checkout and when the workflow runs from a newer branch.

**Registry access**

- **GitHub Actions** uses the existing `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` secrets. The account needs [pull access to `dhi.io`](https://docs.docker.com/dhi/how-to/use/) and push access to `synitio/forti-intelligence` on Docker Hub. Use a Docker ID with a personal access token or the organization namespace with an organization access token. Each runner signs in to `dhi.io` separately. Only the publish job signs in to Docker Hub.
- **Dependabot** uses its [own secret store](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/configure-access-to-private-registries). For daily Docker updates, add `DHI_USERNAME` and `DHI_READ_TOKEN` as Dependabot secrets with read access to `dhi.io`. Keep the push token in Actions. Check the first Docker update log for registry errors. When reviewing a pin update, check the index digest and both platforms with `docker buildx imagetools inspect dhi.io/static:20250419-debian13`.

**Verification and publication**

- Pull requests and ordinary branch builds explicitly use the pinned Distroless base without registry secrets. Pushes to `synit-io/forti-intelligence` on `main` and verification of new release tags use DHI. A release must pass the DHI identity check before publication.
- To verify without publishing, run **Publish container** from the branch containing this workflow, select an existing tag including its `v` prefix and leave `publish_image` unchecked. Confirm the resolved commit, image version, full version tag and revision label in the **resolve** job. Verification of a DHI tag still signs in for the base pull. Historical tags such as `v4.1.0` can be verified on their original base. This workflow blocks publication of those older builds.
- Pushing a release tag publishes automatically after verification. Deleting a tag skips the release jobs. A manual run requires `publish_image` to publish and resolves the tag again. Buildx uses the hardened runtime for both `linux/amd64` and `linux/arm64` and pushes to the existing Docker Hub repository.
- To recover from a workflow failure after tagging, start a new manual run from the branch with the fix and select the original tag. Keep the Git tag in place. Verify the commit and check which Docker Hub tags will move before enabling `publish_image`. A stable release also updates its major.minor tag and `latest`.

CI runs the race suite, vet, the [catalog and result fixtures](mcp-evaluation.md) and the [Prometheus rule tests](../examples/monitoring/README.md). On the runner architecture it checks the runtime UID and `--version`, then starts the HTTP server with a read-only filesystem, no Linux capabilities, no privilege escalation and external networking disabled. A synthetic FortiAnalyzer profile loads the image's certificate bundle and `Europe/Berlin` time zone. The authenticated `--healthcheck=auto` probe must reach `/ready`. This check covers startup on one architecture and makes no live appliance requests.
