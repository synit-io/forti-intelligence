# Forti Intelligence MCP server

Understand why a connection fails, which firewall handles it, and what evidence supports the answer. Forti Intelligence connects an MCP-compatible assistant to your FortiManager and optional FortiAnalyzer so you can investigate Fortinet networks in plain language.

The server brings inventory, routing, policies, inspection profiles, current firewall state, and logs into one investigation. It helps the assistant follow traffic across managed firewalls, compare configuration with observed events, and explain the next useful check with the device and policy identifiers an administrator needs.

Forti Intelligence is open source, self-hosted, and read-only at the tool boundary. It supports multiple named appliance connections, scoped ADOM access, and local stdio or Streamable HTTP clients. You build and run it against your own appliances; credentials and the MCP endpoint belong to your deployment.

**Free to use. Open Source (Apache 2 License). Self-hostable.**

[🌐 synit.io](https://www.synit.io/) ·
[🐳 Docker Hub](https://hub.docker.com/r/synitio/forti-intelligence) ·
[📖 Documentation](docs/operations.md) ·
[⚖️ License](LICENSE) ·
[👥 Discord Community](https://www.synit.io/discord) ·
[![Forti Intelligence MCP on mcprush](https://mcprush.com/badge/forti-intelligence-mcp/score.svg?theme=light)](https://mcprush.com/to/forti-intelligence-mcp?ref=badge)
---

## One MCP endpoint for multiple FortiGates

The MCP host connects to FortiManager and, optionally, FortiAnalyzer over their JSON-RPC APIs. FortiManager supplies the managed-device inventory and stored configuration; FortiAnalyzer supplies recorded traffic and security events. The assistant can investigate multiple FortiGates, VDOMs, ADOMs, and manager profiles through one Forti Intelligence endpoint, without configuring a separate MCP connection or credentials for each FortiGate.

**No direct FortiGate access is required from the MCP host, including for URL rating.** Current policy lookups, sessions, operational monitors, and FortiGuard rating are requested through FortiManager's device proxy. Fresh proxy calls require FortiManager to reach the selected FortiGate; rating also requires that FortiGate to obtain a FortiGuard answer. Stored configuration and already collected analyzer logs remain useful when live device access is unavailable. See [connectivity and evidence sources](docs/configuration.md#connectivity-and-evidence-sources) for the exact dependencies.

## How this differs from FortiOS 8.0 MCP support

Fortinet's [FortiOS 8.0 agentic AI protocol documentation](https://docs.fortinet.com/document/fortigate/8.0.0/new-features/845410/agentic-ai-protocol-support-in-fortios) describes detection of MCP and A2A traffic using application control, with results in logs and FortiView. That documented feature inspects AI-related network activity; it does not describe a public FortiGate-hosted MCP troubleshooting server.

| Aspect | FortiOS 8.0 MCP traffic inspection | Forti Intelligence MCP server |
| --- | --- | --- |
| Purpose | Detect and monitor agentic AI protocols in network traffic. | Let an assistant investigate Fortinet traffic paths, policies, inspection, operational state, and incidents. |
| Role of FortiGate | Inspects traffic at the firewall and records protocol activity. | Supplies stored configuration through FortiManager and current state through its device proxy. |
| Scope | MCP/A2A activity visible at the inspecting firewall. | Multiple managed FortiGates, VDOMs, ADOMs, and manager profiles, with separate analyzer log scope. |
| Evidence | Application-control signatures, AI-specific log fields, and FortiView. | Inventory, configured routes/policies, proxied live reads, and FortiAnalyzer traffic/security logs. |

Forti Intelligence uses supported FortiManager and FortiAnalyzer JSON-RPC APIs. It does not rely on FortiOS 8.0 MCP inspection or a native appliance MCP endpoint. This provides a central investigation interface for the managed environment; version and permission requirements still apply to each underlying read.

## What it helps you do

| Your question | What the assistant can establish |
| --- | --- |
| “Why can this client not reach that server?” | An ordered configured path, policy decisions at each supported hop, and matching incident logs when available. |
| “Which firewall or network contains this IP?” | Scoped interface and zone candidates, package assignments, overlaps, and inventory freshness. |
| “Why is this website blocked?” | Its FortiGuard category, URL-specific overrides, carrying policies, web-filter decisions, and SSL/SSH inspection settings. |
| “Why does live behavior differ from FortiManager?” | Policy decisions for the same protocol, the installed route for a destination, stored package installation state, revision details, routing neighbors, and SD-WAN health. |
| “Was this flow translated, and who holds this address?” | Candidate NAT objects, current sessions, and DHCP, ARP, FSSO, or firewall-user records. Actual translation needs session or log evidence. |
| “Are VPN, HA, or logging issues involved?” | Tunnel and login state, HA peer/checksum evidence, log-receipt information, and scoped appliance diagnostics. |
| “Where is this policy object used?” | References in supported policy tables, live policy hits, and any gaps that prevent a complete usage conclusion. |

You can begin with a symptom. Source and destination, protocol and ports, site or device, and incident time with timezone make the investigation more precise. The assistant can discover scope through the tools and ask for facts the available evidence cannot establish.

## From a question to a supported answer

Use the example [SYSTEM.md instructions](SYSTEM.md) in your assistant's system-instruction field. They guide scope resolution, per-hop checks, NAT handling, incident correlation, and reporting. The server also supplies built-in investigation guidance to MCP clients; `SYSTEM.md` adds a fuller process. Client support for custom instructions varies.

For example:

> Investigate why client `10.1.0.10` cannot reach server `10.30.0.20` over TCP/443 at `2026-10-02 10:05 UTC`. Show each firewall, policy and translation, the evidence for any block, and what remains unverified.

These values are fictional. This flow shows how the assistant combines the MCP capabilities with `SYSTEM.md`:

```mermaid
flowchart LR
    Q["Describe the flow<br/>and incident time"] --> S["Assistant + SYSTEM.md<br/>Resolve scope and select checks"]
    S --> I["Forti Intelligence<br/>Path, policy, NAT evidence, logs"]
    I --> A["Supported answer<br/>Finding, confidence, limits, next step"]
```

The [visual investigation guide](docs/use-cases.md) walks through this two-firewall incident, a website block, and how an operator traces a failed MCP call using its audit ID.

## What to expect from an answer

Expect a conclusion and confidence level first, followed by the flow and firewalls in order. For each hop, the assistant should identify scope, ingress and egress, route, policy/action, relevant inspection, and verified translation. Evidence should name its source and time: inventory, configuration, current lookup, or observed logs.

The answer should state the first unsupported link, any conflicting or partial reads, return-path coverage, and the smallest useful next check. A confirmed block on one firewall does not confirm the whole topology. A configured allow does not prove application delivery; empty logs do not prove traffic never occurred. Dynamic routing, NAT, installed-package state, endpoint health, or systems outside the inventory can leave gaps.

The MCP does not install policies, edit configuration, execute scripts, or commit workspaces. It supports diagnosis and recommendations for human review. Log searches create read-oriented analyzer search tasks, and URL rating can use a narrowly permitted rating POST; these can require additional API permissions. See the [log-search](docs/tools/search_fortianalyzer_logs.md#behavior-and-limits) and [URL-rating](docs/tools/rate_url.md#behavior-and-limits) documentation.

## Get started

**No Fortinet hardware?** [Run the synthetic fixtures](docs/mcp-evaluation.md#run-the-fixtures) with Go 1.27.5. They need no Fortinet credentials or model API. In the [deny fixture](docs/mcp-evaluation.md#example-denied-https-flow), the configured policy denies the synthetic HTTPS flow; the return path stays unverified.

For the source build below, use Make and Go 1.27.5 or newer. CI and the release container build use Go 1.27.5. You can also run the container. You need an MCP client, network access to your appliances, and [least-privilege API accounts](docs/configuration.md#create-api-accounts). Core FortiManager reads target 7.4.x or newer. FortiAnalyzer 7.x or newer is optional for log workflows. Release-specific proxy resources and permissions still need verification on your appliances.

Copy [config.example.yaml](config.example.yaml) to a private local configuration. Set the appliance URLs and allowed ADOMs, then supply its credential variables through your shell, MCP client, or deployment secret store. A `.env` file is not loaded automatically. If using FortiAnalyzer, set its profile `timezone`; remove that profile for FortiManager-only use.

For a new installation, use the example included in the [v4.0.1 release](https://github.com/synit-io/forti-intelligence/releases/tag/v4.0.1). For an existing deployment, keep your configuration and follow the [upgrade steps](#upgrading-to-v400).

```sh
git clone --branch v4.0.1 https://github.com/synit-io/forti-intelligence.git
cd forti-intelligence
(umask 077; cat config.example.yaml > forti-intelligence.yaml)
export FMG_USERNAME=api-readonly
export FMG_PASSWORD='replace-with-your-FortiManager-password'
# Only if you retain the FortiAnalyzer profile:
export FAZ_USERNAME=api-readonly
export FAZ_PASSWORD='replace-with-your-FortiAnalyzer-password'
make build VERSION=4.0.1
./bin/forti-intelligence --version
```

Edit the copied YAML and replace placeholder credentials before starting. Validate it without contacting appliances.

```sh
./bin/forti-intelligence --check-config --config ./forti-intelligence.yaml
```

The CLI and MCP initialization report the same version. Unversioned builds report `dev`. Pass `VERSION=4.0.1` to Make or `--build-arg VERSION=4.0.1` to Docker for this release. Follow the [deployment acceptance checklist](docs/operations.md#deployment-acceptance-checklist) after connecting.

Point your MCP client's stdio configuration at the built binary:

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

If the client starts with a clean environment, add the credential variables to its `env` configuration. Inventory loads in the background; early queries can report that it is still loading.

For multiple appliance profiles, permissions, private CAs, Streamable HTTP, bearer authentication, and Docker, follow the [configuration and deployment guide](docs/configuration.md). For freshness, caching, partial reads, or slow requests, see [operations and diagnostics](docs/operations.md). Restrict MCP access to intended users and review your client's model-provider data-sharing settings before sending sensitive inventory, identities, or logs.

For Linux on AMD64 or ARM64, use `synitio/forti-intelligence:4.0.1` from Docker Hub. [Run with Docker](docs/configuration.md#run-with-docker)

## Upgrading to v4.0.0

These v4 migration steps also apply when upgrading to v4.0.1 from an earlier major version.

Save your current binary or image reference and configuration for rollback. If you are upgrading from v2, review the [v3 migration steps](#upgrading-to-v300) first.

1. Configure at least one appliance profile. FortiAnalyzer-only deployments remain supported. Set `server.mcp_path` to a literal endpoint such as `/mcp`. Remove wildcards, escaped characters, dot segments and trailing or repeated slashes.
2. Run the new binary with [`--check-config`](docs/configuration.md#validate-before-startup) using the production configuration, environment and transport settings. This checks startup options offline. Verify connectivity and permissions with the [deployment checklist](docs/operations.md#deployment-acceptance-checklist).
3. Review clients that depend on inferred scope. Supply `vrf` for ambiguous routing instances. Treat unverified package assignments as inconclusive and check analyzer identity warnings before attributing logs to a device. See [traffic investigation](docs/tools/investigate_traffic.md) for the optional trace settings.

To roll back, restore the previous binary or image and its saved configuration together. Remove v4-only tool arguments from client requests.

## Upgrading to v3.0.0

Before changing the image, save the working v2 configuration and record its image tag or digest. Migrate a **copy**; do not overwrite ADOM scopes, permissions, or private CA settings with the example. Use the [corrected example on main](https://github.com/synit-io/forti-intelligence/blob/main/config.example.yaml), not the file bundled at the v3.0.0 tag.

| Startup symptom | What to change in the copied YAML or deployment |
| --- | --- |
| `environment variable … is unset or empty` | Supply each required variable in the **MCP process/container** environment, not just your shell or a Compose/Swarm interpolation file. v3 substitutes braced names before parsing YAML, **even in comments**. Delete unused references entirely (including commented HTTP, profile API, or rating keys from the tagged example). For an API-key-only profile, delete both `username` and `password` references. If unused, delete the whole FortiAnalyzer profile. |
| A value uses the old `$NAME` syntax | Change a deliberate variable reference to `${NAME}`. v3 leaves bare dollar signs alone, so the old form is passed literally and can cause an appliance authentication error rather than a YAML error. Substituted values still have to be valid inside the YAML scalar; be careful with quotes, backslashes, or newlines. |
| `field … not found` or `parse config` | Compare the named field and its indentation with the [configuration reference](docs/configuration.md). Correct a typo or remove an unsupported key; do not remove a working scope restriction. A top-level `defaults:` anchor is still accepted; merge it explicitly where needed, using valid keys. |
| `server.audit.syslog.user_header requires …` | If you do not need per-user audit identity (including stdio), remove only `user_header`; keep the syslog target. Otherwise use a trusted proxy that authenticates requests and **overwrites** that header, with direct access blocked, or configure a bearer token. A shared token does not verify each user's identity. |
| Non-loopback HTTP is rejected, or `mcp_path` conflicts with a built-in route | Use `/mcp` or another non-reserved path. For stdio/local HTTP, keep the default loopback listener. The Docker image binds inside the container to `0.0.0.0:8080`: publishing only on host localhost does not bypass the authentication check. Configure [HTTP authentication](docs/configuration.md#run-with-docker) rather than marking an untrusted proxy as trusted. |

Start the pinned v3.0.0 binary or image in a separate test deployment using the same transport, config mount/path, and secret injection you will use in production. Check logs for `configuration loaded` and the expected profile/ADOM scopes. Configuration loading alone is not a connectivity test: for HTTP, require an authenticated `/ready` response of 200 with the expected inventory before switching traffic. For stdio, reconnect the client and verify `inventory_status`. If you use FortiAnalyzer, also run a scoped log count; FortiManager readiness does not verify analyzer access.

- **Log search and count:** Pass the FortiAnalyzer `adom` explicitly unless the profile names exactly one allowed ADOM. This is a tool-call rule, not a startup error. Count data is returned directly under `count`, not in a JSON-RPC envelope.
- **Scope and monitoring:** If the FortiManager allowlist omits `global`, web-filter lookups leave objects found only in that ADOM unresolved. Route clients should accept `local_gateway` as a path end. For collectors upgrading from v2.1.0, syslog also adds the service IP, optional identity fields, and a UTF-8 marker before the JSON body.
- **Rollback:** Restore both the pinned previous binary/image and the original YAML/env wiring, then recheck inventory. Do not roll back using the edited v3 config.

[Configuration and deployment](docs/configuration.md) · [Readiness and diagnostics](docs/operations.md)

## Upgrading to v2.3.1

Use your existing v2.3.0 configuration. If your syslog collector passes the raw message body to a JSON parser, configure it to remove the UTF-8 byte order mark (`EF BB BF`) when present. This lets the same parser read records from v2.3.1 and from v2.3.0 after a rollback. [Audit forwarding](docs/configuration.md#audit-forwarding)

## Upgrading to v2.3.0

1. Start v2.3.0 with your existing configuration. Forwarded audit records now carry the MCP service IP in the syslog `HOSTNAME` field.
2. To group records across IP changes, set `server.audit.syslog.system_id`. To identify HTTP users, set `server.audit.syslog.user_header` to a header your authenticating proxy overwrites. Restart after adding either setting. [Audit forwarding](docs/configuration.md#audit-forwarding)

**Rollback to v2.2.0.** Remove `system_id` and `user_header` from `server.audit.syslog` before starting v2.2.0. Its parser rejects either key even with an empty value.

## Upgrading to v2.2.0

1. Start the v2.2.0 binary or container with your existing v2.1.0 configuration.
2. If you collect HTTP audit records through syslog and want to suppress the stdout copy, configure a valid `server.audit.syslog.target`, set `server.audit.syslog.suppress_http_stdout: true`, and restart. On a forwarding failure, the server writes the record and a warning to stderr. [Audit forwarding](docs/configuration.md#audit-forwarding)

**Rollback to v2.1.0.** Remove `suppress_http_stdout` from the configuration before starting the old version. v2.1.0 rejects the key even when its value is `false`.

## Upgrading to v2.1.0

Existing v2.0.0 configurations and tool calls work without edits. Audit logging starts automatically on upgrade.

### MCP audit log

Each action that reaches MCP dispatch produces one JSON record on completion. HTTP deployments write it to stdout. Local stdio clients receive protocol messages on stdout and audit records on stderr. The record includes the method, registered tool name when applicable, outcome, and duration. Arguments and results stay out of the audit record.

Use `audit_id` to find matching tool diagnostics. Set `server.audit.syslog.target` to forward a copy to a collector. [Syslog configuration](docs/configuration.md#audit-forwarding) · [Audit fields and coverage](docs/operations.md#mcp-audit-records)

## Upgrading to v2.0.0

If upgrading from v1.2.0, all 29 tool names carry over. Two changes introduced in v2.0.0 affect existing calls.

- **Generic appliance reads.** On a profile with an `adoms` allowlist, `get_fortimanager_status` and `get_fortianalyzer_data` require a supported path naming an allowed administrative domain (ADOM), except for `/sys/status`. Replace a global device read such as `/dvmdb/device` with `/dvmdb/adom/<adom>/device`. A filter on a global path does not establish ADOM scope. [Profile configuration](docs/configuration.md#fortimanager-and-fortianalyzer-profiles)
- **Firewall policy results.** When `protocol` is omitted or set to `any`, `lookup_firewall_policy` returns separate TCP and UDP decisions. A client that reads only `decisions[0]` can miss a denial. Pass the known protocol, or group decisions by manager profile, ADOM, device, VDOM, package, destination and `protocol`. [Policy lookup](docs/tools/lookup_firewall_policy.md)

Policy lookup and traffic investigation now accept IPv4 and IPv6 ping without ports. Route tracing can follow another VDOM on the same firewall. For one destination IP, device and VDOM, `resolve_route` with `live: true` adds installed routes and reported equal-cost next hops. Session lookup sends supported filters to FortiOS and reports how many rows it checked locally. [Investigation examples](docs/use-cases.md) · [Session lookup](docs/tools/get_firewall_sessions.md)

Traffic investigations use the known flow fields and flag log rows whose device or VDOM still needs verification. Analyzer device mapping and log receipt match names and serials. A missing search task can be resubmitted immediately with the returned `new_search` arguments. Raw appliance results preserve large integer IDs, timestamps and counters. [Traffic investigation](docs/tools/investigate_traffic.md) · [Log search](docs/tools/search_fortianalyzer_logs.md)

For a current flow, [trace session translations, reverse routing and per-hop logs](docs/tools/investigate_traffic.md#trace-a-current-flow). Use [`resolve_route` with `live: true`](docs/tools/resolve_route.md#routing-instances-and-comparison) to compare configured and installed forwarding in a selected VRF.

## Documentation

- [Visual investigation guide](docs/use-cases.md) for traffic, website, and MCP audit examples.
- [Tool reference](docs/tools/README.md): all 29 tools, each with a dedicated page for inputs, examples, behavior, freshness, and limits.
- [Configuration and deployment](docs/configuration.md): appliance requirements, permissions, profiles, and client connections.
- [Operations and diagnostics](docs/operations.md): inventory, caching, error handling, and request timing.
- [MCP evaluation](docs/mcp-evaluation.md) for repeatable catalog and result checks.
- [SYSTEM.md](SYSTEM.md): example assistant investigation and reporting instructions.
- [CONTEXT.md](CONTEXT.md): scope and ownership terms used in reports.

## Contributing

Issues and pull requests are welcome through [synit-io/forti-intelligence](https://github.com/synit-io/forti-intelligence). Describe the use case, affected versions, expected behavior, and a minimal reproduction. Update affected tool documentation when behavior changes. Use synthetic fixtures and anonymized examples; keep credentials, customer identifiers, appliance captures, and sensitive topology out of commits and issues. Name ADOM fixtures `test-adom-*`, and use synthetic device names consistently in requests, mocked responses, and assertions.

Run the project checks before submitting code changes:

```sh
go test -race ./...
go vet ./...
make build VERSION=4.0.1
docker build --build-arg VERSION=4.0.1 -t forti-intelligence:local .
```

## License

Forti Intelligence's original code and documentation are licensed under the [Apache License, Version 2.0](LICENSE). Dependency licenses and attribution notices are preserved in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Include both files with redistributed binaries and container images.

Report vulnerabilities through the [security policy](SECURITY.md), not through public issues.
