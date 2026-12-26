# Forti Intelligence MCP server

<img align="right" src="docs/forti-intelligence.svg" width="172" alt="A dog with a magnifying glass inspects a loose network cable">

**“The app works at headquarters. Why can’t we open it from the branch?”**

Ask in plain language. Forti Intelligence helps your assistant follow the connection across Fortinet firewalls, find the rule that allowed or blocked it, and show the evidence a network team needs to investigate.

It runs on your infrastructure and connects through the Model Context Protocol (MCP). Its **33 read-only tools** can inspect the network without changing firewall policies. The project is free and open source under Apache 2.0.

[Try the demo](#try-a-diagnosis-without-hardware) · [See the tools](docs/tools/README.md) · [Connect your network](#get-started)

[🌐 synit.io](https://www.synit.io/) ·
[🐳 Docker Hub](https://hub.docker.com/r/synitio/forti-intelligence) ·
[📖 Documentation](docs/operations.md) ·
[⚖️ License](LICENSE) ·
[👥 Discord Community](https://www.synit.io/discord) ·
[![Forti Intelligence MCP on mcprush](https://mcprush.com/badge/forti-intelligence-mcp/score.svg?theme=light)](https://mcprush.com/to/forti-intelligence-mcp?ref=badge)

---

## Try a diagnosis without hardware

> Why can’t client `10.1.0.10` reach `10.30.0.20` over HTTPS? Where did the connection stop?

![The client sends HTTPS traffic. Branch policy 44 allows it and changes its source to 172.16.0.1. Core policy 9 blocks it. Delivery to the server is unverified.](docs/traffic-flow.svg)

**The core firewall blocked the request.** The branch changed the address that the core saw. This small detail explains why an apparently correct allow rule missed.

1. **Find the attempt.** The branch saw client `10.1.0.10` using source port `54321` to reach the application on TCP port `443`.
2. **Follow the address change.** Branch policy **44** allowed the request. Source network address translation (SNAT) changed the client’s address and port to `172.16.0.1:45000`.
3. **Check the next firewall.** Core policy **8** expected the original client address. The core logged the translated connection as denied under policy **9**. The server’s response and return path remain unverified.

**Would allowing `172.16.0.1` fix it just for this client?** Another client, `10.1.0.11`, shares that address on port `45001`. An exception based on the address alone could grant access to both. The next step is to review which clients should have access and how the core can tell them apart.

This example uses two simulated firewalls, four rules and eight real MCP tools. Run the walkthrough from the repository root with Go 1.27.5. The test needs no Fortinet hardware, credentials or model account.

```sh
go test -v -count=1 ./examples/demo -run '^TestDemo$'
```

[Connect your MCP client](examples/demo/README.md#connect-your-mcp-client) · [Try the conversation](examples/demo/README.md#try-the-conversation) · [Inspect the evidence](examples/demo/README.md#recorded-investigation)

## What it helps you do

| Start with a question | What to look for |
| --- | --- |
| “Is the firewall blocking my app?” | A route through the managed firewalls, each rule in order and any matching incident logs. |
| “Why can one person open this website and another cannot?” | Compare filtering categories, URL overrides and inspection settings on the relevant policies. Check each user’s event records. |
| “Which site is this address on?” | Matching networks, interface names, zones and possible overlaps. Check when the inventory was updated. |
| “Which rule would change if we edited this object?” | Trace direct and nested references to rules and package targets. Check coverage and hit counts separately. |
| “Why is this branch using its backup link?” | Compare configured and installed routes, routing neighbors and SD-WAN link health. |
| “Both routers are connected. Why is the route missing?” | [Compare the paths to that network](docs/tools/get_routing_neighbors.md), see which peer supplied each one and check which route is active. |
| “Was this a tunnel failure or a missing log?” | Check VPN and high availability (HA) status, log receipt and the incident time window separately. |

## From a question to a supported answer

**For a support ticket**, describe what failed, where the user was, what they tried to open and when it happened. Include the time zone. A useful answer names the first supported cause, the evidence for it and what someone should check next.

**For a network investigation**, add IP addresses, protocol, ports and known device scope. For example, try this with the [synthetic demo](examples/demo/README.md).

> Trace TCP/443 from `10.1.0.10` to `10.30.0.20`. Find the source port, compare the configured rules with what each firewall logged, and show where the address changed. What would happen if the core saw the original address?

| Investigation step | Tools and evidence |
| --- | --- |
| Find the right firewall | [`resolve_ip_ownership`](docs/tools/resolve_ip_ownership.md) finds connected networks. Use the manager profile, administrative domain (ADOM), virtual domain (VDOM) and routing instance (VRF) to distinguish overlaps. |
| Trace a connection | [`investigate_traffic`](docs/tools/investigate_traffic.md) combines the path and policy checks. For a current flow, supply both ports and enable `trace_nat`. Check each hop’s incoming addresses, translation, scope and stop reason. |
| Explain a difference | [`resolve_route`](docs/tools/resolve_route.md) can compare a configured route with the installed table. [`lookup_firewall_policy`](docs/tools/lookup_firewall_policy.md) evaluates each protocol separately. Check policy order, installation status and the live lookup. |
| Verify what happened | [`get_firewall_sessions`](docs/tools/get_firewall_sessions.md) samples current activity. [`search_fortianalyzer_logs`](docs/tools/search_fortianalyzer_logs.md) looks for recorded events in the incident window. Verify the logged device name and search for the addresses visible at each hop. |

For a fleet check, ask which firewalls have stale data or failed reads. If discovery fails, a previous offline notice stays visible with its observation time. Check for a fresh status before declaring recovery. [Inventory](docs/tools/inventory_status.md) can focus on one device or return a large fleet in pages. Follow `next` through the last page, even if the remaining pages contain only errors or package assignments.

**“What happened yesterday?”** With both ports, the incident window and known firewall order, [historical mode](docs/tools/investigate_traffic.md#reconstruct-a-past-incident) follows translations in the logs. If two connections fit the evidence, it shows both and stops.

**“Who depends on this object?”** Ask for a [recursive usage check](docs/tools/get_policy_usage.md#trace-a-dependency) with the object type and name. Follow nested groups to policies and installation targets. Zero hits alone cannot establish that removal is safe.

**“Why is the branch using the backup line?”** [Check SD-WAN](docs/tools/get_sdwan_status.md) to compare the preferred link, performance targets and the interface used by a current session. A link can stay up while its performance check fails.

**“Did a change break the connection?”** [Check two device revisions](docs/tools/compare_configuration_revisions.md) for their IDs and times. Open Revision Diff in FortiManager to see what changed. A revision timestamp alone cannot tell you which policy was installed.

**“The VPN is up. Why can’t the branch reach the app?”** Give [VPN status](docs/tools/get_vpn_status.md) the tunnel name and connection details. Check whether the tunnel covers those addresses and ports, which part is active and which way the byte counters show traffic.

**“Is the firewall running out of room?”** [Device health](docs/tools/get_device_health.md) checks CPU, memory and open connections against reported limits. Compare readings over time before concluding the firewall is overloaded.

**“The firewall allowed the connection. Why did the download fail?”** [Check the rule’s protections](docs/tools/get_policy_inspection.md). An antivirus or intrusion prevention event can show what happened after the firewall accepted the connection. A rule setting alone cannot.

**“Why can’t I reach the firewall itself?”** [Check local traffic](docs/tools/investigate_traffic.md#investigate-local-traffic) to see which services the address permits, which rules may apply and whether a log confirms a denial. The same address might also forward traffic to a server.

**“What needs attention before tonight’s maintenance?”** Start with [inventory exceptions](docs/tools/inventory_status.md#review-maintenance-exceptions) for offline devices, older data and configuration mismatches. Choose extra checks for log receipt, package status, cluster health, support and certificate dates or monitor access.

The full server supports these investigations. The offline demo exposes [eight selected tools](examples/demo/README.md). [SYSTEM.md](SYSTEM.md) contains optional investigation instructions for your assistant. The [visual guide](docs/use-cases.md) covers traffic, filtering, failed tool calls, dependency checks, backup links, learned routes, VPNs and maintenance checks.

## What to expect from an answer

- **Configured** means the stored rules and routes predict a result. An allow rule alone cannot establish that the application responded.
- **Observed** means a device or log reported something at a particular time. A live session today cannot confirm yesterday’s incident.
- **Unverified** means the available evidence leaves a gap. A missing source port, several possible next hops or a partial session can change the answer. Traffic addressed to the firewall itself needs a separate local-service check.

An empty log page is useful only if the search finished and the page was readable. A missing web filter profile can mean the server lacked permission to read it. Ask which checks succeeded and which remain uncertain.

For a rule, ask for the device, virtual domain (VDOM), package, table and ID. The same number can identify different rules. The [handoff template](docs/handoff.md) turns these details into a ticket.

## Permissions and data flow

![The MCP client communicates with the selected model and Forti Intelligence. Forti Intelligence queries FortiManager for configuration and proxied live reads and optionally FortiAnalyzer for stored logs.](docs/evidence-map.svg)

1. **Your client** sends tool requests and receives results. It may send device identifiers, network details, user identities and raw logs to your chosen model provider. Review its data-sharing settings.
2. **Forti Intelligence** authenticates to the configured appliances. A local stdio client may supply credentials through its environment. A remote HTTP client needs access to the MCP endpoint. Use [scoped accounts](docs/configuration.md#create-api-accounts) and [tool controls](docs/configuration.md#enable-or-disable-mcp-tools).
3. **FortiManager** supplies inventory and configuration. It proxies live requests to managed FortiGates. **FortiAnalyzer** can supply previously collected logs when configured.

## One MCP endpoint for multiple FortiGates

One server can query multiple manager profiles, ADOMs, devices and VDOMs. The MCP host needs no direct connection to each FortiGate. Live checks depend on FortiManager reaching that device. URL rating also requires a FortiGuard answer. Stored configuration and existing logs can still help during an outage. [Connectivity requirements](docs/configuration.md#connectivity-and-evidence-sources)

The tools cannot edit configuration, install policies, commit workspaces or execute scripts. [Log searches](docs/tools/search_fortianalyzer_logs.md#behavior-and-limits) create analyzer search tasks. [URL rating](docs/tools/rate_url.md#behavior-and-limits) can use a narrowly scoped POST. Combined investigations can still perform these reads when the corresponding standalone tools are disabled.

### How this differs from FortiOS 8.0 MCP support

Fortinet’s [FortiOS 8.0 agentic AI protocol inspection](https://docs.fortinet.com/document/fortigate/8.0.0/new-features/845410/agentic-ai-protocol-support-in-fortios) identifies MCP and A2A traffic through application control, logs and FortiView. Forti Intelligence runs as a separate troubleshooting server using FortiManager and FortiAnalyzer JSON-RPC APIs. It works independently of that inspection feature.

## Get started

**Upgrading from 4.x?** Read the [5.0 upgrade guide](docs/configuration.md#upgrade-from-4x) before switching. Inventory is now paged, several results are smaller and some inputs have stricter checks.

The commands below use [v5.0.2](https://github.com/synit-io/forti-intelligence/releases/tag/v5.0.2). This patch publishes the 33 default tool definitions in [tools.json](tools.json) and attaches the [MCPRush catalog](docs/mcp-evaluation.md#update-mcprush-for-a-release) to the GitHub release. The tools are unchanged from 5.0.1. No client or configuration changes are required.

For a development build from an existing checkout, skip the first two commands and run `make build`. See [MCP evaluation](docs/mcp-evaluation.md) for repeatable offline checks.

For the source build below, use Make and Go 1.27.5 or newer. CI and the release container build use Go 1.27.5. You can also run the container. You need an MCP client, network access to your appliances, and [least-privilege API accounts](docs/configuration.md#create-api-accounts). Core FortiManager reads target 7.4.x or newer. FortiAnalyzer 7.x or newer is optional for log workflows. Release-specific proxy resources and permissions still need verification on your appliances.

Use [config.example.yaml](config.example.yaml) from the release you install. The commands below create a private copy for a new installation. Set the appliance URLs and allowed ADOMs, then supply its credential variables through your shell, MCP client, or deployment secret store. A `.env` file is not loaded automatically. If using FortiAnalyzer, set its profile `timezone`. Remove that profile for FortiManager-only use.

```sh
git clone --branch v5.0.2 https://github.com/synit-io/forti-intelligence.git
cd forti-intelligence
(umask 077; cat config.example.yaml > forti-intelligence.yaml)
export FMG_USERNAME=api-readonly
export FMG_PASSWORD='replace-with-your-FortiManager-password'
# Only if you retain the FortiAnalyzer profile:
export FAZ_USERNAME=api-readonly
export FAZ_PASSWORD='replace-with-your-FortiAnalyzer-password'
make build VERSION=5.0.2
./bin/forti-intelligence --version
```

Edit the copied YAML and replace placeholder credentials before starting. Validate it without contacting appliances.

```sh
./bin/forti-intelligence --check-config --config ./forti-intelligence.yaml
```

The CLI and MCP initialization report the same version. Unversioned builds report `dev`. Pass `VERSION=5.0.2` to Make or `--build-arg VERSION=5.0.2` to Docker for this release. Follow the [deployment acceptance checklist](docs/operations.md#deployment-acceptance-checklist) after connecting.

Point your MCP client’s stdio configuration at the built binary.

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

For Linux on AMD64 or ARM64, [build locally](docs/configuration.md#build-the-container-locally) or [run `synitio/forti-intelligence:5.0.2`](docs/configuration.md#run-with-docker) from Docker Hub. Both use a shell-free [Docker Hardened Image](https://hub.docker.com/hardened-images/catalog/dhi/static/guides) and run as a non-root user. Running the published image requires no `dhi.io` account.

## MCP audit log

Each action that reaches MCP dispatch produces one JSON record on completion. HTTP deployments write it to stdout. Local stdio clients receive protocol messages on stdout and audit records on stderr. The record includes the method, registered tool name when applicable, outcome, and duration. Arguments and results stay out of the audit record.

Use `audit_id` to find matching tool diagnostics. Set `server.audit.syslog.target` to forward a copy to a collector. [Syslog configuration](docs/configuration.md#audit-forwarding) · [Audit fields and coverage](docs/operations.md#mcp-audit-records)

## Documentation

- [Editable handoff](docs/handoff.md) for Markdown and JSON incident reports.
- [Prometheus alerts](examples/monitoring/README.md) for inventory freshness, scrape failures and unavailable devices.
- [Visual investigation guide](docs/use-cases.md) for traffic, website, and MCP audit examples.
- [Tool reference](docs/tools/README.md) for inputs, examples, behavior, freshness and limits for all 33 tools. You can [enable or disable individual tools](docs/configuration.md#enable-or-disable-mcp-tools).
- [Configuration and deployment](docs/configuration.md) for appliance requirements, permissions, profiles, and client connections.
- [Operations and diagnostics](docs/operations.md) for inventory, caching, error handling, and request timing.
- [MCP evaluation](docs/mcp-evaluation.md) for repeatable catalog and result checks.
- [SYSTEM.md](SYSTEM.md) for example assistant investigation and reporting instructions.
- [CONTEXT.md](CONTEXT.md) for scope, forwarding and translation terms used in reports.

## Contributing

Issues and pull requests are welcome through [synit-io/forti-intelligence](https://github.com/synit-io/forti-intelligence). Describe the use case, affected versions, expected behavior, and a minimal reproduction. Update affected tool documentation when behavior changes. Use synthetic fixtures and anonymized examples. Keep credentials, customer identifiers, appliance captures, and sensitive topology out of commits and issues. Name ADOM fixtures `test-adom-*`, and use synthetic device names consistently in requests, mocked responses, and assertions.

During development, run focused tests and reuse the Go build cache. If a sandbox blocks the default cache, set `GOCACHE` to one writable directory for the task. The tests need loopback sockets. If access is uncertain, check it first with `go test -count=1 -run '^TestHTTPStartupRejectsOccupiedAddress$' ./cmd/forti-intelligence`.

Run the project checks before submitting code changes. For the default container build, sign in once with `docker login dhi.io` using a Docker ID. To run the same build as pull-request CI without a registry login, add `--build-arg RUNTIME=distroless` to the Docker command.

```sh
go test -race ./...
go vet ./...
make build
docker build -t forti-intelligence:local .
```

[CI](.github/workflows/ci.yml) also runs the [MCP fixtures](docs/mcp-evaluation.md), [monitoring tests](examples/monitoring/README.md) and a container startup check without external networking. The [release workflow](.github/workflows/publish.yml) uses one commit for verification and publication. A manual run verifies the requested tag by default. See [release checks](docs/configuration.md#container-release-checks) for details.

Each new GitHub release includes `mcprush-tools.json` and a summary of tool changes. Check the [MCPRush release instructions](docs/mcp-evaluation.md#update-mcprush-for-a-release) to see when to update the listing in Studio.

## License

Forti Intelligence's original code and documentation are licensed under the [Apache License, Version 2.0](LICENSE). Dependency licenses and attribution notices are preserved in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Include both files with redistributed binaries and container images.

Report vulnerabilities through the [security policy](SECURITY.md), not through public issues.
