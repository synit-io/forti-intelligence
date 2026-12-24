# Investigate a blocked HTTPS connection without hardware

Run eight read-only MCP tools against an in-memory FortiManager, two FortiGates and a FortiAnalyzer. All device responses, sessions, lookups and traffic logs are synthetic. The server uses stdio, reads no deployment configuration and opens no network listener.

From the root of this checkout, use Go 1.27.5 to run the investigation without a model or appliance credentials.

```sh
go test -v -count=1 ./examples/demo -run '^TestDemo$'
```

## Try the conversation

[Connect your MCP client](#connect-your-mcp-client) and ask the questions below. The answers illustrate what the tools establish. Your assistant’s wording may vary.

> **Why can’t `10.1.0.10` reach `10.30.0.20` over HTTPS?**
>
> Branch policy 44 accepted the connection. The core firewall blocked it under policy 9. Both firewalls logged the attempt.

> **But the core already has an allow rule for my client. Why didn’t it match?**
>
> Policy 8 expects `10.1.0.10`. The branch replaced that source address with its outgoing interface address, `172.16.0.1`, using source NAT (network address translation). The branch session and the core denial both show `172.16.0.1:45000`.

> **Could we just allow `172.16.0.1`?**
>
> That could give another client access. I found `10.1.0.11` using the same address on port `45001`. The sample may omit other clients.

> **Would it work if the branch kept my original address?**
>
> The core would select policy 8. Its configured and simulated installed routes back to your client both point to the branch. A successful HTTPS request would still need a separate test. No settings have changed.

## Connect your MCP client

Build the demo binary from the same checkout. For a reproducible 5.0.0 walkthrough, use the `v5.0.0` tag once published.

```sh
go build -o ./bin/forti-demo ./examples/demo
```

Add this entry to your client’s MCP configuration, replace the path with the absolute binary path and reconnect. Use a separate session with only this server enabled. The client starts and stops the demo.

```json
{
  "mcpServers": {
    "forti-demo": {
      "command": "/absolute/path/to/bin/forti-demo"
    }
  }
}
```

## The synthetic network

![Client 10.1.0.10 connects over HTTPS. Branch policy 44 changes the source to 172.16.0.1. Core policy 9 denies the request before the server.](../../docs/traffic-flow.svg)

The diagram follows client A. Client B (`10.1.0.11`) shares the translated address on port `45001`. An exception based on the address alone could include both clients.

The branch routes `10.30.0.0/24` through `172.16.0.2`. The core routes `10.1.0.0/24` through `172.16.0.1`. Each firewall evaluates its own package from top to bottom.

| Package | Policy | Source | Destination | Service | Action |
| --- | --- | --- | --- | --- | --- |
| `branch-policy` | 44 · Application access | `branch-clients` | `app-server` | HTTPS | Allow with outgoing interface NAT |
| `branch-policy` | 45 · Default deny | All | All | All | Deny |
| `core-policy` | 8 · Approved client | `client-a` | `app-server` | HTTPS | Allow |
| `core-policy` | 9 · Protect application | All | `app-server` | All | Deny |

## Recorded investigation

A local JSON-RPC client (`demo-replay` version 1) exercised the compiled demo over stdio on 2026-12-24. The following calls reproduce the evidence. Both log searches share one server-generated window. The demo replays four events just before the last whole minute in that window, so event times change between runs.

**1. Discover the source port.** Call `get_firewall_sessions` with the client and server.

```json
{"device":"Branch-FW","source_ip":"10.1.0.10","destination_ip":"10.30.0.20","destination_port":443,"protocol":"tcp"}
```

The single matching session supplies `sport` 54321. Search again without `source_ip` and with `policy_id` 44 to compare the two clients.

| Original source | Source after NAT | Destination |
| --- | --- | --- |
| `10.1.0.10:54321` | `172.16.0.1:45000` | `10.30.0.20:443` |
| `10.1.0.11:54322` | `172.16.0.1:45001` | `10.30.0.20:443` |

**2. Trace the attempt.** Pass the discovered port to `investigate_traffic`.

```json
{"source_ip":"10.1.0.10","source_port":54321,"destination_ip":"10.30.0.20","destination_port":443,"protocol":"tcp","trace_nat":true,"per_hop_logs":true,"detail":"compact"}
```

- `hops[0].route.translation` shows the change to `172.16.0.1:45000`. Check `reported_fields` for the source address and port and `assumed_unchanged` for fields the session omitted. The branch’s configured match is tentative because it relies on configured routing. The simulated device lookup agrees with policy 44. The branch accept log records the translation at `2026-12-24T10:07:56Z`.
- `hops[1].logs.records` shows the same translated source, server and TCP port under policy 9 at `2026-12-24T10:07:57Z`. The core’s session sample is empty. Its deny log establishes the block. The configured route reaches the server network, but the firewall blocked this attempt before forwarding it.
- Repeat with `trace_nat` and `per_hop_logs` omitted. The core now evaluates the original address against policy 8 and warns that upstream NAT is unresolved. This is a prediction.

**3. Inspect the rules.** Use `list_firewall_policies` with `{"adom":"test-adom-primary","include_raw":true}`. Policy 44 has `nat` enabled and `ippool` disabled. Use `inventory_status` with `{"include_interfaces":true}` to check the branch’s `transit` address. Use `list_policy_objects` with `{"device":"Core-FW","object_type":"firewall/address"}` to see that `client-a` is `10.1.0.10/32`.

**4. Check the alternative.** Call `lookup_firewall_policy` twice, changing only `source_ip` from `10.1.0.10` to `172.16.0.1`. The first lookup selects policy 8 and the second selects policy 9.

```json
{"device":"Core-FW","source_interface":"transit","source_ip":"10.1.0.10","destination_ip":"10.30.0.20","destination_port":443,"protocol":"tcp"}
```

Check `resolve_route` with `{"device":"Core-FW","vdom":"root","ip":"10.1.0.10","live":true}`. The result reports `comparison.status` as `match`. Use `get_package_install_status` with `{"device":"Core-FW"}` to see the manager’s stored `installed` status. Neither check proves that a reply arrived or that the application works.

The demo limits calls to these synthetic devices and flows. It rejects hostnames, URLs, custom log windows and unsupported options before dispatch. Consult the advertised input schemas for exact arguments. For a real deployment, see the [full tool catalog](../../docs/tools/README.md) and [investigation guide](../../docs/use-cases.md).

[Prepare an incident handoff](../../docs/handoff.md)
