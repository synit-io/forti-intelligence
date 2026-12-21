# Try a firewall investigation locally

The demo runs the Forti Intelligence MCP server over stdio with a single in-memory FortiManager. It reads no deployment configuration, needs no appliance credentials and opens no network listener.

Use Go 1.27.5 and a checkout containing `examples/demo`. The v4.0.1 release used in the production setup predates this example. For a fresh checkout, clone the main branch. Skip the first two commands if you already have this directory in your checkout.

```sh
git clone --branch main https://github.com/synit-io/forti-intelligence.git
cd forti-intelligence
go build -o ./bin/forti-demo ./examples/demo
go test -v -count=1 ./examples/demo -run '^TestDemo$'
```

The test runs the investigation without a model. To ask your own questions, add this entry to your client's MCP configuration, replace the path with the absolute binary path and reconnect. The client starts and stops the demo. Use a separate session with only this server enabled.

```json
{
  "mcpServers": {
    "forti-demo": {
      "command": "/absolute/path/to/bin/forti-demo"
    }
  }
}
```

Start with this prompt.

> Use the synthetic demo to investigate why 10.0.0.42 can’t reach 203.0.113.50. Call `investigate_traffic` with source_ip 10.0.0.42, destination_ip 203.0.113.50, protocol tcp, destination_port 443 and detail compact. Then use `inventory_status` to check the package assignment. Explain what remains unverified.

The demo exposes only `inventory_status` and `investigate_traffic`. Use the exact flow arguments shown below. You may omit `detail`, request `full` or add `source_port` 54321. Other flows and extra investigation options are rejected before lookup. The live lookup error is intentional. No FortiGate or FortiAnalyzer is connected.

## Recorded investigation

On 2026-12-21, Codex (GPT-6) answered these scripted questions using a local JSON-RPC client (`codex-stdio` version 1) over stdio against the `dev` demo. The assistant issued the calls through a temporary client in the coding session. This verifies the synthetic exchange only. Timestamps and assistant wording will vary.

> **Why can’t `10.0.0.42` reach `203.0.113.50` over TCP/443?**
>
> Policy 1 in package `pkg` is the likely cause. On `fgt/root`, the configured route goes from `lan` to `wan`, and the first matching policy denies the flow. The demo has no live lookup or traffic logs, so I can’t confirm a packet was blocked. The return path was not checked.

<details>
<summary>First call · investigate_traffic</summary>

```json
{"source_ip":"10.0.0.42","destination_ip":"203.0.113.50","protocol":"tcp","destination_port":443,"detail":"compact"}
```

In `hops[0].policy.decisions[0]`, the server returned `policy_id` 1, `action` `deny` and `confidence` `likely`. The match came from configured policy. Coverage reported logs as `not requested` and the return path as `not checked`.

</details>

> **Which inventory supports that answer, and how could I confirm the block?**
>
> The `fmg` inventory snapshot at `2026-12-21T11:02:20.468417+01:00` shows `pkg` assigned to `fgt/root` in `test-adom-primary`. Assignment alone doesn’t prove installation. For a real incident, check the installed policy and look for a matching deny log on that device at the time of the attempt.

<details>
<summary>Second call · inventory_status</summary>

```json
{}
```

The snapshot's `generated_at` matched the investigation's inventory timestamp. The device's `package_targets` included package `pkg` for VDOM `root`.

</details>

[Prepare a handoff](../../docs/handoff.md)
