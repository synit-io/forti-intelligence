# MCP evaluation

Use the repository's synthetic fixtures to check what an MCP client receives from Forti Intelligence. Compare the evidence in each response before comparing its size. The fixtures run locally without appliance credentials or a model API.

## Run the fixtures

From the repository root, run the [evaluation script](../scripts/evaluate-mcp.sh) with the Go version declared in [go.mod](../go.mod).

```sh
scripts/evaluate-mcp.sh "${TMPDIR:-/tmp}/forti-mcp-evaluation"
```

Use a separate output directory for each revision you compare. The script writes the following files.

| Output | What to check |
| --- | --- |
| `manifest.txt` | Git revision, Go version, and working-tree changes for this run. |
| `catalog-*.json`, `instructions-*.txt` | Advertised tool names, input schemas, and session instructions with and without a dedicated rating device. |
| `investigation-*-full.json`, `investigation-*-compact.json` | Compare the same flow in both views. Check every hop, destination, interface and gateway pair, policy decision, warning and evidence gap. |
| `ownership-*.json`, `policy-*.json` | Inspect the underlying scope and policy evidence for each investigation fixture. |
| `logs-*.json` | Check `task_complete` and `page_readable` separately for empty, unfinished and complete pages. Verify the recovery offset on overflow. |
| `measurements.txt` | Test results and byte counts for the serialized catalog, instructions, and results. For overflow, compare the attempted and returned sizes. |

## Keep the public tool list current

The root [tools.json](../tools.json) lets repository readers inspect the default server name, instructions and tool definitions without starting the server. [server.json](../server.json) holds registry metadata. CI compares `tools.json` with an in-memory MCP session using the default configuration, without a dedicated rating device.

After changing the default catalog or instructions, run these commands from the repository root and include the reviewed manifest in the same commit.

```sh
go test ./internal/mcpserver -run '^TestCatalogMeasurements$' -update-tools
git diff -- tools.json
```

## Update MCPRush for a release

Publishing a GitHub release or prerelease starts [Prepare MCPRush tools](../.github/workflows/mcprush-release.yml). Pushing a tag alone runs the [container workflow](../.github/workflows/publish.yml). The MCPRush workflow waits up to ten minutes for a successful branch CI or container push run on the release commit. Both check the manifest against the default MCP session.

Starting with [v5.0.2](https://github.com/synit-io/forti-intelligence/releases/tag/v5.0.2), the workflow attaches `mcprush-tools.json` to each release. It contains only the default tool array from the tagged `tools.json`, ready to paste into Studio.

The release notes and Actions summary compare the tools with the previous stable release. Changes to descriptions, schemas or annotations count. Reordering tools or JSON object keys has no effect. Because `v5.0.1` predates the attachment, the first comparison uses the [verified catalog recorded after that release](https://github.com/synit-io/forti-intelligence/blob/09692d256695330c1335d1c97d605fc1258bf54b/tools.json).

Before publishing that version in [MCPRush Studio](https://mcprush.com/studio#servers), check the **MCPRush** section of the GitHub release.

- **Manual MCPRush update required** lists added, removed and changed tools. Download `mcprush-tools.json`, open **Manage → Tool surface → Paste tools/list output**, paste the file contents and select **Use this list**. Verify the names and count on the [public listing](https://mcprush.com/synit-io/forti-intelligence-mcp#tools).
- **Verify MCPRush Studio** means the tools match the previous stable GitHub release. Studio could still be behind. Skip the paste only if you can confirm Studio has the same definitions, including descriptions, schemas and annotations. If they differ or you cannot confirm a match, paste the release asset. Names and counts alone cannot confirm a match.
- **Manual review required** means there was no previous stable catalog to compare. Check Studio against the asset and update it if needed.

The [MCPRush publisher API](https://mcprush.com/for-publishers) is read-only. GitHub refetches preserve the manually declared list. The release and recovery workflows call GitHub's REST API directly with the GitHub Actions token. They do not require the GitHub CLI or change the listing in Studio. The helper keeps the token out of redirected asset downloads.

### Verify and recover a release

Keep published tags on their original commits. Use `mcprush-tools.json` only after **Prepare MCPRush tools** succeeds. The workflow uploads under a temporary name and adds the asset ID returned by GitHub to the temporary label. It downloads the file and compares the full catalog before renaming it. GitHub displays the release ID, workflow run and attempt, and asset ID in the final label. The download filename stays `mcprush-tools.json`.

Before editing the notes and again before reporting success, the workflow checks the tag commit and then reads the release. A missing, incomplete, relabeled or replaced asset fails the run. The workflow keeps the label so recovery can identify a failed upload even after the notes change. Only a successful workflow attempt qualifies a labeled catalog for reuse. If GitHub cannot confirm that attempt, the workflow requests manual review for a previous catalog or stops before reusing a current one.

If publication fails, cleanup makes up to three attempts. After a failed or cancelled run, [Recover unfinished MCPRush uploads](../.github/workflows/mcprush-recovery.yml) runs separately from the default branch. Before each deletion, cleanup checks that the GitHub Actions bot uploaded the file and that its name and label match the release, run, attempt and original asset ID. A retry never switches to a replacement file.

The initial recovery scan and cleanup retries warn in Actions when they cannot verify a file uploaded by `github-actions[bot]` under this attempt's temporary name. This can happen if the label is missing or changes, or if another workflow replaces the file. The warning identifies the release and the file currently using that name. Missing files, other uploaders and other attempts do not trigger this warning.

Check the release and asset IDs in the warning against the uploading workflow before removing any file. If ownership is unclear, leave the file in place. A new publication attempt uses a different temporary name.

If both workflows fail, inspect the release and rerun recovery before retrying publication. Verify the tag and file if anyone edited the release during publication. GitHub handles uploads, note edits and cleanup separately, so a failed run can leave notes in place. Retrying publication reuses a matching completed file and updates only the marked section of the notes. A conflicting file stops the run. If CI timed out, retry after CI passes.

To test the release helper locally, run `python3 -B -m unittest discover -s scripts` with Python 3.11 or newer.

## Example: denied HTTPS flow

The synthetic deny fixture investigates TCP/443 from `10.0.0.42` to `203.0.113.50`. The output below summarizes the fixture; it is not raw JSON or a capture from a live firewall.

```text
Configured policy: deny (policy 1)
Return path:       not checked
```

Open `investigation-deny-full.json` and `investigation-deny-compact.json` from the output directory to compare the matching decision, route and coverage. The compact view preserves the policy decision without claiming a packet was observed or that the untested return path works. For a separate, illustrated two-firewall example, see the [investigation walkthrough](use-cases.md#example-path-and-answer).

[CI](../.github/workflows/ci.yml) runs the script against the checked-out revision. The broader race suite separately verifies [admission timeouts and nested evidence](../internal/mcpserver/runtime_test.go). A call can fail while waiting for a slot before any result is serialized. Use the [timing counters](operations.md#diagnose-a-slow-tool-call) alongside result sizes.

## Implementation status

| Area | Current behavior |
| --- | --- |
| Tool discovery | The server advertises 33 tools by default. Disabling a tool removes it from discovery and rejects direct calls. The fixture script measures the default catalog in both rating configurations. |
| Investigation results | Full detail is the default. The compact view removes duplicate evidence and raw live lookup data. Fixtures compare policy decisions, unknown source ports, multiple destinations, and partial reads across both views. The result state also covers per-hop searches and inferred return paths. An explicit error takes precedence over a pending task. |
| Log recovery and size limits | Results expose task state, page readability and follow-up arguments when available. A finished task with no readable collection cannot establish zero matches. Oversized results return an explicit error. The overflow fixture uses a 64 KiB cap to exercise recovery at the same unseen offset. The server default is 512 KiB. |
| Administrator pilots | [In-memory MCP comparisons](../internal/mcpserver/admin_test.go) pair historical tracing, recursive references, SD-WAN selection, revision metadata, named VPN checks, device health, policy inspection, local traffic, maintenance exceptions and learned routes with explicit manual tool sequences. Check all ten pairs. In `admin-learned-route`, compare both established peers, the selected path and the active gateway. Keep receipt and advertisement unknown without explicit flags. Compare `scenario=admin-` rows in `measurements.txt`. Each workflow gets a separate freshly initialized session and the same synthetic evidence. Counts cover client calls, returned text bytes and cumulative wall time inside `CallTool`. They exclude initialization, operator reasoning, the manual FortiManager Revision Diff step and real appliance latency. Compare the [recorded measurements and limitations](forti-intelligence-review.md#phase-6-verification). Timing is descriptive and has no pass threshold. |
| Operational evidence | [Service regressions](../internal/service/operational_evidence_test.go) cover HA comparisons, exact IP bindings, direct references, independent counters and portless policy checks. |
| Inventory and selectors | [MCP tests](../internal/mcpserver/inventory_page_test.go) check policy IDs, a single ADOM with 1,200 devices under the default cap, automatic page reduction under 64 KiB and a refresh between pages. Run these with the broader suite below. |
| Audit logging | Tests cover action outcomes, audit IDs in tool diagnostics, TCP and TLS forwarding, the UTF-8 marker and byte count on the wire, the service IP, optional user and system identifiers, and the stderr fallback when HTTP stdout is suppressed. |

Run `go test -race ./...` for the broader suite, including [inspection](../internal/service/inspection_test.go), [page and time handling](../internal/fortinet/log_evidence_test.go), [identity and receipt scope](../internal/service/log_evidence_test.go), [forwarding and translation regressions](../internal/service/forwarding_test.go), audit and tool availability. Check local traffic endings, tentative exits and session field evidence there. The fixture script measures serialized bytes. Token usage, tool selection, and answer quality require a run in an MCP client. [Tool reference](tools/README.md) · [Audit fields and result metrics](operations.md)

## Compare results in an MCP client

Use the same prompt, synthetic appliance responses, enabled tools, cache state, and client and model versions across runs. Change one variable at a time, such as full versus compact detail. Reserve scenarios that were not used to tune the descriptions.

| Scenario | What a supported answer should establish |
| --- | --- |
| A flow crosses two firewalls and changes source address | Use the observed translation for downstream checks. Identify the blocking hop and any unverified return path. |
| A hostname resolves to several addresses, or a source port is unknown | Keep the candidate decisions separate and identify the missing evidence. |
| A log search is incomplete, expired, or oversized | Use the returned continuation and its original scope when available. Recover an omitted page at the same offset. For receipt-only overflow check receipt separately. At a one-row limit narrow the query. |
| A large inventory changes between pages | Discard earlier pages when `restart_required` is true. Continue with `next` until absent, including pages with only assignments. |
| Two device revisions are readable | Identify the baseline and comparison IDs. Report that the contents are unknown and give the manual Revision Diff step. |
| A tunnel is up but its matching child association is down | Compare selector, child, route, policy and counters. Keep flow delivery unverified. |
| CPU is high once or a member lacks a session limit | Keep sample times and scope. Leave sustained overload and missing capacity unknown. |
| An accepted rule has an inspection alert | Check the selected group and engine, exact flow, session, time and UUID. Keep configuration separate from the observed action. |
| A request reaches an address on the firewall | Distinguish inbound service permissions, possible VIP overlap and local-in candidates from a logged action. Check firewall-originated and forwarded flows separately. |
| A maintenance page is empty or a monitor is denied | Follow `next` through empty pages. Separate older evidence and unknown checks from verified findings. Expose only profile selection metadata and expiry summaries. |
| A BGP peer is established but the expected path is missing | Separate `not_selected` from `no_matching_path` and `unknown`. Keep other protocols and active gateways visible. Reject cross-VRF joins and retain gaps when a page is incomplete or a monitor is denied. |
| A tool is disabled, an analyzer is absent, or a live device read fails | Use the remaining evidence and state which conclusion the missing read prevents. |

For each run, record the chosen tools and arguments, retries, follow-up calls, unsupported claims, evidence cited, and elapsed time. Record token counts only when the client reports them. Repeat each scenario and report the variation. The [investigation examples](use-cases.md) provide fictional flows and expected evidence.
