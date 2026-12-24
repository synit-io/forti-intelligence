# Editable investigation handoff

Copy this Markdown into a ticket or use the JSON example below. Repeat the finding and evidence lines for each claim. Keep configured state, current lookups, observed events and inferences separate. Use the [reporting guidance](../SYSTEM.md) for confidence and evidence gaps.

```markdown
## Investigation
- Question and incident time with timezone —
- Flow, direction and relevant ports —
- Scope (profile, ADOM, device, VDOM, VRF) —
- Per hop, record ingress, egress and gateway alternatives, and why tracing stopped —
- Carrying rule (package path, table, policy ID) and any inspection gaps —
- Analyzer scope, verified logged name, actual search window, task completion and page readability —
- Translation evidence, including reported fields and any assumptions —
- Finding and confidence —
- Evidence (type, tool, source timestamp with timezone, policy or event reference) —
- Optional audit IDs for the associated calls —
- Return path and other gaps —
- Next check and what it would establish —
- Sharing review — pending
```

This example uses the [recorded synthetic investigation](../examples/demo/README.md#recorded-investigation). The two event times come from simulated traffic logs. The inventory and route reads have their own timestamps. Replace all example values with evidence from the incident being reported.

```json
{
  "synthetic": true,
  "question": "Why did HTTPS fail despite the allow rule for the client?",
  "incident_time": "2026-12-24T10:07:56Z",
  "flow": "10.1.0.10:54321 to 10.30.0.20:443 TCP",
  "scope": {"profile": "fmg", "adom": "test-adom-primary", "vdom": "root"},
  "log_scope": {"profile": "faz", "adom": "test-adom-logs"},
  "findings": [
    {
      "finding": "Branch-FW accepted the connection and translated the source to 172.16.0.1:45000.",
      "confidence": "confirmed",
      "evidence": [
        {"type": "traffic_log", "tool": "investigate_traffic", "device": "Branch-FW", "time": "2026-12-24T10:07:56Z", "policy_id": 44, "action": "accept"}
      ]
    },
    {
      "finding": "Core-FW denied the translated connection to 10.30.0.20:443.",
      "confidence": "confirmed",
      "evidence": [
        {"type": "traffic_log", "tool": "investigate_traffic", "device": "Core-FW", "time": "2026-12-24T10:07:57Z", "policy_id": 9, "action": "deny"}
      ]
    },
    {
      "finding": "The original source would match the configured allow rule on Core-FW.",
      "confidence": "likely",
      "evidence": [
        {"type": "configured_policy", "tool": "lookup_firewall_policy", "device": "Core-FW", "package": "core-policy", "inventory_snapshot_at": "2026-12-24T11:08:52.501555+01:00", "policy_id": 8}
      ]
    }
  ],
  "audit_ids": [],
  "return_path": "Core-FW has a route to 10.1.0.0/24 via 172.16.0.1. The simulated routing table agreed at 2026-12-24T11:08:52.510549+01:00.",
  "gaps": ["Reply delivery and application response unverified", "Session sample may omit other clients"],
  "next_check": "Review whether the branch can preserve the original source. The session sample also shows 10.1.0.11 using 172.16.0.1.",
  "sharing_review": "pending"
}
```

Only add [audit IDs](operations.md#mcp-audit-records) an operator can match to individual calls. Leave unknown IDs empty. They identify server actions, not traffic events.

Before investigating, check what the client sends to its model provider and restrict the available tools and appliance scope. Editing a report later cannot remove information already sent to a model.

Before sharing a report, remove credentials and raw payloads. Review addresses, hostnames, identities, URLs, topology and audit references. Replace sensitive values consistently and keep the mapping local. Compact results still contain identifiers. This template does no automatic redaction.
