# Editable investigation handoff

Copy this Markdown into a ticket or use the JSON example below. Repeat the finding and evidence lines for each claim. Keep configured state, current lookups, observed events and inferences separate. Use the [reporting guidance](../SYSTEM.md) for confidence and evidence gaps.

```markdown
## Investigation
- Question and incident time with timezone —
- Flow, direction and relevant ports —
- Scope (profile, ADOM, device, VDOM) —
- Finding and confidence —
- Evidence (type, tool, source timestamp with timezone, policy or event reference) —
- Optional audit IDs for the associated calls —
- Return path and other gaps —
- Next check and what it would establish —
- Sharing review — pending
```

This editable example follows the [synthetic investigation](../examples/demo/README.md#recorded-investigation). The timestamp describes the inventory snapshot. The incident time is unknown.

```json
{
  "question": "Why might HTTPS fail?",
  "incident_time": null,
  "flow": "10.0.0.42 to 203.0.113.50 TCP/443",
  "scope": {"profile": "fmg", "adom": "test-adom-primary", "device": "fgt", "vdom": "root"},
  "findings": [{
    "finding": "Configured policy 1 in pkg would deny this flow.",
    "confidence": "likely",
    "evidence": [{
      "type": "configured_policy",
      "tool": "investigate_traffic",
      "inventory_snapshot_at": "2026-12-21T11:02:20.468417+01:00",
      "policy_id": 1,
      "audit_ids": []
    }]
  }],
  "return_path": "not checked",
  "gaps": ["Installation unverified", "Live lookup unavailable", "No traffic logs requested"],
  "next_check": "Check the installed policy and a matching deny log at the incident time.",
  "sharing_review": "pending"
}
```

Only add [audit IDs](operations.md#mcp-audit-records) an operator can match to individual calls. Leave unknown IDs empty. They identify server actions, not traffic events.

Before investigating, check what the client sends to its model provider and restrict the available tools and appliance scope. Editing a report later cannot remove information already sent to a model.

Before sharing a report, remove credentials and raw payloads. Review addresses, hostnames, identities, URLs, topology and audit references. Replace sensitive values consistently and keep the mapping local. Compact results still contain identifiers. This template does no automatic redaction.
