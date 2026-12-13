package mcpserver

import "github.com/google/jsonschema-go/jsonschema"

// constrainToolSchema mirrors existing rejection domains only. Limits which
// default/clamp, case-insensitive selectors and numeric protocol aliases remain
// open so advertising constraints does not reject previously accepted calls.
func constrainToolSchema(tool string, schema *jsonschema.Schema) {
	bound := func(field string, low, high float64) {
		if p := schema.Properties[field]; p != nil {
			p.Minimum = &low
			p.Maximum = &high
		}
	}
	offset := func() {
		if p := schema.Properties["offset"]; p != nil {
			low := float64(0)
			p.Minimum = &low
		}
	}
	if p := schema.Properties["vrf"]; p != nil {
		zero := float64(0)
		p.Minimum = &zero
	}
	switch tool {
	case "get_nat_for_flow":
		bound("port", 0, 65535)
	case "get_package_install_status":
		schema.Properties["vdom"].Description = "One VDOM. Omit for up to 48 inventoried VDOMs, or root if no VDOMs are known."
	case "get_policy_usage":
		schema.Properties["vdom"].Description = "VDOM for live hit counts, root when omitted. Object references cover the entire ADOM."
	case "get_package_history":
		schema.Properties["vdom"].Description = "Limit package assignments and install status to one VDOM. Omit for all assignments and up to 48 inventoried VDOMs."
	case "lookup_firewall_policy":
		bound("source_port", 0, 65535)
		bound("destination_port", 1, 65535)
		bound("icmp_type", 0, 255)
		bound("icmp_code", 0, 255)
	case "investigate_traffic", "resolve_route":
		bound("source_port", 0, 65535)
		bound("destination_port", 0, 65535)
		bound("icmp_type", 0, 255)
		bound("icmp_code", 0, 255)
		if p := schema.Properties["detail"]; p != nil {
			p.Enum = []any{"", "full", "compact"}
		}
	case "search_fortianalyzer_logs", "list_firewall_policies", "list_policy_objects":
		offset()
	}
}
