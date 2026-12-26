package mcpserver

import (
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/synit-io/forti-intelligence/internal/service"
)

// Match strings.TrimSpace in both Go and JSON Schema clients. Go's \s only
// covers ASCII whitespace. Keep the byte limit in parseWebTarget, since
// maxLength would count untrimmed Unicode characters instead.
const webSpace = "[\\s\\v\\x85\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*"

// Match the authority before a path, query or fragment. The ASCII range
// $ through . includes userinfo punctuation. The suffix may contain spaces
// and Unicode. parseWebTarget validates hostnames, IPs, ports and escapes.
const webAddress = `[\w!$-.:;=@\[\]~]+([/?#][\S\s]*|` + webSpace + ")"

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
	if p := schema.Properties["policy_id"]; p != nil {
		p.Type, p.Types = "integer", nil
		p.Minimum = new(1.0)
		if tool != "get_policy_inspection" {
			p.Description += " Supply a positive ID or omit it. For implicit deny (ID 0), check traffic logs with search_fortianalyzer_logs."
		}
	}
	if p := schema.Properties["vrf"]; p != nil {
		zero := float64(0)
		p.Minimum = &zero
	}
	switch tool {
	case "rate_url", "check_web_filter", "investigate_traffic":
		address := webAddress
		if tool != "rate_url" {
			address = "(" + address + ")?"
		}
		p := schema.Properties["url"]
		p.Pattern = "^" + webSpace + address + "$"
		// With a scheme the first slash belongs to ://, not to the path.
		p.If = &jsonschema.Schema{Pattern: `^[^/?#]*://`}
		p.Then = &jsonschema.Schema{Pattern: "^" + webSpace + `[A-Za-z][A-Za-z0-9+.-]*://` + webAddress + "$"}
	}
	switch tool {
	case "rate_url", "check_web_filter":
		schema.Properties["profile"].Description = "FortiManager profile. The ADOM or device must identify one manager when omitted. Without either selector the default applies."
	case "get_firewall_sessions", "get_policy_inspection", "compare_configuration_revisions", "resolve_address_identity", "get_vpn_status", "get_ha_status", "get_routing_neighbors", "get_sdwan_status", "get_policy_usage":
		schema.Properties["profile"].Description = "FortiManager profile. Omit only when the device scope identifies one manager."
	}
	switch tool {
	case "get_routing_neighbors":
		schema.Properties["family"].Enum = []any{"ipv4", "ipv6"}
		schema.Properties["prefix"].MinLength = new(1)
		schema.Properties["peer"].MinLength = new(1)
		vrf := schema.Properties["vrf"]
		vrf.Type, vrf.Types = "integer", nil
		bound("vrf", 0, 511)
	case "get_policy_inspection":
		schema.Required = append(schema.Required, "vdom")
		schema.Properties["vdom"].Description = "One inventoried VDOM for the rule and any incident search"
		schema.Properties["table"].Enum = []any{"policy", "policy6", "security-policy", "proxy-policy"}
		incident := schema.Properties["incident"]
		incident.Type, incident.Types = "object", nil
		for _, key := range []string{"source_port", "destination_port"} {
			incident.Properties[key].Minimum, incident.Properties[key].Maximum = new(1.0), new(65535.0)
		}
		for _, kind := range service.InspectionLogTypes {
			incident.Properties["inspection_type"].Enum = append(incident.Properties["inspection_type"].Enum, kind)
		}
	case "compare_configuration_revisions":
		schema.Required = append(schema.Required, "vdom")
		schema.Properties["vdom"].Description = "One inventoried VDOM for the manual review. Revision IDs are device-wide."
		for _, key := range []string{"from_revision", "to_revision"} {
			schema.Properties[key].Minimum = new(1.0)
		}
	case "get_device_health", "inventory_status":
		values := service.HealthChecks
		if tool == "inventory_status" {
			values = service.MaintenanceChecks
			offset()
			schema.Properties["view"].Enum = []any{"", "inventory", "exceptions"}
			bound("receipt_minutes", 1, 10080)
			bound("expiry_days", 1, 365)
		}
		checks := schema.Properties["checks"]
		checks.Type, checks.Types = "array", nil
		checks.MinItems, checks.MaxItems, checks.UniqueItems = new(1), new(len(values)), true
		for _, check := range values {
			checks.Items.Enum = append(checks.Items.Enum, check)
		}
	case "get_firewall_sessions", "get_sdwan_status", "get_vpn_status":
		if tool == "get_vpn_status" {
			schema.Properties["direction"].Enum = []any{"", "inbound", "outbound"}
		}
		if tool == "get_sdwan_status" {
			schema.Properties["rule_id"].Minimum = new(1.0)
		}
		bound("source_port", 1, 65535)
		bound("destination_port", 1, 65535)
	case "check_web_filter":
		schema.Properties["table"].Enum = []any{"", "policy", "policy6", "security-policy", "proxy-policy"}
	case "get_ha_status":
		schema.Properties["vdom"].Description = "Accepted for compatibility. HA evidence covers the whole device."
	case "get_nat_for_flow":
		bound("port", 0, 65535)
	case "get_package_install_status":
		schema.Properties["vdom"].Description = "One VDOM. Omit for up to 48 inventoried VDOMs, or root if no VDOMs are known."
	case "get_policy_usage":
		bound("max_depth", 1, 12)
		schema.Properties["vdom"].Description = "VDOM for live hit counts, root when omitted. Object references cover the entire ADOM."
	case "get_package_history":
		schema.Properties["vdom"].Description = "Limit package assignments and install status to one VDOM. Omit for all assignments and up to 48 inventoried VDOMs."
	case "lookup_firewall_policy":
		bound("source_port", 0, 65535)
		bound("destination_port", 1, 65535)
		bound("icmp_type", 0, 255)
		bound("icmp_code", 0, 255)
	case "investigate_traffic", "resolve_route":
		if tool == "investigate_traffic" {
			schema.Properties["mode"].Enum = []any{"", "current", "historical", "local"}
			schema.Properties["inspection_type"].Enum = []any{""}
			for _, kind := range service.InspectionLogTypes {
				schema.Properties["inspection_type"].Enum = append(schema.Properties["inspection_type"].Enum, kind)
			}
			hops := schema.Properties["historical_hops"]
			hops.MinItems, hops.MaxItems = new(1), new(8)
			hops.Items.Required = []string{"profile", "adom", "device", "vdom"}
			hops.Items.Properties["profile"].Description = "FortiManager profile for this historical hop"
			hops.Items.Properties["adom"].Description = "FortiManager ADOM for this historical hop"
			hops.Items.Properties["vdom"].Description = "Inventoried VDOM of this historical hop"
		}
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
