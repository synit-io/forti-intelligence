package mcpserver

import (
	"encoding/json"
	"fmt"
	"maps"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/service"
)

type resultMeasurement struct {
	outcome, state    string
	encoded, returned int
}

// Return compact JSON in the text block only. A typed output would make the
// SDK encode and send the same result a second time.
func (s *Server) encodeResult(tool string, value any) (*mcp.CallToolResult, any, error) {
	response, measurement, err := encodeResult(tool, value, s.config.MaxResultBytes)
	s.recordResult(tool, measurement)
	return response, nil, err
}

// encodeResult measures the attempted JSON and returned text exactly once.
// These are bytes, never tokenizer estimates. Outcomes and states are bounded.
func encodeResult(tool string, value any, maxBytes int) (*mcp.CallToolResult, resultMeasurement, error) {
	measure := resultMeasurement{outcome: "ok", state: resultState(value)}
	encoded, err := json.Marshal(value)
	if err != nil {
		measure.outcome = "serialization_error"
		return nil, measure, fmt.Errorf("encode tool result: %w", err)
	}
	measure.encoded = len(encoded)
	overflow := maxBytes > 0 && len(encoded) > maxBytes
	if overflow {
		measure.outcome = "overflow"
		fallbacks, ok := overflowResults(value)
		if !ok {
			return nil, measure, fmt.Errorf("the %s result is %d KB, above the server limit of %d KB (max_result_bytes), and was not returned. %s", tool, len(encoded)>>10, maxBytes>>10, narrowingAdvice(tool))
		}
		encoded = nil
		for _, fallback := range fallbacks {
			candidate, marshalErr := json.Marshal(fallback)
			if marshalErr == nil && len(candidate) <= maxBytes {
				encoded = candidate
				break
			}
		}
		if encoded == nil {
			encoded, _ = json.Marshal(map[string]any{"error": "result_too_large", "representation_truncated": true, "hint": narrowingAdvice(tool)})
		}
		// Valid configurations allow at least 64 KiB; retain valid JSON even in
		// direct tests with artificially tiny caps.
		if len(encoded) > maxBytes {
			encoded = []byte(`{"error":"result_too_large"}`)
		}
		if len(encoded) > maxBytes {
			return nil, measure, fmt.Errorf("max_result_bytes too small for an overflow error")
		}
	}
	measure.returned = len(encoded)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}, IsError: overflow}, measure, nil
}

func resultState(value any) string {
	switch v := value.(type) {
	case fortinet.LogSearchResult:
		if v.ErrorDetails != nil {
			return "partial"
		}
		if !v.Complete {
			return "incomplete"
		}
		return "complete"
	case service.History:
		if v.FirstMissing != "" {
			return "partial"
		}
		return "complete"
	case service.InvestigateOutput:
		return investigationState(v)
	case service.CompactInvestigation:
		return investigationState(v.InvestigateOutput)
	}
	return "unspecified"
}

// Classify every requested direction. A partial result (explicit read
// failure) takes precedence over an unfinished task elsewhere in the trace.
func investigationState(v service.InvestigateOutput) string {
	partial, incomplete := false, false
	check := func(policy *service.PolicyLookupOutput, web *service.WebFilterCheckOutput, logs *fortinet.LogSearchResult) {
		if policy != nil {
			partial = partial || len(policy.Errors) > 0 || len(policy.InventoryErrors) > 0
			incomplete = incomplete || !policy.Complete
		}
		if web != nil {
			partial = partial || len(web.Errors) > 0
			incomplete = incomplete || !web.Complete
		}
		if logs != nil {
			partial = partial || logs.ErrorDetails != nil
			incomplete = incomplete || !logs.Complete
		}
	}
	for direction := &v; direction != nil; direction = direction.ReturnPath {
		if len(direction.Errors) > 0 || len(direction.Ownership.Errors) > 0 || len(direction.Route.Errors) > 0 {
			return "partial"
		}
		incomplete = incomplete || !direction.Ownership.Ready || !direction.Route.Ready
		in := direction.Input
		if in != nil {
			missingReply := in.IncludeReturnPath && direction.ReturnPath == nil
			missingLogs := in.IncludeLogs && !in.PerHopLogs && direction.Logs == nil
			incomplete = incomplete || missingReply || missingLogs || in.PerHopLogs && len(direction.Hops) == 0
		}
		check(direction.Policy, direction.WebFilter, direction.Logs)
		for _, h := range direction.Hops {
			if len(h.Errors) > 0 {
				return "partial"
			}
			if in != nil && in.PerHopLogs && h.Logs == nil {
				incomplete = true
			}
			check(h.Policy, h.WebFilter, h.Logs)
		}
	}
	if partial {
		return "partial"
	}
	if incomplete {
		return "incomplete"
	}
	return "complete"
}

func overflowResults(value any) ([]any, bool) {
	switch v := value.(type) {
	case fortinet.LogSearchResult:
		records := v.Count
		v = omitLogEvidence(v)
		action := v.NextAction
		full := struct {
			Error                   string `json:"error"`
			RepresentationTruncated bool   `json:"representation_truncated"`
			ReturnedRecords         int    `json:"returned_records"`
			OmittedRecords          int    `json:"omitted_records"`
			fortinet.LogSearchResult
		}{"result_too_large", true, 0, records, v}
		essential := map[string]any{"error": "result_too_large", "representation_truncated": true, "omitted_records": records, "returned_records": 0, "profile": v.Profile, "adom": v.ADOM, "device": v.Device, "filter": v.Filter, "log_type": v.LogType, "start_time": v.StartTime, "end_time": v.EndTime, "task_id": v.TaskID, "offset": v.Offset, "limit": v.Limit, "complete": v.Complete, "task_complete": v.TaskComplete, "page_readable": v.PageReadable, "has_more": v.HasMore, "time_range_sent": v.TimeRangeSent, "appliance_timezone": v.ApplianceTimezone, "progress": v.Progress, "timed_out": v.TimedOut, "next_action": action, "error_details": boundedError(v.ErrorDetails), "hint": v.Hint, "omitted": "records, log receipt and diagnostic warnings; evidence completeness is unchanged"}
		minimal := map[string]any{"error": "result_too_large", "representation_truncated": true, "task_id": v.TaskID, "offset": v.Offset, "error_details": boundedError(v.ErrorDetails), "hint": "Essential query metadata exceeds max_result_bytes. Recover the original profile/ADOM/filter/device and absolute window, then narrow the filter/window at this SAME offset. No records were delivered."}
		return []any{full, essential, minimal}, true
	case service.InvestigateOutput:
		compact := service.CompactInvestigate(service.InvestigateInput{}, v)
		return investigationOverflow(compact), true
	case service.CompactInvestigation:
		return investigationOverflow(v), true
	}
	return nil, false
}

// Only reduce a page when records were actually omitted. A smaller
// request cannot shrink logstats or recover an unreadable page.
func omitLogEvidence(v fortinet.LogSearchResult) fortinet.LogSearchResult {
	v.Records = nil
	if v.LogReceipt != nil {
		v.LogReceipt = nil
		v.Warnings = append(append([]string(nil), v.Warnings...), "Receipt details omitted by the size limit. Use get_log_receipt for the selected device.")
	}
	if v.Count == 0 {
		return v
	}
	v.NextAction = smallerPageAction(v.RecoveryAction)
	v.Hint = "No records were delivered. Inspect next_action to recover the SAME offset. If limit is already 1, narrow the original filter or time window."
	return v
}

func smallerPageAction(action *fortinet.LogNextAction) *fortinet.LogNextAction {
	if action == nil || action.Arguments == nil {
		return action
	}
	if action.Kind == "smaller_page" && action.Arguments.Limit == 1 {
		return &fortinet.LogNextAction{Kind: "narrow_query", Reason: "One record exceeded the result limit. Narrow the filter or time window before retrying."}
	}
	copied := *action
	args := *action.Arguments
	args.Limit = max(1, args.Limit/2)
	copied.Arguments = &args
	return &copied
}

func boundedError(details *fortinet.ErrorInfo) *fortinet.ErrorInfo {
	if details == nil {
		return nil
	}
	copy := *details
	copy.Message = boundedText(copy.Message)
	copy.Hint = boundedText(copy.Hint)
	copy.Resource = boundedText(copy.Resource)
	return &copy
}
func boundedText(value string) string {
	if len(value) > 512 {
		return value[:512] + " [omitted]"
	}
	return value
}

func investigationOverflow(compact service.CompactInvestigation) []any {
	v := compact.InvestigateOutput
	omitted := make(map[string]int, len(compact.Omitted))
	maps.Copy(omitted, compact.Omitted)
	compact.Omitted = omitted
	compact.Hops = append([]service.InvestigateHop(nil), v.Hops...)
	for i, h := range compact.Hops {
		if h.Logs == nil {
			continue
		}
		logs := omitLogEvidence(*h.Logs)
		compact.Omitted["log_records"] += h.Logs.Count
		compact.Hops[i].Logs = &logs
	}
	if v.Logs != nil {
		logs := omitLogEvidence(*v.Logs)
		compact.Logs = &logs
		compact.Omitted["log_records"] += v.Logs.Count
	}
	hint := "Request detail=compact; if still too large, scope device and vdom, use one destination address, omit include_logs and per_hop_logs, or use focused tools. No omitted records were delivered."
	full := map[string]any{"error": "result_too_large", "representation_truncated": true, "hint": hint, "evidence": compact}
	errors := make([]string, 0, min(len(v.Errors), 8))
	for _, message := range v.Errors {
		if len(errors) >= 8 {
			break
		}
		errors = append(errors, boundedText(message))
	}
	essential := map[string]any{"error": "result_too_large", "representation_truncated": true, "flow": compact.Flow, "coverage": compact.Coverage, "errors": errors, "error_count": len(v.Errors), "omitted_hops": len(v.Hops), "omitted": "Investigation evidence did not fit; no absence or completeness claim is supported by omitted collections.", "hint": hint}
	if v.Logs != nil {
		logFallbacks, _ := overflowResults(*v.Logs)
		essential["logs"] = logFallbacks[len(logFallbacks)-2]
	}
	var recovery []map[string]any
	for i, h := range compact.Hops {
		if h.Logs != nil {
			recovery = append(recovery, map[string]any{"hop": i + 1, "device": h.Route.Device, "vdom": h.Route.VDOM, "profile": h.Logs.Profile, "adom": h.Logs.ADOM, "task_id": h.Logs.TaskID, "offset": h.Logs.Offset, "omitted_records": h.Logs.Count, "next_action": h.Logs.NextAction})
		}
	}
	if len(recovery) > 0 {
		withRecovery := maps.Clone(essential)
		withRecovery["hop_logs"] = recovery
		return []any{full, withRecovery, essential}
	}
	return []any{full, essential}
}
