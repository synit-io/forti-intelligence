package mcpserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/service"
)

func TestAdmissionTimeoutIsMeasured(t *testing.T) {
	cfg := config.Default()
	cfg.Server.RequestTimeout = "40ms"
	var logs bytes.Buffer
	s := New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, slog.New(slog.NewJSONHandler(&logs, nil)))
	session := memorySession(t, s)
	for range maxConcurrentToolCalls {
		if err := s.admit(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer s.releaseSlot()
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "inventory_status", Arguments: map[string]any{}})
	if err != nil || !result.IsError {
		t.Fatalf("expected busy response: %v %v", err, result)
	}
	metrics := s.Prometheus(nil)
	for _, line := range []string{`tool_calls_total{tool="inventory_status",outcome="error"} 1`, `tool_admission_failures_total{tool="inventory_status"} 1`, `tool_admission_wait_seconds_sum{tool="inventory_status"}`, `tool_fortinet_requests_total{tool="inventory_status"} 0`} {
		if !strings.Contains(metrics, line) {
			t.Errorf("missing metric %s", line)
		}
	}
	completed := 0
	for line := range bytes.Lines(logs.Bytes()) {
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatal(err)
		}
		if entry["msg"] != "MCP tool completed" {
			continue
		}
		completed++
		wait, _ := entry["admission_wait"].(float64)
		elapsed, _ := entry["duration"].(float64)
		if wait < float64(30*time.Millisecond) || elapsed < wait || entry["admitted"] != false || entry["fortinet_requests"] != float64(0) || entry["outcome"] != "error" {
			t.Errorf("bad admission diagnostic: %s", line)
		}
	}
	if completed != 1 {
		t.Errorf("expected one completion, got %d", completed)
	}
}

func TestNestedInvestigationEvidence(t *testing.T) {
	ready := service.InvestigateOutput{}
	ready.Ownership.Ready = true
	ready.Route.Ready = true
	for _, tc := range []struct {
		name  string
		log   fortinet.LogSearchResult
		reply *service.InvestigateOutput
		want  string
	}{
		{"pending hop", fortinet.LogSearchResult{TaskID: "7"}, nil, "incomplete"},
		{"failed hop", fortinet.LogSearchResult{ErrorDetails: &fortinet.ErrorInfo{Kind: fortinet.ErrorKindTimeout}}, nil, "partial"},
		{"partial reverse", fortinet.LogSearchResult{Complete: true}, &service.InvestigateOutput{Errors: []string{"route unavailable"}}, "partial"},
		{"unfinished reverse", fortinet.LogSearchResult{Complete: true}, &service.InvestigateOutput{}, "incomplete"},
		{"error before pending", fortinet.LogSearchResult{}, &service.InvestigateOutput{Errors: []string{"policy unavailable"}}, "partial"},
		{"complete", fortinet.LogSearchResult{Complete: true}, &ready, "complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := ready
			full.Hops = []service.InvestigateHop{{Logs: &tc.log}}
			full.ReturnPath = tc.reply
			compact := service.CompactInvestigate(service.InvestigateInput{PerHopLogs: true, IncludeReturnPath: tc.reply != nil}, full)
			if a, b := resultState(full), resultState(compact); a != tc.want || b != tc.want {
				t.Errorf("state %s/%s want %s", a, b, tc.want)
			}
			if tc.reply != nil && !slices.Contains(compact.EvidenceSources, "Inferred return path from the last managed egress") {
				t.Error("missing reverse provenance")
			}
			if !slices.Contains(compact.EvidenceSources, "FortiAnalyzer observed logs") {
				t.Error("missing analyzer provenance")
			}
		})
	}
}
