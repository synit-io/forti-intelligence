package fortinet

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
)

func TestLogPageEvidence(t *testing.T) {
	q := LogSearchRequest{ADOM: "test-adom-one", Filter: "action=deny", Offset: 8, Limit: 1}
	for _, page := range []any{
		map[string]any{"percentage": 100, "total-count": 4},
		[]any{map[string]any{"percentage": 100, "data": nil}},
		map[string]any{"progress": 100, "logs": []any{nil}},
		map[string]any{"percentage": 100, "data": "unavailable"},
		map[string]any{"progress": 100, "result": map[string]any{"records": "unavailable"}},
	} {
		got := logSearchResult("faz", q, q.Filter, "21", 8, 1, page, false, nil)
		if got.Complete || got.PageReadable || !got.TaskComplete || got.Progress != 100 || got.NextAction == nil || got.NextAction.Arguments == nil || got.NextAction.Arguments.Offset != 8 || got.NextAction.Arguments.TaskID != "21" || got.NextAction.Arguments.Filter != q.Filter || strings.Contains(got.Hint, "No records") {
			t.Errorf("unreadable page: %+v", got)
		}
	}
	rows := []any{map[string]any{"id": 42, "data": "raw", "srcip": "192.0.2.2"}, map[string]any{"id": 43, "data": "second", "dstip": "192.0.2.3"}}
	for _, v := range [][]any{rows, rows[:1], {}, {map[string]any{"id": 42, "policyid": 7}}, {map[string]any{"data": "raw"}}, {map[string]any{"id": 42, "data": "raw"}}} {
		for _, page := range []any{v, map[string]any{"result": map[string]any{"records": v}}, []any{map[string]any{"payload": map[string]any{"logs": v}}}} {
			got := logSearchResult("faz", q, q.Filter, "", 8, 1, page, false, nil)
			if !got.Complete || !got.TaskComplete || !got.PageReadable || got.Count != len(v) || !reflect.DeepEqual(got.Records, v) || taskID(page) != "" {
				t.Errorf("page %v yielded %+v", page, got)
			}
		}
	}
}

func TestLogPageDistinguishesTaskSummariesFromRows(t *testing.T) {
	summaries := []any{
		map[string]any{"taskid": 41, "progress_percent": 25},
		map[string]any{"taskid": 42, "progress_percent": 50},
	}
	for _, page := range []any{summaries, map[string]any{"data": summaries}} {
		result := logSearchResult("faz", LogSearchRequest{Limit: 25}, "", "", 0, 25, page, false, nil)
		if result.Complete || result.PageReadable || result.Count != 0 || taskID(page) != "" {
			t.Errorf("task summaries returned as traffic: complete=%v readable=%v count=%d", result.Complete, result.PageReadable, result.Count)
		}
	}
	row := map[string]any{"tid": 7, "srcip": "192.0.2.1"}
	for _, page := range [][]any{{row}, {row, row}} {
		if rows, _, _, _, _ := logPage(page); taskID(page) != "" || len(rows) != len(page) {
			t.Errorf("mistook a log row with tid for task metadata: %v", page)
		}
	}
}

func TestLogTaskUsesOuterProgressForNestedMetadata(t *testing.T) {
	metadata := map[string]any{"tid": 42, "data": []any{}}
	page := map[string]any{"percentage": 25, "data": metadata}
	if id := taskID(page); id != "42" {
		t.Errorf("incomplete page lost task ID: %q", id)
	}
	page["percentage"] = 100
	if id := taskID(page); id != "" {
		t.Errorf("completed page supplied a task to poll: %q", id)
	}
}

func TestSearchLogsPollsUnfinishedSubmissionWithEmptyPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, param := decodeRPC(t, r)
		result := map[string]any{"tid": 42, "percentage": 25, "data": []any{}}
		if request["method"] == "get" {
			if param["url"] != "/logview/adom/test-adom-primary/logsearch/42" {
				t.Errorf("unexpected poll resource %v", param["url"])
			}
			result = map[string]any{"percentage": 100, "data": []any{map[string]any{"srcip": "192.0.2.1"}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	defer server.Close()
	client, err := NewFortiAnalyzer(apiKeyProfile("faz", config.ProductFortiAnalyzer, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	result, err := client.SearchLogs(t.Context(), LogSearchRequest{ADOM: "test-adom-primary"})
	if err != nil || result.TaskID != "42" || !result.Complete || result.Count != 1 {
		t.Fatalf("task=%v complete=%v count=%d err=%v", result.TaskID, result.Complete, result.Count, err)
	}
}

func legacyAnalyzer(t *testing.T, zone string) *FortiAnalyzer {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, param := decodeRPC(t, r)
		result := map[string]any{"percentage": 100, "data": []any{}}
		if param["time-range"] != nil {
			result = map[string]any{"tid": 7}
		} else if param["offset"] == float64(8) {
			result = map[string]any{"percentage": 100, "total-count": 4}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": req["id"], "result": result})
	}))
	t.Cleanup(srv.Close)
	cfg := apiKeyProfile("faz", config.ProductFortiAnalyzer, srv.URL)
	cfg.ADOMs = []string{"test-adom-one", "test-adom-two"}
	cfg.Timezone = zone
	c, err := NewFortiAnalyzer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	c.timeFormat.Store(2)
	return c
}

func TestUnreadableFinishedTaskRetainsSamePage(t *testing.T) {
	c := legacyAnalyzer(t, "")
	q := LogSearchRequest{ADOM: "test-adom-one", Filter: "action=deny", Offset: 8, Limit: 1}
	first, err := c.SearchLogs(t.Context(), q)
	if err != nil || !first.TaskComplete || first.PageReadable || first.Complete || first.NextAction == nil || first.NextAction.Arguments == nil {
		t.Fatalf("finished task: %+v %v", first, err)
	}
	args := first.NextAction.Arguments
	next, err := c.SearchLogs(t.Context(), LogSearchRequest{ADOM: args.ADOM, TaskID: args.TaskID, Offset: args.Offset, Limit: args.Limit})
	if err != nil || next.Complete || !next.Resumed || next.Filter != q.Filter || next.Offset != 8 || next.TaskID != "7" || !next.StartTime.Equal(first.StartTime) {
		t.Fatalf("wrong continuation: %+v %v", next, err)
	}
}

func TestLegacySearchIdentityAndWarnings(t *testing.T) {
	for _, zone := range []string{"", "Europe/Berlin"} {
		c := legacyAnalyzer(t, zone)
		q := LogSearchRequest{ADOM: "test-adom-one", StartTime: time.Date(2026, 7, 12, 14, 0, 0, 0, time.FixedZone("", 7200))}
		q.EndTime = q.StartTime.Add(time.Hour)
		search := func(q LogSearchRequest) LogSearchResult {
			t.Helper()
			r, e := c.SearchLogs(t.Context(), q)
			if e != nil {
				t.Fatal(e)
			}
			return r
		}
		first := search(q)
		if first.Resumed || first.TimeRangeSent["start"] != "2026-07-12T14:00:00" {
			t.Fatal(first)
		}
		again := search(q)
		explicit := search(LogSearchRequest{ADOM: q.ADOM, TaskID: "7"})
		for _, res := range []LogSearchResult{again, explicit} {
			if !res.Resumed || (zone == "") != strings.Contains(strings.Join(res.Warnings, " "), "timezone") {
				t.Errorf("zone %q resume %+v", zone, res)
			}
		}
		q.StartTime, q.EndTime = q.StartTime.UTC(), q.EndTime.UTC()
		next := search(q)
		if next.Resumed != (zone != "") || zone == "" && next.TimeRangeSent["start"] != "2026-07-12T12:00:00" {
			t.Errorf("wrong reuse in %q: %+v", zone, next)
		}
		if zone != "" {
			q.StartTime = time.Date(2026, 10, 25, 0, 15, 0, 0, time.UTC)
			q.EndTime = q.StartTime.Add(10 * time.Minute)
			earlier := search(q)
			q.StartTime = q.StartTime.Add(time.Hour)
			q.EndTime = q.EndTime.Add(time.Hour)
			later := search(q)
			if later.Resumed || earlier.TimeRangeSent["start"] != later.TimeRangeSent["start"] {
				t.Error("two different instants in a repeated local hour must remain separate")
			}
		}
	}
}

func TestSameTaskAcrossADOMs(t *testing.T) {
	c := legacyAnalyzer(t, "")
	for _, adom := range c.rpc.profile.ADOMs {
		if _, err := c.SearchLogs(t.Context(), LogSearchRequest{ADOM: adom, Filter: "name=" + adom, Limit: 3}); err != nil {
			t.Fatal(err)
		}
	}
	for _, adom := range c.rpc.profile.ADOMs {
		r, err := c.SearchLogs(t.Context(), LogSearchRequest{ADOM: adom, TaskID: "7"})
		if err != nil || r.Filter != "name="+adom || r.StartTime.IsZero() || r.TimeRangeSent == nil {
			t.Errorf("%s recovery: %+v %v", adom, r, err)
		}
	}
}

func TestShortLogPageWithContinuation(t *testing.T) {
	q := LogSearchRequest{ADOM: "test-adom-one", Limit: 25, Offset: 4}
	for _, flag := range []string{"has_more", "truncated", "limit_reached"} {
		for _, rows := range [][]any{{map[string]any{"srcip": "192.0.2.1"}}, {}} {
			page := map[string]any{"percentage": 100, "data": map[string]any{flag: true, "records": rows}}
			got := logSearchResult("faz", q, "", "7", 4, 25, page, false, nil)
			if !got.TaskComplete || !got.PageReadable || got.Count != len(rows) || got.NextAction == nil || strings.Contains(got.Hint, "Zero records") {
				t.Fatalf("short page silently closed: %+v", got)
			}
			if len(rows) == 0 {
				if got.NextAction.Kind != "narrow_query" || got.NextAction.Arguments != nil {
					t.Fatalf("empty page offered a continuation loop: %+v", got.NextAction)
				}
			} else if got.NextAction.Kind != "page" || got.NextAction.Arguments == nil || got.NextAction.Arguments.Offset != 5 || got.NextAction.Arguments.TaskID != "7" {
				t.Fatalf("wrong continuation: %+v", got.NextAction)
			}
		}
	}
}
