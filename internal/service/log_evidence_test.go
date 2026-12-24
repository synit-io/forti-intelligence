package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

func TestVerifiedAnalyzerMapping(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rows     []map[string]any
		verified bool
		reason   string
	}{
		{"unique", []map[string]any{{"sn": "FGT123", "devname": "logged"}}, true, ""},
		{"collision", []map[string]any{{"sn": "FGT123", "devname": "logged"}, {"sn": "other", "devname": "LOGGED"}}, false, "not unique"},
		{"cluster", []map[string]any{{"sn": "FGT123", "devid": "cluster", "devname": "logged"}}, false, "conflict"},
		{"alias", []map[string]any{{"name": "fgt", "devname": "logged"}}, false, "No analyzer record"},
		{"missing-name", []map[string]any{{"sn": "FGT123"}}, false, "no logged device name"},
		{"duplicate-serial", []map[string]any{{"sn": "FGT123", "devname": "one"}, {"sn": "FGT123", "devname": "two"}}, false, "Multiple analyzer records"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, _, faz := deskFixture(t)
			faz.devices = tc.rows
			v, err := app.MapAnalyzerDevice(t.Context(), AnalyzerDeviceQuery{Device: "fgt"})
			if err != nil {
				t.Fatal(err)
			}
			m := v.(map[string]any)
			if m["verified"] != tc.verified || m["analyzer_profile"] != "faz" || m["profile"] != "fmg" || m["adom"] != "test-adom-branch" || (m["verified_devname"] == "logged") != tc.verified || !strings.Contains(m["reason"].(string), tc.reason) {
				t.Errorf("identity result: %v", m)
			}
		})
	}
}

func TestNoReceiptForUnreadableOrUnknownScope(t *testing.T) {
	app, _, faz := deskFixture(t)
	for _, readable := range []bool{false, true} {
		faz.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
			result := fortinet.LogSearchResult{ADOM: q.ADOM, Limit: 1, TaskID: "7", TaskComplete: true, PageReadable: readable, Complete: readable}
			if readable {
				result.NextAction = &fortinet.LogNextAction{Kind: "recover_scope"}
			}
			return result, nil
		}
		got, err := app.SearchLogs(t.Context(), "faz", fortinet.LogSearchRequest{Limit: 1})
		if err != nil || got.LogReceipt != nil || len(faz.reads) != 0 {
			t.Errorf("unexpected receipt for unresolved page: %+v %v", got, err)
		}
	}
}

func TestEmptySearchReceiptAndCountWindow(t *testing.T) {
	app, _, faz := deskFixture(t)
	for i := range 250 {
		faz.devices = append(faz.devices, map[string]any{"devname": fmt.Sprintf("other-%d", i), "serial": "logged", "lastlog": 1})
	}
	faz.devices = append(faz.devices, map[string]any{"devname": "logged", "lastlog": 2})
	faz.search = func(q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
		return fortinet.LogSearchResult{Profile: "faz", ADOM: q.ADOM, Device: q.Device, TaskID: "7", Limit: q.Limit, Complete: true, TaskComplete: true, PageReadable: true, Records: []any{}, StartTime: q.StartTime, EndTime: q.EndTime, TimeRangeSent: map[string]string{"start": "2026-10-25T02:00:00"}, Timezone: "UTC+02", ApplianceTimezone: "Europe/Berlin", Warnings: []string{"check time"}}, nil
	}
	q := fortinet.LogSearchRequest{Limit: 1, Device: "logged"}
	got, err := app.SearchLogs(t.Context(), "faz", q)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got.LogReceipt)
	if strings.Contains(string(b), "other-") || !strings.Contains(string(b), "lastlog") || !strings.Contains(string(b), "read_at") {
		t.Errorf("unscoped or missing receipt, %d bytes", len(b))
	}
	q.Device = ""
	wide, err := app.SearchLogs(t.Context(), "faz", q)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(wide.LogReceipt)
	if len(b) > 10000 || !strings.Contains(string(b), `"truncated":true`) || !strings.Contains(string(b), `"matched_count":251`) {
		t.Errorf("unbounded summary: %d bytes", len(b))
	}
	receipt, ok := got.LogReceipt.(map[string]any)
	broad, ok2 := wide.LogReceipt.(map[string]any)
	if !ok || !ok2 || receipt["read_at"] == nil || receipt["read_at"] != broad["read_at"] || len(faz.reads) != 1 {
		t.Error("original receipt time or cache lost")
	}
	v, err := app.CountFortiAnalyzerLogs(t.Context(), LogFocusQuery{Device: "logged", Start: "2026-10-25T02:00:00+02:00", End: "2026-10-25T02:01:00+02:00", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	count := v.(map[string]any)
	if count["start_time"] == (time.Time{}) || count["start_time"] == nil || count["end_time"] == nil || count["time_range_sent"] == nil || count["appliance_timezone"] != "Europe/Berlin" || count["warnings"] == nil || count["count"] == nil {
		t.Error("missing count scope")
	}
}

func TestLogReceiptRejectsWrongADOMBeforeCaching(t *testing.T) {
	app, _, faz := deskFixture(t)
	faz.devices = []map[string]any{{"devname": "logged", "lastlog": 1, "adom": "test-adom-other"}}
	q := LogReceiptQuery{Profile: "faz", Device: "logged"}
	if got, err := app.GetLogReceipt(t.Context(), q); err == nil || got != nil {
		t.Fatal("attached an unrelated ADOM to a direct receipt")
	}
	faz.search = func(query fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
		return fortinet.LogSearchResult{ADOM: query.ADOM, Device: query.Device, PageReadable: true, TaskComplete: true, Complete: true, Records: []any{}}, nil
	}
	got, err := app.SearchLogs(t.Context(), "faz", fortinet.LogSearchRequest{Device: "logged", Limit: 1})
	if err != nil || got.LogReceipt != nil || len(got.Warnings) == 0 {
		t.Fatalf("attached an unrelated automatic receipt: %+v %v", got, err)
	}
	faz.devices = []map[string]any{{"devname": "logged", "lastlog": 2}}
	if _, err := app.GetLogReceipt(t.Context(), q); err != nil || len(faz.reads) != 3 {
		t.Fatalf("bad receipt was cached: %v %d", err, len(faz.reads))
	}
}
