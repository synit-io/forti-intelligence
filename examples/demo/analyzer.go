package main

import (
	"context"
	"fmt"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type analyzer struct {
	devices []map[string]any
	events  []trafficEvent
}

type trafficEvent struct {
	device, source string
	port, policy   int
	action         string
	translatedPort int
}

func demoAnalyzer() analyzer {
	a := analyzer{devices: []map[string]any{
		{"sn": "DEMO-BRANCH", "devname": branch},
		{"sn": "DEMO-CORE", "devname": core},
	}}
	for _, flow := range connections() {
		a.events = append(a.events,
			trafficEvent{branch, flow.client, flow.port, 44, "accept", flow.translatedPort},
			trafficEvent{core, branchIP, flow.translatedPort, 9, "deny", 0},
		)
	}
	return a
}

func (analyzer) Name() string                        { return "faz" }
func (analyzer) Close() error                        { return nil }
func (analyzer) Status(context.Context) (any, error) { return nil, unavailable }

func (a analyzer) Read(_ context.Context, resource string, _ map[string]any) (any, error) {
	if resource == "/dvmdb/adom/"+logADOM+"/device" {
		return a.devices, nil
	}
	return nil, unavailable
}

// Only the production per-hop search is supported. Match the complete filter
// so a search for the original source cannot retrieve a translated denial.
func (a analyzer) SearchLogs(_ context.Context, q fortinet.LogSearchRequest) (fortinet.LogSearchResult, error) {
	if q.ADOM != logADOM || q.LogType != "traffic" || (q.Device != branch && q.Device != core) ||
		q.StartTime.IsZero() || !q.StartTime.Before(q.EndTime) || q.Limit < 1 || q.Offset != 0 || q.TaskID != "" {
		return fortinet.LogSearchResult{}, unavailable
	}
	// Replay the two attempts just before the last whole minute. Both hops
	// share the server's window, even across a minute boundary or after idle time.
	end := q.EndTime.UTC().Truncate(time.Minute)
	var rows []map[string]any
	for i, event := range a.events {
		at := end.Add(-time.Duration(len(a.events)-i) * time.Second)
		filter := fmt.Sprintf(`srcip=%q AND dstip=%q AND dstport=443 AND srcport=%d AND proto=6 AND vd="root"`, event.source, serverIP, event.port)
		if event.device != q.Device || filter != q.Filter || at.Before(q.StartTime) {
			continue
		}
		row := map[string]any{
			"synthetic": true, "time": at, "devname": event.device, "vd": "root",
			"srcip": event.source, "srcport": event.port, "dstip": serverIP, "dstport": 443, "proto": 6,
			"policyid": event.policy, "action": event.action, "srcintf": "transit",
		}
		if event.translatedPort != 0 {
			row["srcintf"], row["dstintf"] = "lan", "transit"
			row["trandisp"], row["transip"], row["transport"] = "snat", branchIP, event.translatedPort
		}
		rows = append(rows, row)
	}
	return fortinet.LogSearchResult{
		Profile: a.Name(), ADOM: q.ADOM, Device: q.Device, LogType: q.LogType, Filter: q.Filter,
		StartTime: q.StartTime, EndTime: q.EndTime, Limit: q.Limit, Complete: true, TaskComplete: true, PageReadable: true,
		Count: len(rows), TotalCount: len(rows), Records: rows,
	}, nil
}
