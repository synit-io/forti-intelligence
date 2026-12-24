package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type RevisionQuery struct {
	DeviceScope
	From     int    `json:"from_revision" jsonschema:"Positive FortiManager device revision ID for the baseline"`
	To       int    `json:"to_revision" jsonschema:"Different positive device revision ID for comparison"`
	Package  string `json:"package,omitempty" jsonschema:"Check this package's current assignment separately from revision metadata"`
	PolicyID *int   `json:"policy_id,omitempty" jsonschema:"Policy of interest for the manual Diff step. Metadata cannot establish a policy change."`
}

type revisionMetadata struct {
	ID      int       `json:"revision"`
	Created time.Time `json:"created_at,omitzero"`
}

// Never pass through revision bodies, comments, administrator names or raw
// errors. The appliance may ignore the field projection or range.
func revisionList(ctx context.Context, manager fortinet.Manager, scope DeviceScope, serial string) ([]revisionMetadata, error) {
	const limit = 100
	resource := "/dvmdb/adom/" + escapeSegment(scope.ADOM) + "/device/" + escapeSegment(scope.Device) + "/revision"
	raw, err := manager.Read(ctx, resource, map[string]any{"range": []int{0, limit}, "fields": []string{"revision", "created", "time", "timestamp", "device", "adom", "vdom", "sn"}})
	if err != nil {
		return nil, fmt.Errorf("revision metadata unavailable (%s). Check read permissions and firmware support", fortinet.DescribeError(err).Kind)
	}
	if obj, ok := raw.(map[string]any); ok {
		if !scopeLabelsMatch(obj, scope, serial) {
			return nil, fmt.Errorf("revision scope conflicts with the selected device")
		}
		if rows, ok := fieldValue(obj, "revinfo", "revisions"); ok {
			raw = rows
		}
	}
	rows := recordsOf(raw)
	if v, ok := raw.([]any); ok && len(v) != len(rows) {
		return nil, fmt.Errorf("unreadable revision metadata page")
	}
	if len(rows) > limit {
		return nil, fmt.Errorf("revision response exceeded the metadata limit")
	}
	var metadata []revisionMetadata
	for _, row := range rows {
		if !scopeLabelsMatch(row, scope, serial) {
			return nil, fmt.Errorf("revision scope conflicts with the selected device or VDOM")
		}
		id := monitorNumber(row, "revision")
		if _, present := row["revision"]; !present {
			id = monitorNumber(row, "id")
		}
		if id == nil || *id == 0 {
			return nil, fmt.Errorf("unreadable revision identifiers")
		}
		entry := revisionMetadata{ID: *id}
		if t, ok := fieldValue(row, "created", "time", "timestamp"); ok {
			entry.Created = reportedTime(t)
		}
		metadata = append(metadata, entry)
	}
	if len(rows) >= limit {
		return metadata, fmt.Errorf("revision metadata reached the 100 row limit. Check Revision History for other IDs")
	}
	return metadata, nil
}

func (s *Service) CompareConfigurationRevisions(ctx context.Context, q RevisionQuery) (any, error) {
	if q.From <= 0 || q.To <= 0 || q.From == q.To || strings.TrimSpace(q.VDOM) == "" {
		return nil, fmt.Errorf("supply one explicit vdom and two distinct positive from_revision and to_revision IDs")
	}
	if err := validatePolicyID(q.PolicyID); err != nil {
		return nil, err
	}
	if q.Package != "" && strings.TrimSpace(q.Package) == "" {
		return nil, fmt.Errorf("package cannot be blank")
	}
	m, err := s.monitors(q.DeviceScope, false)
	if err != nil {
		return nil, err
	}
	device, ok := s.scopeDevice(m.Profile, m.ADOM, m.Device)
	if !ok || !slices.Contains(device.VDOMs, m.VDOM) {
		return nil, fmt.Errorf("verify one inventory device and listed vdom before comparing device revisions")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	fields := map[string]any{
		"from_revision": q.From, "to_revision": q.To, "revision_scope": "device", "comparison": "unavailable", "changes": nil,
		"note":        "Device revision metadata cannot establish rule, object or route changes, policy order or package installation. The VDOM and policy are review targets only.",
		"next_action": "In the FortiManager device database open Dashboard > Summary > Configuration and Installation > Total Revisions > Revision History. Select the baseline, choose Revision Diff, select the second revision and Show Diff Only. Check the requested VDOM and verify order changes in context.",
	}
	if q.Package != "" {
		fields["package"] = q.Package
		packages, known := s.snapshotPackages(m.Profile, m.ADOM)
		if known {
			fields["currently_assigned"] = slices.ContainsFunc(packages, func(pkg fortinet.PolicyPackage) bool {
				return pkg.Name == q.Package && policyScopeIncludes(pkg.Members, device, m.VDOM)
			})
		} else {
			m.gap("package", "Current package assignment is unverified.")
		}
	}
	if q.PolicyID != nil {
		fields["policy_id"] = *q.PolicyID
	}
	rows, err := revisionList(ctx, m.manager, m.DeviceScope, m.serial)
	if err != nil {
		m.gap("revision", err.Error())
	}
	if err == nil || len(rows) > 0 {
		m.readAt["revision"] = time.Now()
	}
	for _, id := range []struct {
		key   string
		value int
	}{{"from", q.From}, {"to", q.To}} {
		var matched []revisionMetadata
		for _, row := range rows {
			if row.ID == id.value {
				matched = append(matched, row)
			}
		}
		if len(matched) != 1 {
			m.gap(id.key, "Revision ID unavailable or ambiguous. Check Revision History.")
			continue
		}
		fields[id.key] = matched[0]
	}
	if fields["from"] != nil && fields["to"] != nil {
		fields["comparison"] = "metadata_only"
	}
	m.gap("content", "No verified scoped GET supplies revision contents. No configuration exported. Use Revision Diff.")
	return m.result(fields)
}
