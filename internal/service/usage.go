package service

import (
	"context"
	"slices"
	"strings"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type dependency struct {
	Type string `json:"object_type"`
	Name string `json:"name"`
	Via  string `json:"via,omitempty"`
}
type dependencyPath []dependency

// The live monitor has no package revision or table identity. Never attach a
// counter to an ADOM-wide dependency just because the policy IDs coincide.
func (s *Service) whereUsed(ctx context.Context, reads *monitorReads, q PolicyUsageQuery, result map[string]any) {
	paths := []dependencyPath{{{Type: q.ObjectType, Name: q.Name}}}
	direct, indirect := true, true
	if q.Recursive {
		paths, direct, indirect = s.dependencyPaths(ctx, reads, q)
		result["where_used_scope"] = "typed_policy_dependencies"
		result["dependencies"] = paths[1:]
		result["max_depth"], result["limit"] = q.MaxDepth, q.Limit
		result["note"] = "Paths run from the named object to its containing group. Exclusions are dependencies. References are candidates where names collide. Hit counts cover only the requested device and VDOM, without proof of package or revision. No matches or zero hits cannot establish safe deletion."
	}
	listed, known := s.snapshotPackages(q.Profile, q.ADOM)
	packages, err := s.policyPackageList(ctx, reads.manager, q.ADOM, listed, known)
	if err != nil {
		reads.errors = append(reads.errors, map[string]any{"source": "where_used", "error": err.Error()})
		direct, indirect = false, false
	}
	snapshot := s.snapshotGeneratedAt()
	var used []map[string]any
	seen := map[string]bool{}
	truncated := false
	for _, pkg := range packages {
		if seen[pkg.Name] {
			continue
		}
		seen[pkg.Name] = true
		tables, errs := s.packagePolicies(ctx, reads.manager, q.ADOM, pkg.Name, policyTableNames, snapshot)
		for _, table := range policyTableNames {
			if e := errs[table]; e != nil {
				reads.errors = append(reads.errors, map[string]any{"source": "where_used", "profile": q.Profile, "adom": q.ADOM, "package": pkg.Name, "table": table, "error": e.Error()})
				direct, indirect = false, false
				continue
			}
			for _, policy := range tables[table] {
				for _, path := range paths {
					target := path[len(path)-1]
					fields := referencesObject(policy, target.Name, target.Type, table)
					if len(fields) == 0 {
						continue
					}
					if q.Recursive && len(used) >= q.Limit {
						truncated = true
						if len(path) == 1 {
							direct = false
						} else {
							indirect = false
						}
						continue
					}
					item := map[string]any{"package": pkg.Name, "table": table, "policy_id": policy.PolicyID, "name": policy.Name, "fields": fields}
					if q.Recursive {
						item["path"], item["direct"], item["status"] = path, len(path) == 1, policy.Status
						targets := policy.Scope
						if len(targets) == 0 {
							targets = pkg.Members
						}
						item["install_targets"] = targets
						if len(targets) == 0 || policy.Status == "" {
							item["gap"] = "Install targets or policy status unavailable."
						}
					}
					used = append(used, item)
				}
			}
		}
	}
	if truncated {
		reads.errors = append(reads.errors, map[string]any{"source": "where_used", "error": "Policy reference limit reached."})
	}
	result["where_used"], result["where_used_complete"] = used, direct && indirect
	if q.Recursive {
		result["direct_complete"], result["indirect_complete"] = direct, indirect
	}
}

func groupTables(kind string) []string {
	switch kind {
	case "firewall/address", "firewall/addrgrp", "firewall/vip":
		return []string{"firewall/address", "firewall/vip", "firewall/addrgrp"}
	case "firewall/address6", "firewall/addrgrp6", "firewall/vip6":
		return []string{"firewall/address6", "firewall/vip6", "firewall/addrgrp6"}
	case "firewall/service/custom", "firewall/service/group":
		return []string{"firewall/service/custom", "firewall/service/group"}
	case "webfilter/profile", "firewall/ssl-ssh-profile", "application/list", "ips/sensor", "dnsfilter/profile", "antivirus/profile":
		return []string{"firewall/profile-group"}
	}
	return nil
}

// Index reverse edges once. Walk paths breadth first so short alternatives
// survive the result limit. A global visited set would hide shared subgroups.
func (s *Service) dependencyPaths(ctx context.Context, reads *monitorReads, q PolicyUsageQuery) ([]dependencyPath, bool, bool) {
	paths := []dependencyPath{{{Type: q.ObjectType, Name: q.Name}}}
	tables := groupTables(q.ObjectType)
	if len(tables) == 0 {
		reads.gap("dependencies", "Only direct policy fields are supported for this type. Central NAT and other object tables are outside coverage.")
		return paths, true, false
	}
	direct, indirect := true, true
	reported := map[string]bool{}
	gap := func(source, msg string) {
		indirect = false
		if !reported[source+msg] {
			reported[source+msg] = true
			reads.gap(source, msg)
		}
	}
	parents := map[string][]dependency{}
	names := map[string][]string{}
	for _, table := range tables {
		page, err := s.ListObjects(ctx, ObjectListInput{Profile: q.Profile, ADOM: q.ADOM, ObjectType: table, Limit: maxObjectListLimit})
		if err != nil {
			if len(tables) > 1 {
				direct = false
			}
			gap(table, err.Error())
			continue
		}
		objects := page.(map[string]any)["objects"]
		rows := recordsOf(objects)
		switch v := objects.(type) {
		case []any:
			if len(rows) != len(v) {
				gap(table, "Some object rows were unreadable.")
			}
		case []map[string]any:
		default:
			gap(table, "Expected an object list.")
		}
		if len(rows) >= maxObjectListLimit {
			if len(tables) > 1 {
				direct = false
			}
			gap(table, "Object table reached the 1000 row scan limit.")
		}
		for _, row := range rows[:min(len(rows), maxObjectListLimit)] {
			name := monitorText(row, "name")
			if name == "" {
				gap(table, "Missing object name.")
				continue
			}
			names[name] = append(names[name], table)
			if table != tables[len(tables)-1] {
				continue
			}
			if row["dynamic_mapping_omitted"] == true {
				gap(table, "Per-device group overrides were omitted.")
			}
			fields := []string{"member", "exclude-member"}
			if table == "firewall/profile-group" {
				fields = []string{strings.ReplaceAll(usageFields[q.ObjectType][0], "_", "-")}
			}
			for _, field := range fields {
				v := firstField(row, field, strings.ReplaceAll(field, "-", "_"))
				if field == "exclude-member" && v == nil && monitorText(row, "exclude") == "enable" {
					gap(table, "Missing excluded members.")
				}
				if field == "member" && v == nil {
					gap(table, "Missing group members.")
				}
				var members []string
				if table == "firewall/profile-group" {
					names, ok := fortinet.ReferenceValues(v)
					if !ok || len(names) > 1 {
						gap(table, "Ambiguous or unreadable profile reference.")
						continue
					}
					members = names
				} else {
					var ok bool
					members, ok = fortinet.ReferenceValues(v)
					if !ok {
						gap(table, "Unreadable group member or exclusion.")
						members = fortinet.ObjectReferences(v)
					}
				}
				for _, member := range members {
					parents[member] = append(parents[member], dependency{Type: table, Name: name, Via: field})
				}
			}
		}
	}
	if len(tables) > 1 && (len(names[q.Name]) != 1 || names[q.Name][0] != q.ObjectType) {
		direct = false
		gap(q.ObjectType, "Missing, duplicate or conflicting object name. Treat paths as candidates.")
	}
	for index := 0; index < len(paths); index++ {
		path := paths[index]
		last := path[len(path)-1]
		if last.Type == "firewall/profile-group" {
			continue
		}
		for _, next := range parents[last.Name] {
			if slices.ContainsFunc(path, func(step dependency) bool { return step.Name == next.Name && step.Type == next.Type }) {
				gap(next.Type, "Cyclic group reference at "+next.Name)
				continue
			}
			if len(path) > q.MaxDepth {
				gap(next.Type, "Group depth limit reached.")
				continue
			}
			if len(paths) > q.Limit {
				gap(next.Type, "Dependency path limit reached.")
				return paths, direct, indirect
			}
			if len(names[next.Name]) > 1 {
				gap(next.Type, "Duplicate group or object name: "+next.Name)
			}
			paths = append(paths, append(slices.Clone(path), next))
		}
	}
	return paths, direct, indirect
}
