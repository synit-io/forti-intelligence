package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

type deniedInspection struct{ *webFilterManager }

func (m deniedInspection) ListPolicyTable(_ context.Context, _, _, table string) ([]fortinet.FirewallPolicy, error) {
	if table == "proxy-policy" {
		return nil, errors.New("No permission for the resource")
	}
	return nil, nil
}

func TestInspectionDependencies(t *testing.T) {
	for _, test := range []string{"restricted", "group", "url", "denied", "empty"} {
		t.Run(test, func(t *testing.T) {
			app, m := newWebFilterService(t)
			in := CheckWebFilterInput{Category: "52", URL: "site.example", Device: "edge-1", PolicyID: 10}
			switch test {
			case "restricted":
				app.cfg.Profiles[0].ADOMs = []string{"test-adom-primary"}
				in.Device, in.PolicyID = "edge-2", 20
			case "group":
				m.groups = nil
				in.PolicyID = 11
			case "url":
				m.tables = nil
			case "denied":
				app.managers["fmg-a"] = deniedInspection{m}
				in.Device, in.PolicyID = "", 0
			case "empty":
				m.profiles = nil
				m.policies["test-adom-primary/default"] = []fortinet.FirewallPolicy{}
				m.policies6["test-adom-primary/default"] = nil
				in.PolicyID = 0
			}
			out, err := app.CheckWebFilter(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if test == "empty" {
				if !out.Complete || len(out.Profiles) != 0 {
					t.Errorf("readable empty configuration: %+v", out.Summary)
				}
				return
			}
			if out.Complete || strings.Contains(strings.Join(out.Warnings, " "), "web filtering does not act") {
				t.Errorf("missing dependency claimed coverage: %+v", out.Summary)
			}
			if (test == "restricted" || test == "group") && (out.Coverage.Profiles != "unknown" || out.Coverage.URLRules != "unknown" || out.Coverage.CategoryActions != "unknown") {
				t.Errorf("missing profile resolution: %+v", out.Coverage)
			}
			if test == "restricted" && m.globalReads != 0 {
				t.Error("crossed allowlist")
			}
			if test == "denied" && (len(out.Summary.UnusedProfiles) > 0 || len(out.Profiles) == 0) {
				t.Error("incorrect usage after partial policy read")
			}
			if test == "url" {
				p := profileResult(t, out, "corp-web")
				if p.Decision != "unknown" || len(p.CategoryFilters) == 0 || len(out.Summary.Allowed) != 0 {
					t.Error("lost category evidence or claimed allow without URL rules")
				}
			}
		})
	}
}

func TestInspectionWildcardVDOM(t *testing.T) {
	app, m := newWebFilterService(t)
	const adom = "test-adom-primary"
	m.devices[adom][1].VDOMs = []string{"root", "blue"}
	m.packages[adom][0].Members[0].VDOM = ""
	m.statuses["edge-1/blue"] = fortinet.PackageStatus{Package: "default", Device: "edge-1", VDOM: "blue", Status: "modified"}
	app.store.Refresh(t.Context())
	if _, err := app.CheckWebFilter(t.Context(), CheckWebFilterInput{Device: "edge-1", VDOM: "unknown", Category: "52"}); err == nil {
		t.Error("accepted a VDOM absent from the inventoried VDOM list")
	}
	for _, vdom := range []string{"blue", "", "root"} {
		out, err := app.CheckWebFilter(t.Context(), CheckWebFilterInput{Device: "edge-1", VDOM: vdom, PolicyID: 10, Category: "52"})
		if err != nil {
			t.Fatal(err)
		}
		devices := profileResult(t, out, "corp-web").Devices
		if vdom == "" && len(devices) != 2 || vdom != "" && len(devices) != 1 {
			t.Errorf("VDOM %s targets: %+v", vdom, devices)
		}
		for _, d := range devices {
			if d.VDOM == "" || vdom != "" && d.VDOM != vdom || d.PackageStatus != m.statuses["edge-1/"+d.VDOM].Status {
				t.Errorf("wrong status for %s: %+v", vdom, d)
			}
		}
	}
}

func TestInspectionDoesNotBorrowOtherPackageStatus(t *testing.T) {
	app, m := newWebFilterService(t)
	m.statuses["edge-1/root"] = fortinet.PackageStatus{Package: "other", Device: "edge-1", VDOM: "root", Status: "installed"}
	out, err := app.CheckWebFilter(t.Context(), CheckWebFilterInput{Device: "edge-1", VDOM: "root", PolicyID: 10, Category: "52"})
	if err != nil || profileResult(t, out, "corp-web").Devices[0].PackageStatus != "" || !strings.Contains(strings.Join(out.Warnings, " "), "unverified") {
		t.Fatalf("mismatched assignment: %+v %v", out, err)
	}
}

func TestScopedInspectionIgnoresUnrelatedGlobalTables(t *testing.T) {
	app, m := newWebFilterService(t)
	m.tables = nil // Other profiles refer to tables absent in this ADOM.
	out, err := app.CheckWebFilter(t.Context(), CheckWebFilterInput{Device: "edge-1", VDOM: "root", PolicyID: 11, Category: "52", URL: "site.example"})
	if err != nil || !out.Complete || m.globalReads != 0 || profileResult(t, out, "strict-web").Decision != "blocked" {
		t.Errorf("unrelated URL table affected selected rule: %+v %v", out, err)
	}
}

func TestInspectionPolicyIdentity(t *testing.T) {
	app, m := newWebFilterService(t)
	const adom = "test-adom-primary"
	const pkg = "nested/branch"
	m.packages[adom] = append(m.packages[adom], fortinet.PolicyPackage{Name: pkg, Members: []fortinet.PackageMember{{Device: "edge-1", VDOM: "root"}}})
	m.policies[adom+"/"+pkg] = []fortinet.FirewallPolicy{{PolicyID: 10, Status: "enable", Action: "accept"}}
	app.store.Refresh(t.Context())
	app.managers["fmg-a"] = &tableManager{webFilterManager: m, extra: map[string][]fortinet.FirewallPolicy{"proxy-policy/" + adom + "/default": {{PolicyID: 10, Status: "enable", WebFilterProfile: "strict-web"}}}}
	q := CheckWebFilterInput{Device: "edge-1", VDOM: "root", PolicyID: 10, Category: "52"}
	out, err := app.CheckWebFilter(t.Context(), q)
	if err != nil || out.Complete || len(out.Candidates) != 3 || len(out.Profiles) != 2 || out.Coverage.PolicyUsage != "unknown" {
		t.Fatalf("ID collision: %+v %v", out, err)
	}
	for _, tc := range []struct{ pkg, table, profile string }{{"default", "policy", "corp-web"}, {"default", "proxy-policy", "strict-web"}, {pkg, "policy", ""}} {
		q.Package, q.Table = tc.pkg, tc.table
		out, err = app.CheckWebFilter(t.Context(), q)
		if err != nil || !out.Complete || len(out.Candidates) != 0 {
			t.Errorf("%v: %+v %v", tc, out, err)
			continue
		}
		if tc.profile == "" {
			if len(out.Profiles) != 0 {
				t.Fatal("unfiltered rule borrowed another profile")
			}
		} else if len(out.Profiles) != 1 || out.Profiles[0].Profile != tc.profile || out.Profiles[0].Policies[0].Table != tc.table {
			t.Errorf("wrong rule: %+v", out.Profiles)
		}
	}
	q.Package = "unassigned"
	if _, err = app.CheckWebFilter(t.Context(), q); err == nil {
		t.Error("accepted unrelated package")
	}
	q.Package, q.Table = "default", "wrong"
	if _, err = app.CheckWebFilter(t.Context(), q); err == nil {
		t.Error("accepted unrelated table")
	}
}

type failedOverrides struct{ *webFilterManager }

func (m failedOverrides) ListLocalRatings(context.Context, string) ([]fortinet.LocalRating, error) {
	return nil, errors.New("No permission for the resource")
}

func TestInspectionMissingOverridesPreservesEarlierBlock(t *testing.T) {
	app, m := newWebFilterService(t)
	app.managers["fmg-a"] = failedOverrides{m}
	q := CheckWebFilterInput{Device: "edge-1", VDOM: "root", PolicyID: 10, Category: "52", URL: "example.test"}
	out, err := app.CheckWebFilter(t.Context(), q)
	if err != nil || out.Complete || out.Coverage.CategoryActions != "unknown" || profileResult(t, out, "corp-web").Decision != "unknown" {
		t.Fatalf("missing overrides: %+v %v", out, err)
	}
	q.URL = "test.blocked.example"
	out, err = app.CheckWebFilter(t.Context(), q)
	if err != nil || profileResult(t, out, "corp-web").Decision != "blocked" {
		t.Fatalf("lost decisive static rule: %+v %v", out, err)
	}
}

func TestInspectionExplicitDeviceVDOMAndUnnamedStatus(t *testing.T) {
	for _, tc := range []struct{ name, device, vdom string }{
		{"device", "edge-2", "root"}, {"vdom", "edge-1", "blue"}, {"unlabelled-status", "edge-1", "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app, m := newWebFilterService(t)
			p := &m.policies["test-adom-primary/default"][0]
			p.Device, p.VDOM = tc.device, tc.vdom
			m.statuses["edge-1/root"] = fortinet.PackageStatus{Device: "edge-1", VDOM: "root", Status: "installed"}
			out, err := app.CheckWebFilter(t.Context(), CheckWebFilterInput{Device: "edge-1", VDOM: "root", PolicyID: 10, Category: "52"})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "unlabelled-status" {
				if profileResult(t, out, "corp-web").Devices[0].PackageStatus != "" || !strings.Contains(strings.Join(out.Warnings, " "), "unverified") {
					t.Error("unnamed status was linked to a package")
				}
			} else if len(out.Candidates) != 0 || len(out.Profiles) > 0 {
				t.Errorf("used a policy from another device or VDOM: %v %v", len(out.Candidates), len(out.Profiles))
			}
		})
	}
}
