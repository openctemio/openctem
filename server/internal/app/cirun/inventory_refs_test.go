package cirun

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// graphReport is a dependency report with a package graph (the shape of an npm
// lockfile): each finding names its package by dependency_ref.
func graphReport() *ctis.Report {
	return &ctis.Report{
		Version:  ctis.SchemaVersion,
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), CoverageType: ctis.CoverageFull},
		Assets: []ctis.Asset{{ID: "repo", Type: ctis.AssetTypeRepository, Value: "github.com/acme/api",
			Technologies: []ctis.Technology{{Name: "nginx", Version: "1.18.0"}}}},
		Findings: []ctis.Finding{
			{Type: ctis.FindingTypeVulnerability, Title: "qs", Severity: "high", RuleID: "CVE-2022-24999", AssetRef: "repo", DependencyRef: "dep-qs",
				Vulnerability: &ctis.VulnerabilityDetails{PackageName: "qs", PURL: "pkg:npm/qs@6.7.0", InstalledVersion: "6.7.0",
					FixedVersions: []string{"6.7.3"}, DependencyPath: []string{"express@4.17.1", "qs@6.7.0"}}},
			{Type: ctis.FindingTypeVulnerability, Title: "express", Severity: "low", RuleID: "CVE-2024-43796", AssetRef: "repo", DependencyRef: "dep-express",
				Vulnerability: &ctis.VulnerabilityDetails{PackageName: "express", PURL: "pkg:npm/express@4.17.1", InstalledVersion: "4.17.1",
					FixedVersions: []string{"4.20.0"}, IsDirect: true, DependencyPath: []string{"express@4.17.1"}}},
		},
		Dependencies: []ctis.Dependency{
			{ID: "dep-express", Name: "express", Version: "4.17.1", PURL: "pkg:npm/express@4.17.1", AssetRef: "repo",
				Relationship: ctis.DependencyDirect, DependsOn: []string{"dep-qs"}},
			{ID: "dep-qs", Name: "qs", Version: "6.7.0", PURL: "pkg:npm/qs@6.7.0", AssetRef: "repo", Relationship: ctis.DependencyTransitive},
		},
	}
}

// What the platform takes out of a run's report takes its references with it:
// the report is checked again before it is stored, and a finding that names a
// package that is no longer there had the whole upload refused.
func TestScopedReportStaysValid(t *testing.T) {
	const repo = "github.com/acme/api"
	cases := []struct {
		name        string
		run         cirun.Run
		unconfirmed bool
		packages    int // left in the report
	}{
		{"default branch", cirun.Run{Event: "push", Ref: "refs/heads/main", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true}, false, 2},
		{"branch", cirun.Run{Event: "push", Ref: "refs/heads/release/1.x", Branch: "release/1.x", DefaultBranch: "main"}, false, 0},
		{"merge request", cirun.Run{Provider: cirun.ProviderGitLab, Event: "merge_request_event", Ref: "refs/heads/fix", Branch: "fix", DefaultBranch: "main"}, false, 0},
		{"pull request", cirun.Run{Event: "pull_request", Ref: "refs/pull/5/merge", Branch: "pull/5", PullRequest: "5", DefaultBranch: "main"}, false, 0},
		{"tag", cirun.Run{Event: "push", Ref: "refs/tags/v1", DefaultBranch: "main"}, false, 0},
		{"fork", cirun.Run{Event: "pull_request_target", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true, Fork: true}, false, 0},
		{"default branch not confirmed, branch", cirun.Run{Event: "push", Ref: "refs/heads/master", Branch: "master", DefaultBranch: "main"}, true, 2},
		{"default branch not confirmed, pull request", cirun.Run{Event: "pull_request", Branch: "pull/5", PullRequest: "5", DefaultBranch: "main"}, true, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.run.Repository = repo
			rep := graphReport()
			if err := rep.Validate(); err != nil {
				t.Fatalf("the fixture is not valid: %v", err)
			}
			if err := ScopeReport(rep, &c.run); err != nil {
				t.Fatal(err)
			}
			withholdInventory(rep, &c.run, c.unconfirmed)
			if len(rep.Dependencies) != c.packages {
				t.Fatalf("%d packages left, want %d", len(rep.Dependencies), c.packages)
			}
			if err := rep.Validate(); err != nil {
				t.Fatalf("the report that goes to be stored is not valid: %v", err)
			}
			if len(rep.Findings) != 2 {
				t.Fatalf("%d findings left, want 2", len(rep.Findings))
			}
			for _, f := range rep.Findings {
				if (f.DependencyRef != "") != (c.packages > 0) {
					t.Errorf("%s: dependency_ref %q with %d packages in the report", f.Title, f.DependencyRef, c.packages)
				}
				v := f.Vulnerability
				if v.PackageName != f.Title || v.PURL == "" || v.InstalledVersion == "" || len(v.FixedVersions) != 1 {
					t.Errorf("%s lost its package: %+v", f.Title, v)
				}
				if f.Title == "qs" && strings.Join(v.DependencyPath, " > ") != "express@4.17.1 > qs@6.7.0" {
					t.Errorf("qs lost the chain that brings it in: %v", v.DependencyPath)
				}
				if f.Title == "express" && !v.IsDirect {
					t.Error("express is no longer a direct dependency")
				}
			}
		})
	}
}

// Scoping drops the scanned image and every relationship: what named them goes
// with them, and what stays keeps its references.
func TestScopeReport_DroppedAssetsTakeTheirReferences(t *testing.T) {
	rep := graphReport()
	rep.Assets = append(rep.Assets, ctis.Asset{ID: "img", Type: ctis.AssetTypeContainerImage, Value: "ghcr.io/acme/api"})
	rep.Dependencies[1].AssetRef = "img"
	rep.Endpoints = []ctis.Endpoint{{ID: "e1", Origin: "https://app.example.com", OriginRef: "img", Method: "GET", Path: "/a"}}
	rep.Findings[0].Web = &ctis.WebLocation{URL: "https://app.example.com/a", EndpointRef: "e1"}
	if err := rep.Validate(); err != nil {
		t.Fatalf("the fixture is not valid: %v", err)
	}
	run := &cirun.Run{Repository: "github.com/acme/api", Event: "push", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true}
	if err := ScopeReport(rep, run); err != nil {
		t.Fatal(err)
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("the scoped report is not valid: %v", err)
	}
	if rep.Findings[0].Web.EndpointRef != "e1" || rep.Findings[0].DependencyRef != "dep-qs" {
		t.Fatalf("a reference to something that stayed was cleared: %+v", rep.Findings[0])
	}
}

// A reference that leads nowhere in the document a job sends is the
// producer's mistake: the document is refused as it arrives, before anything
// is cut out of it (DecodeReport runs before ScopeReport at the upload and
// again in the worker).
func TestDecodeReport_RefusesTheProducersDanglingReference(t *testing.T) {
	rep := graphReport()
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeReport(body); err != nil {
		t.Fatalf("the report itself: %v", err)
	}
	rep.Findings[0].DependencyRef = "ghost@1.0.0"
	if body, err = json.Marshal(rep); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeReport(body); !errors.Is(err, ErrInvalidReport) {
		t.Fatalf("a dangling dependency_ref of the job: %v, want ErrInvalidReport", err)
	}
}
