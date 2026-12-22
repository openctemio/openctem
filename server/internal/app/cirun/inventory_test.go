package cirun

import (
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

func inventoryReport() *ctis.Report {
	return &ctis.Report{
		Metadata: ctis.ReportMetadata{Branch: &ctis.BranchInfo{Name: "main", IsDefaultBranch: true}},
		Assets: []ctis.Asset{{ID: repoAssetRef, Type: ctis.AssetTypeRepository, Value: "github.com/acme/api",
			Technologies: []ctis.Technology{{Name: "nginx", Version: "1.18.0"}}}},
		Findings: []ctis.Finding{{Title: "kept", AssetRef: repoAssetRef}},
		Dependencies: []ctis.Dependency{
			{Name: "lodash", PURL: "pkg:npm/lodash@4.17.20"}, {Name: "lodash", PURL: "pkg:npm/lodash@4.17.20"},
			{Name: "qs", PURL: "pkg:npm/qs@6.7.0"}},
	}
}

// Only a run of the default branch writes the repository's package list. The
// report's own claims (its branch block here says main, default) decide
// nothing.
func TestWithholdInventory(t *testing.T) {
	gh, gl := cirun.ProviderGitHub, cirun.ProviderGitLab
	cases := []struct {
		name   string
		run    cirun.Run
		writes bool
		note   string
	}{
		{"push to main", cirun.Run{Provider: gh, Event: "push", Ref: "refs/heads/main", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true}, true, ""},
		{"scheduled on main", cirun.Run{Provider: gh, Event: "schedule", Ref: "refs/heads/main", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true}, true, ""},
		{"pull request", cirun.Run{Provider: gh, Event: "pull_request", Ref: "refs/pull/5/merge", Branch: "pull/5", PullRequest: "5", DefaultBranch: "main"}, false, packagesNotDefaultBranch},
		{"fork event on main", cirun.Run{Provider: gh, Event: "pull_request_target", Ref: "refs/heads/main", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true, Fork: true}, false, packagesNotDefaultBranch},
		{"merge request from a branch called main", cirun.Run{Provider: gl, Event: "merge_request_event", Ref: "refs/heads/main", Branch: "main", DefaultBranch: "main", IsDefaultBranch: true}, false, packagesNotDefaultBranch},
		{"tag", cirun.Run{Provider: gh, Event: "push", Ref: "refs/tags/v1", DefaultBranch: "main"}, false, packagesNotDefaultBranch},
		{"release branch", cirun.Run{Provider: gh, Event: "push", Ref: "refs/heads/release/1.x", Branch: "release/1.x", DefaultBranch: "main"}, false, packagesNotDefaultBranch},
		{"default branch unknown", cirun.Run{Provider: gh, Event: "push", Ref: "refs/heads/main", Branch: "main"}, false, packagesDefaultBranchUnknown},
		{"no branch and no default", cirun.Run{Provider: gh, Event: "push"}, false, packagesDefaultBranchUnknown},
		{"no branch claim", cirun.Run{Provider: gh, Event: "push", DefaultBranch: "main", IsDefaultBranch: true}, false, packagesBranchUnknown},
		{"stored flag and branch disagree", cirun.Run{Provider: gh, Event: "push", Ref: "refs/heads/x", Branch: "x", DefaultBranch: "main", IsDefaultBranch: true}, false, packagesNotDefaultBranch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := inventoryReport()
			kept := withholdInventory(rep, &c.run)
			if kept.Note != c.note {
				t.Fatalf("note %q, want %q", kept.Note, c.note)
			}
			if len(rep.Findings) != 1 {
				t.Fatal("a finding was taken out")
			}
			if c.writes {
				if len(rep.Dependencies) != 3 || len(rep.Assets[0].Technologies) != 1 || kept.Total != 0 {
					t.Fatalf("the default branch's report was changed: %+v", rep)
				}
				return
			}
			if len(rep.Dependencies) != 0 || len(rep.Assets[0].Technologies) != 0 || rep.Assets[0].Value != "github.com/acme/api" {
				t.Fatalf("the report still describes the repository: %+v", rep)
			}
			if kept.Total != 3 || len(kept.PURLs) != 2 {
				t.Fatalf("kept %+v, want 3 packages, 2 distinct", kept)
			}
		})
	}
}
