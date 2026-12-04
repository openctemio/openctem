package cirun

import "testing"

// A GitLab merge request pipeline's token names the source branch as ref.
// A source branch named like the default branch (a fork's "main", or a
// branch "main" merging into a release branch) must never make the run a
// default-branch run, and its results never land on the real branch.
// Before, IsDefaultBranchRun was true and coverage close, the baseline and
// exposure treated merge request code as the default branch.
func TestGitLabMergeRequestEventIsNeverDefaultBranch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"same project, source main", map[string]any{"ref": "main", "ref_type": "branch", "pipeline_source": "merge_request_event", "project_id": "42"}},
		{"fork into parent, source main", map[string]any{"ref": "main", "ref_type": "branch", "pipeline_source": "merge_request_event", "project_id": "42", "ref_protected": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ParseGitLabClaims(tc.claims)
			if IsDefaultBranchRun(c, "main") {
				t.Fatal("a merge request pipeline counted as a default-branch run")
			}
			if got := ReportBranchName(c.Branch, c.Event, c.PullRequest, c.IsForkEvent()); got != "merge-requests/source/main" {
				t.Fatalf("ReportBranchName = %q, want merge-requests/source/main", got)
			}
		})
	}
	// A push to main stays a default-branch run.
	push := ParseGitLabClaims(map[string]any{"ref": "main", "ref_type": "branch", "pipeline_source": "push"})
	if !IsDefaultBranchRun(push, "main") || ReportBranchName(push.Branch, push.Event, push.PullRequest, false) != "main" {
		t.Fatal("a push to main is no longer a default-branch run")
	}
	// A detached pipeline that names its merge request keeps its scope.
	det := ParseGitLabClaims(map[string]any{"ref": "refs/merge-requests/7/head", "pipeline_source": "merge_request_event"})
	if IsDefaultBranchRun(det, "main") || ReportBranchName(det.Branch, det.Event, det.PullRequest, false) != "pull/7" &&
		ReportBranchName(det.Branch, det.Event, det.PullRequest, false) != "merge-requests/7" {
		t.Fatalf("detached merge request scope changed: %q", ReportBranchName(det.Branch, det.Event, det.PullRequest, false))
	}
	// Another provider's event of the same name is not touched.
	gh := Claims{Provider: ProviderGitHub, Branch: "main", Event: "push"}
	if !IsDefaultBranchRun(gh, "main") {
		t.Fatal("GitHub push to main is no longer a default-branch run")
	}
}
