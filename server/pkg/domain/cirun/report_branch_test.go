package cirun

import (
	"strings"
	"testing"
)

func TestReportBranch(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name string
		run  Run
		want string
	}{
		{"tag", Run{Ref: "refs/tags/v1.2.0", Event: "push"}, "tag:v1.2.0"},
		{"tag with a slash", Run{Ref: "refs/tags/release/1", Event: "push"}, "tag:release/1"},
		{"branch", Run{Ref: "refs/heads/v1.2.0", Branch: "v1.2.0", Event: "push"}, "v1.2.0"},
		{"pull request", Run{Ref: "refs/pull/7/merge", Branch: "pull/7", PullRequest: "7"}, "pull/7"},
		{"fork event on a tag", Run{Ref: "refs/tags/v1", Event: "workflow_run", Fork: true}, "fork/workflow_run"},
		{"no ref", Run{Event: "push"}, ""},
		{"empty tag", Run{Ref: "refs/tags/", Event: "push"}, ""},
	}
	for _, c := range cases {
		if got := c.run.ReportBranch(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	a := (&Run{Ref: "refs/tags/" + long + "1"}).ReportBranch()
	b := (&Run{Ref: "refs/tags/" + long + "2"}).ReportBranch()
	if len(a) > maxBranchName || a == b || !strings.HasPrefix(a, "tag:aaa") {
		t.Errorf("long tags: %d bytes, equal %v", len(a), a == b)
	}
}
