package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/scm/githubapp"
	"github.com/openctemio/openctem/server/internal/infra/scm/gitlabapi"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type headRepo = struct {
	ID int64 `json:"id"`
}

// A pull request's changes are the repository's own only when the code host
// says that both sides are the same repository.
func TestSameRepositoryGitHub(t *testing.T) {
	tenant := shared.NewID()
	run := cirun.Run{TenantID: tenant, Provider: cirun.ProviderGitHub, Repository: "github.com/acme/api", PullRequest: "7"}
	cases := []struct {
		name   string
		base   int64
		head   *headRepo
		err    error
		change func(*cirun.Run)
		want   bool
		fails  bool
	}{
		{name: "same repository", base: 42, head: &headRepo{ID: 42}, want: true},
		{name: "fork", base: 42, head: &headRepo{ID: 99}},
		{name: "deleted fork", base: 42},
		{name: "ids missing", head: &headRepo{}},
		{name: "code host error", base: 42, head: &headRepo{ID: 42}, err: errors.New("down"), fails: true},
		{name: "no access", base: 42, head: &headRepo{ID: 42}, err: &githubapp.StatusError{Status: 404}, fails: true},
		{name: "no installation", base: 42, head: &headRepo{ID: 42}, change: func(r *cirun.Run) { r.Repository = "github.com/other/api" }},
		{name: "another organization's installation", base: 42, head: &headRepo{ID: 42}, change: func(r *cirun.Run) { r.TenantID = shared.NewID() }},
		{name: "no number", base: 42, head: &headRepo{ID: 42}, change: func(r *cirun.Run) { r.PullRequest = "x" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &fakePoster{prErr: c.err}
			p.pr.Base.Repo.ID, p.pr.Head.Repo = c.base, c.head
			r := run
			if c.change != nil {
				c.change(&r)
			}
			got, err := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, p, "", nil).SameRepository(context.Background(), &r)
			if got != c.want || (err != nil) != c.fails {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
	if ok, _ := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, nil, "", nil).SameRepository(context.Background(), &run); ok {
		t.Fatal("trusted without a GitHub App")
	}
}

func TestSameRepositoryGitLab(t *testing.T) {
	tenant := shared.NewID()
	base := cirun.Run{TenantID: tenant, Provider: cirun.ProviderGitLab, Issuer: "https://gitlab.example.com", Repository: "gitlab.example.com/acme/api",
		Event: "merge_request_event", CommitSHA: "abc", CommitVerified: true}
	named := base
	named.PullRequest = "7"
	byPipeline := base
	byPipeline.ExternalRunID, byPipeline.Branch = "500", "main"
	pipeline := &gitlabapi.Pipeline{ID: 500, SHA: "abc", Ref: "refs/merge-requests/7/head", Source: "merge_request_event"}
	for _, c := range []struct {
		name           string
		run            cirun.Run
		pipeline       *gitlabapi.Pipeline
		source, target int64
		want           bool
	}{
		{"same project", named, nil, 5, 5, true},
		{"fork", named, nil, 6, 5, false},
		{"ids missing", named, nil, 0, 0, false},
		{"found by its pipeline", byPipeline, pipeline, 5, 5, true},
		{"fork found by its pipeline", byPipeline, pipeline, 6, 5, false},
		{"merge request not found", byPipeline, nil, 5, 5, false},
	} {
		j := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, nil, "", nil)
		j.SetGitLab(fakeGitLabClients{tenant: tenant, api: &fakeGitLabAPI{pipeline: c.pipeline, sourceProject: c.source, targetProject: c.target}})
		if got, err := j.SameRepository(context.Background(), &c.run); got != c.want || err != nil {
			t.Errorf("%s: %v, %v", c.name, got, err)
		}
	}
	other := named
	other.TenantID = shared.NewID()
	j := NewDecorationJob(fakeDecorationRepo{}, fakeInstalls{tenant: tenant}, nil, "", nil)
	j.SetGitLab(fakeGitLabClients{tenant: tenant, api: &fakeGitLabAPI{sourceProject: 5, targetProject: 5}})
	if got, _ := j.SameRepository(context.Background(), &other); got {
		t.Error("trusted through another organization's connection")
	}
}
