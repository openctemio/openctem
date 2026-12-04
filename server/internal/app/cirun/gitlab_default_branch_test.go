package cirun

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// storedDefault is a BranchStore whose repository has a stored default branch.
type storedDefault struct{ b *branch.Branch }

func (storedDefault) GetByName(context.Context, shared.ID, string) (*branch.Branch, error) {
	return nil, shared.ErrNotFound
}
func (s storedDefault) GetDefaultBranch(context.Context, shared.ID) (*branch.Branch, error) {
	if s.b == nil {
		return nil, shared.ErrNotFound
	}
	return s.b, nil
}

func defaultBranchService(t *testing.T, tenant shared.ID, api *fakeGitLabAPI) (*Service, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	s := &Service{gitlab: fakeGitLabClients{tenant: tenant, api: api}, log: logger.NewNop(),
		branches: storedDefault{}}
	s.now = func() time.Time { return now }
	return s, &now
}

var gitlabCfg = &cirun.TrustConfig{Provider: cirun.ProviderGitLab, Issuer: "https://gitlab.example.com", DefaultBranch: "main"}

// The run's default branch: stored, else the GitLab project's through the
// organization's connection, else the configuration's.
func TestRunDefaultBranchOrder(t *testing.T) {
	tenant := shared.NewID()
	repoID := shared.NewID()
	api := &fakeGitLabAPI{defaultBranch: "trunk"}
	s, _ := defaultBranchService(t, tenant, api)
	if got := s.runDefaultBranch(context.Background(), tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order1"); got != "trunk" {
		t.Fatalf("gitlab project = %q", got)
	}
	stored, err := branch.NewBranch(repoID, "develop", branch.TypeOther)
	if err != nil {
		t.Fatal(err)
	}
	s.branches = storedDefault{b: stored}
	calls := api.projectCalls
	if got := s.runDefaultBranch(context.Background(), tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order2"); got != "develop" ||
		api.projectCalls != calls {
		t.Fatalf("stored = %q, GitLab asked %d times", got, api.projectCalls-calls)
	}
	// A project GitLab reports without a default branch (empty repository).
	s.branches = storedDefault{}
	api.defaultBranch = ""
	if got := s.runDefaultBranch(context.Background(), tenant, gitlabCfg, repoID, "gitlab.example.com/acme/empty"); got != "main" {
		t.Fatalf("empty project = %q", got)
	}
	// Another provider's configuration never asks GitLab.
	gh := &cirun.TrustConfig{Provider: cirun.ProviderGitHub, Issuer: "https://token.actions.githubusercontent.com", DefaultBranch: "main"}
	calls = api.projectCalls
	if got := s.runDefaultBranch(context.Background(), tenant, gh, repoID, "gitlab.example.com/acme/x"); got != "main" || api.projectCalls != calls {
		t.Fatalf("github = %q", got)
	}
}

// Another tenant's connection is never used, and no tenant's cached answer
// is another's.
func TestGitLabDefaultBranchCrossTenant(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	api := &fakeGitLabAPI{defaultBranch: "trunk"}
	s, _ := defaultBranchService(t, tenant, api)
	if got := s.gitlabDefaultBranch(context.Background(), tenant, gitlabCfg, "gitlab.example.com/acme/shared"); got != "trunk" {
		t.Fatalf("own = %q", got)
	}
	if got := s.runDefaultBranch(context.Background(), other, gitlabCfg, shared.NewID(), "gitlab.example.com/acme/shared"); got != "main" {
		t.Fatalf("other tenant = %q", got)
	}
}

// A failure or a slow GitLab falls back to the configuration's branch within
// the timeout, and is not retried for every exchange; an answer is reused
// for an hour.
func TestGitLabDefaultBranchFallbackAndCache(t *testing.T) {
	tenant := shared.NewID()
	api := &fakeGitLabAPI{projectErr: errors.New("connection refused")}
	s, now := defaultBranchService(t, tenant, api)
	ctx := context.Background()
	repo := "gitlab.example.com/acme/down"
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo); got != "main" || api.projectCalls != 1 {
		t.Fatalf("failure = %q calls %d", got, api.projectCalls)
	}
	s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo)
	if api.projectCalls != 1 {
		t.Fatalf("failure retried at once: %d calls", api.projectCalls)
	}
	*now = now.Add(gitlabDefaultBranchRetry + time.Second)
	api.projectErr, api.defaultBranch = nil, "trunk"
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo); got != "trunk" || api.projectCalls != 2 {
		t.Fatalf("after retry window = %q calls %d", got, api.projectCalls)
	}
	api.defaultBranch = "renamed"
	*now = now.Add(gitlabDefaultBranchTTL - time.Minute)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo); got != "trunk" || api.projectCalls != 2 {
		t.Fatalf("cached = %q calls %d", got, api.projectCalls)
	}
	*now = now.Add(2 * time.Minute)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo); got != "renamed" {
		t.Fatalf("after an hour = %q", got)
	}
	// A GitLab that does not answer: the exchange waits at most the timeout.
	slow := &fakeGitLabAPI{projectDelay: time.Minute}
	s2, _ := defaultBranchService(t, tenant, slow)
	start := time.Now()
	if got := s2.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/acme/slow"); got != "main" {
		t.Fatalf("slow = %q", got)
	}
	if d := time.Since(start); d > gitlabDefaultBranchTimeout+time.Second {
		t.Fatalf("waited %s", d)
	}
	// A branch name GitLab could not have (control characters) is ignored.
	bad := &fakeGitLabAPI{defaultBranch: "ma\x00in"}
	s3, _ := defaultBranchService(t, tenant, bad)
	if got := s3.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/acme/bad"); got != "main" {
		t.Fatalf("bad = %q", got)
	}
	// No connection serves the project: the configuration's, nothing asked.
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/other/x"); got != "main" {
		t.Fatalf("no connection = %q", got)
	}
}
