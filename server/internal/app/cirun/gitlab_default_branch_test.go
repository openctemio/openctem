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

func defaultBranchService(t *testing.T, tenant shared.ID, api *fakeGitLabAPI) (*Service, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	s := &Service{gitlab: fakeGitLabClients{tenant: tenant, api: api}, log: logger.NewNop(),
		branches: newBranchBook(shared.NewID())}
	s.now = func() time.Time { return now }
	return s, &now
}

var gitlabCfg = &cirun.TrustConfig{Provider: cirun.ProviderGitLab, Issuer: "https://gitlab.example.com", DefaultBranch: "main"}

// branchBook is a BranchStore and DefaultBranchWriter over one repository's
// branches, recording what the exchange writes.
type branchBook struct {
	repo     shared.ID
	byName   map[string]*branch.Branch
	def      *branch.Branch
	created  []string
	replaced []string
	// host is what the code host named last.
	host string
}

func newBranchBook(repo shared.ID) *branchBook {
	return &branchBook{repo: repo, byName: map[string]*branch.Branch{}}
}

func (b *branchBook) setDefault(t *testing.T, name string, src branch.DefaultSource) {
	t.Helper()
	br, err := branch.NewBranch(b.repo, name, branch.TypeOther)
	if err != nil {
		t.Fatal(err)
	}
	br.SetDefault(true)
	br.SetDefaultSource(src)
	b.byName[name], b.def = br, br
}

func (b *branchBook) GetByName(_ context.Context, repo shared.ID, name string) (*branch.Branch, error) {
	if br, ok := b.byName[name]; ok && repo == b.repo {
		return br, nil
	}
	return nil, shared.ErrNotFound
}
func (b *branchBook) GetDefaultBranch(_ context.Context, repo shared.ID) (*branch.Branch, error) {
	if b.def == nil || repo != b.repo {
		return nil, shared.ErrNotFound
	}
	return b.def, nil
}
func (b *branchBook) Create(_ context.Context, br *branch.Branch) error {
	b.byName[br.Name()] = br
	b.created = append(b.created, br.Name())
	return nil
}
func (b *branchBook) RecordHostDefault(_ context.Context, _ shared.ID, name string) error {
	b.host = name
	return nil
}

func (b *branchBook) ReplaceDefaultBranch(_ context.Context, repo, id shared.ID, src branch.DefaultSource) (bool, error) {
	if repo != b.repo {
		return false, branch.ErrNotFound
	}
	if b.def != nil && !b.def.DefaultSource().Replaceable() {
		return false, nil
	}
	for _, br := range b.byName {
		if br.ID() == id {
			br.SetDefault(true)
			br.SetDefaultSource(src)
			b.def = br
			b.replaced = append(b.replaced, br.Name()+":"+string(src))
			return true, nil
		}
	}
	return false, branch.ErrNotFound
}

// The run's default branch: an administrator's stored default, else the
// GitLab project's through the organization's connection (which replaces
// any other stored default on the repository), else the stored one, else
// the configuration's.
func TestRunDefaultBranchOrder(t *testing.T) {
	tenant := shared.NewID()
	repoID := shared.NewID()
	ctx := context.Background()
	api := &fakeGitLabAPI{defaultBranch: "trunk"}
	s, _ := defaultBranchService(t, tenant, api)

	// No stored default: GitLab's, recorded on the repository.
	book := newBranchBook(repoID)
	s.branches = book
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order1", ""); got != "trunk" ||
		len(book.created) != 1 || len(book.replaced) != 1 || book.replaced[0] != "trunk:connection" {
		t.Fatalf("gitlab project = %q created %v replaced %v", got, book.created, book.replaced)
	}

	// An administrator's default is kept; what GitLab says is kept beside it.
	book = newBranchBook(repoID)
	book.setDefault(t, "develop", branch.DefaultSourceAdmin)
	s.branches = book
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order2", ""); got != "develop" ||
		len(book.replaced) != 0 || book.host == "" || book.host == "develop" {
		t.Fatalf("admin = %q, replaced %v, the code host said %q", got, book.replaced, book.host)
	}

	// An inferred, imported or older (unknown source) default is replaced
	// by GitLab's; the branch row exists already, so none is created.
	for _, src := range []branch.DefaultSource{branch.DefaultSourceInferred, branch.DefaultSourceProvider, branch.DefaultSourceConnection, ""} {
		book = newBranchBook(repoID)
		book.setDefault(t, "main", src)
		trunk, _ := branch.NewBranch(repoID, "trunk", branch.TypeOther)
		book.byName["trunk"] = trunk
		s.branches = book
		if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order3", ""); got != "trunk" ||
			len(book.created) != 0 || len(book.replaced) != 1 || book.def.Name() != "trunk" {
			t.Fatalf("%q: got %q created %v replaced %v", src, got, book.created, book.replaced)
		}
		// Already in line: nothing written again.
		if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order3", ""); got != "trunk" || len(book.replaced) != 1 {
			t.Fatalf("%q: rewritten %v", src, book.replaced)
		}
	}

	// The same branch, named by a report or by nobody: GitLab's answer is
	// recorded, once.
	for _, src := range []branch.DefaultSource{branch.DefaultSourceInferred, ""} {
		book = newBranchBook(repoID)
		book.setDefault(t, "trunk", src)
		s.branches = book
		for range 2 {
			if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/order4", ""); got != "trunk" ||
				len(book.replaced) != 1 || book.replaced[0] != "trunk:connection" {
				t.Fatalf("%q: got %q replaced %v", src, got, book.replaced)
			}
		}
	}

	// A project GitLab reports without a default branch (empty repository):
	// the stored one, else the configuration's.
	api.defaultBranch = ""
	book = newBranchBook(repoID)
	book.setDefault(t, "release", branch.DefaultSourceInferred)
	s.branches = book
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/empty", ""); got != "release" || len(book.replaced) != 0 {
		t.Fatalf("empty project, stored = %q", got)
	}
	s.branches = newBranchBook(repoID)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, repoID, "gitlab.example.com/acme/empty2", ""); got != "main" {
		t.Fatalf("empty project = %q", got)
	}
	// Another provider's configuration never asks GitLab.
	gh := &cirun.TrustConfig{Provider: cirun.ProviderGitHub, Issuer: "https://token.actions.githubusercontent.com", DefaultBranch: "main"}
	calls := api.projectCalls
	if got := s.runDefaultBranch(ctx, tenant, gh, repoID, "gitlab.example.com/acme/x", ""); got != "main" || api.projectCalls != calls {
		t.Fatalf("github = %q", got)
	}
}

// A GitLab failure keeps the stored default (inferred) and writes nothing.
func TestRunDefaultBranchGitLabFailureKeepsStored(t *testing.T) {
	tenant, repoID := shared.NewID(), shared.NewID()
	api := &fakeGitLabAPI{projectErr: errors.New("connection refused")}
	s, _ := defaultBranchService(t, tenant, api)
	book := newBranchBook(repoID)
	book.setDefault(t, "master", branch.DefaultSourceInferred)
	s.branches = book
	if got := s.runDefaultBranch(context.Background(), tenant, gitlabCfg, repoID, "gitlab.example.com/acme/fail", ""); got != "master" ||
		len(book.replaced) != 0 || len(book.created) != 0 {
		t.Fatalf("got %q replaced %v", got, book.replaced)
	}
}

// Another tenant's connection is never used, and no tenant's cached answer
// is another's.
func TestGitLabDefaultBranchCrossTenant(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	api := &fakeGitLabAPI{defaultBranch: "trunk"}
	s, _ := defaultBranchService(t, tenant, api)
	if got := s.gitlabDefaultBranch(context.Background(), tenant, gitlabCfg, "gitlab.example.com/acme/shared", ""); got != "trunk" {
		t.Fatalf("own = %q", got)
	}
	otherRepo := shared.NewID()
	book := newBranchBook(otherRepo)
	book.setDefault(t, "master", branch.DefaultSourceInferred)
	s.branches = book
	if got := s.runDefaultBranch(context.Background(), other, gitlabCfg, otherRepo, "gitlab.example.com/acme/shared", ""); got != "master" ||
		len(book.replaced) != 0 || len(book.created) != 0 {
		t.Fatalf("other tenant = %q, wrote %v %v", got, book.created, book.replaced)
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
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, ""); got != "main" || api.projectCalls != 1 {
		t.Fatalf("failure = %q calls %d", got, api.projectCalls)
	}
	s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, "")
	if api.projectCalls != 1 {
		t.Fatalf("failure retried at once: %d calls", api.projectCalls)
	}
	*now = now.Add(gitlabDefaultBranchRetry + time.Second)
	api.projectErr, api.defaultBranch = nil, "trunk"
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, ""); got != "trunk" || api.projectCalls != 2 {
		t.Fatalf("after retry window = %q calls %d", got, api.projectCalls)
	}
	api.defaultBranch = "renamed"
	*now = now.Add(gitlabDefaultBranchTTL - time.Minute)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, ""); got != "trunk" || api.projectCalls != 2 {
		t.Fatalf("cached = %q calls %d", got, api.projectCalls)
	}
	// Not for a push on another protected branch: that may be the renamed
	// default, so GitLab is asked again, once a minute.
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, "renamed"); got != "renamed" || api.projectCalls != 3 {
		t.Fatalf("push on the renamed default = %q calls %d", got, api.projectCalls)
	}
	for range 3 {
		s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, "release/1")
	}
	if api.projectCalls != 3 {
		t.Fatalf("asked again within the minute: %d calls", api.projectCalls)
	}
	api.defaultBranch = "third"
	*now = now.Add(gitlabDefaultBranchTTL - time.Minute)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, ""); got != "renamed" {
		t.Fatalf("cached = %q", got)
	}
	api.defaultBranch = "renamed"
	*now = now.Add(2 * time.Minute)
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), repo, ""); got != "renamed" {
		t.Fatalf("after an hour = %q", got)
	}
	// A GitLab that does not answer: the exchange waits at most the timeout.
	slow := &fakeGitLabAPI{projectDelay: time.Minute}
	s2, _ := defaultBranchService(t, tenant, slow)
	start := time.Now()
	if got := s2.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/acme/slow", ""); got != "main" {
		t.Fatalf("slow = %q", got)
	}
	if d := time.Since(start); d > gitlabDefaultBranchTimeout+time.Second {
		t.Fatalf("waited %s", d)
	}
	// A branch name GitLab could not have (control characters) is ignored.
	bad := &fakeGitLabAPI{defaultBranch: "ma\x00in"}
	s3, _ := defaultBranchService(t, tenant, bad)
	if got := s3.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/acme/bad", ""); got != "main" {
		t.Fatalf("bad = %q", got)
	}
	// No connection serves the project: the configuration's, nothing asked.
	if got := s.runDefaultBranch(ctx, tenant, gitlabCfg, shared.NewID(), "gitlab.example.com/other/x", ""); got != "main" {
		t.Fatalf("no connection = %q", got)
	}
}
