package cirun

// A GitLab project's default branch, read through the organization's own
// GitLab connection (docs/how-to/gitlab-ci.md). The trust configuration's
// default branch is one value for every project it admits; a project whose
// default branch differs ("trunk", "master") would otherwise have every run
// of its real default branch judged as a branch run, and the first-run
// baseline never recorded. The value comes from GitLab, never from the job.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// gitlabDefaultBranchTimeout bounds what the lookup adds to a token
	// exchange (connection lookup, token decryption and the GitLab call).
	gitlabDefaultBranchTimeout = 2 * time.Second
	// gitlabDefaultBranchTTL is how long an answer is reused per project.
	gitlabDefaultBranchTTL = time.Hour
	// gitlabDefaultBranchRetry is how long a failed GitLab call is not
	// repeated for the project, so an unreachable GitLab does not slow every
	// exchange.
	gitlabDefaultBranchRetry = 5 * time.Minute
	// gitlabDefaultBranchRecheck is how old an answer must be before a push on
	// another protected branch asks again: that may be a renamed default.
	gitlabDefaultBranchRecheck = time.Minute
	// gitlabDefaultBranchMax bounds the cache; a full cache drops expired
	// entries, then starts over.
	gitlabDefaultBranchMax = 10000
)

type gitlabBranchEntry struct {
	branch  string
	asked   time.Time
	expires time.Time
}

// gitlabBranchCache holds default branches per (tenant, instance, project).
// The key always carries the tenant: one organization's answer is never
// another's.
type gitlabBranchCache struct {
	mu sync.Mutex
	m  map[string]gitlabBranchEntry
}

var gitlabDefaultBranches = &gitlabBranchCache{m: map[string]gitlabBranchEntry{}}

func gitlabBranchKey(tenantID shared.ID, host, project string) string {
	return tenantID.String() + "\x00" + host + "\x00" + project
}

// get returns the answer kept for the project. An answer other than pushed
// (a protected branch the code host signed for, "" without one) is used for
// gitlabDefaultBranchRecheck only: the default may have been renamed to it.
func (c *gitlabBranchCache) get(key, pushed string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || !now.Before(e.expires) {
		return "", false
	}
	if e.branch != "" && pushed != "" && e.branch != pushed && !now.Before(e.asked.Add(gitlabDefaultBranchRecheck)) {
		return "", false
	}
	return e.branch, true
}

func (c *gitlabBranchCache) put(key, branch string, expires, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= gitlabDefaultBranchMax {
		for k, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= gitlabDefaultBranchMax {
			c.m = map[string]gitlabBranchEntry{}
		}
	}
	c.m[key] = gitlabBranchEntry{branch: branch, asked: now, expires: expires}
}

// DefaultBranchWriter records the code host's default branch on the
// repository (implemented by the branch store).
type DefaultBranchWriter interface {
	Create(ctx context.Context, b *branch.Branch) error
	// ReplaceDefaultBranch makes the branch the default with the source,
	// unless an administrator chose the current default (false then).
	ReplaceDefaultBranch(ctx context.Context, repositoryID, branchID shared.ID, source branch.DefaultSource) (bool, error)
	// RecordHostDefault keeps what the code host names beside it.
	RecordHostDefault(ctx context.Context, repositoryID shared.ID, name string) error
}

// runDefaultBranch is the default branch a run of the repository is judged
// against, never the job's:
//  1. a default an administrator set on the repository (kept as is; the
//     repository page says when the code host names another one);
//  2. else the GitLab project's default branch as the organization's
//     connection reads it, which also replaces a stored default that was
//     inferred, imported or read earlier (audited);
//  3. else the repository's stored default branch (also when GitLab fails);
//  4. else the trust configuration's.
//
// A default nobody named (a stored "main" the platform assumed) is taken off
// first, so it never decides. pushed is the protected branch the run's token
// names, "" for any other run (protectedPush).
func (s *Service) runDefaultBranch(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig,
	repoAssetID shared.ID, repository, pushed string) string {
	var stored *branch.Branch
	if s.branches != nil {
		s.clearAssumedDefault(ctx, tenantID, cfg, repoAssetID, repository)
		if b, err := s.branches.GetDefaultBranch(ctx, repoAssetID); err == nil && b != nil && b.Name() != "" {
			stored = b
		}
	}
	b := s.gitlabDefaultBranch(ctx, tenantID, cfg, repository, pushed)
	if w, ok := s.branches.(DefaultBranchWriter); ok && b != "" {
		if err := w.RecordHostDefault(ctx, repoAssetID, b); err != nil {
			s.log.Warn("ci exchange: the code host's default branch was not kept", "repository", repository, "error", logger.SanitizeError(err))
		}
	}
	if stored != nil && !stored.DefaultSource().Replaceable() {
		return stored.Name()
	}
	if b != "" {
		if stored == nil || stored.Name() != b || !stored.DefaultSource().FromHost() {
			s.recordConnectionDefault(ctx, tenantID, repoAssetID, repository, stored, b)
		}
		return b
	}
	if stored != nil {
		return stored.Name()
	}
	return cfg.DefaultBranch
}

// protectedPush is the branch of a run whose signed token says that it is a
// protected branch, "" for a merge request, a tag, a fork and any other
// branch.
func protectedPush(c cirun.Claims) string {
	if !c.RefProtected || !cirun.IsDefaultBranchRun(c, c.Branch) {
		return ""
	}
	return c.Branch
}

// ClaimedProtection stores what a token says about a branch's protection
// (implemented by the branch store).
type ClaimedProtection interface {
	Create(ctx context.Context, b *branch.Branch) error
	SetProtectedByClaim(ctx context.Context, repositoryID shared.ID, name string, protected bool) (bool, error)
}

// recordProtectedClaim stores what the signed token of a push run says about
// its branch: protected, so what is found there counts (a renamed default
// branch nobody told the platform about, a release line), or not any more.
// Only GitLab signs that. It never moves the default branch, closes nothing,
// changes no baseline and no person's setting. Failures are logged: the run
// goes on as on any branch.
func (s *Service) recordProtectedClaim(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, repoAssetID shared.ID,
	repository, defaultBranch string, c cirun.Claims) {
	w, ok := s.branches.(ClaimedProtection)
	if !ok || cfg.Provider != cirun.ProviderGitLab || !cirun.IsDefaultBranchRun(c, c.Branch) || c.Branch == defaultBranch {
		return
	}
	if c.RefProtected {
		if b, err := s.branches.GetByName(ctx, repoAssetID, c.Branch); err != nil || b == nil {
			nb, nerr := branch.NewBranch(repoAssetID, c.Branch, branch.DetectBranchType(c.Branch, nil, nil))
			if nerr != nil {
				return
			}
			// One created concurrently is updated below.
			if cerr := w.Create(ctx, nb); cerr != nil {
				s.log.Debug("ci exchange: branch not created", "repository", repository, "error", logger.SanitizeError(cerr))
			}
		}
	}
	changed, err := w.SetProtectedByClaim(ctx, repoAssetID, c.Branch, c.RefProtected)
	if err != nil {
		s.log.Warn("ci exchange: branch protection not recorded", "repository", repository, "error", logger.SanitizeError(err))
		return
	}
	if !changed {
		return
	}
	says := "protected"
	if !c.RefProtected {
		says = "no longer protected"
	}
	s.logAudit(ctx, tenantID, Actor{Email: "ci:" + string(cfg.Provider)},
		auditapp.NewSuccessEvent(auditdom.ActionBranchUpdated, auditdom.ResourceTypeRepository, repoAssetID.String()).
			WithResourceName(repository).
			WithMessage(fmt.Sprintf("Branch %s of %s is %s, as the code host signed for a CI run", c.Branch, repository, says)).
			WithMetadata("source", string(branch.ProtectedSourceClaim)).
			WithMetadata("branch", c.Branch).
			WithMetadata("protected", c.RefProtected))
}

// AssumedDefaultClearer takes the default mark off a branch that nobody and
// nothing named as the default (implemented by the branch store).
type AssumedDefaultClearer interface {
	ClearAssumedDefault(ctx context.Context, repositoryID shared.ID) (bool, error)
}

// DefaultBranchNamer lists the branches a repository has marked default
// (implemented by the branch store).
type DefaultBranchNamer interface {
	DefaultBranchNames(ctx context.Context, repositoryID shared.ID) ([]string, error)
}

// LastScannedBranchReader names the branch with the newest scan (implemented
// by the branch store).
type LastScannedBranchReader interface {
	LastScannedBranch(ctx context.Context, tenantID, repositoryID shared.ID, except string) (name string, at time.Time, err error)
}

// BranchScanReader tells whether a branch was ever scanned (implemented by
// the branch store).
type BranchScanReader interface {
	BranchScanned(ctx context.Context, tenantID, branchID shared.ID) (bool, error)
}

// neverScanned reports whether the branch a run is compared with only exists
// because a person or the code host named it.
func (s *Service) neverScanned(ctx context.Context, tenantID, branchID shared.ID) (bool, error) {
	r, ok := s.branches.(BranchScanReader)
	if !ok {
		return false, nil
	}
	scanned, err := r.BranchScanned(ctx, tenantID, branchID)
	if err != nil {
		return false, fmt.Errorf("read whether the baseline branch was scanned: %w", err)
	}
	return !scanned, nil
}

// closesNothing reports whether the run never closes a finding, whatever the
// repository's default branch: a pull or merge request's, a fork's, a tag's.
func closesNothing(run *cirun.Run) bool {
	return run.Fork || run.PullRequest != "" || run.Branch == "" || gitlabMergeRequestEvent(run)
}

// otherScanned names the branch that was scanned last when the branch the
// run is compared with never was, "" when there is none.
func (s *Service) otherScanned(ctx context.Context, run *cirun.Run, except string) string {
	r, ok := s.branches.(LastScannedBranchReader)
	if !ok {
		return ""
	}
	name, at, err := r.LastScannedBranch(ctx, run.TenantID, run.RepositoryAssetID, except)
	if err != nil {
		s.log.Warn("ci run: last scanned branch not read", "repository_id", run.RepositoryAssetID.String(), "error", logger.SanitizeError(err))
		return ""
	}
	if name == "" {
		return ""
	}
	return fmt.Sprintf("%s was scanned on %s", name, at.UTC().Format("2006-01-02"))
}

// closingOff says why no scan closes a finding of the repository: its
// default branch is not known, or marked more than once, so absence on one
// branch does not prove a fix. "" when it has one default branch. A failed
// lookup closes nothing either.
func (s *Service) closingOff(ctx context.Context, repositoryID shared.ID) string {
	n, ok := s.branches.(DefaultBranchNamer)
	if !ok {
		return ""
	}
	names, err := n.DefaultBranchNames(ctx, repositoryID)
	switch {
	case err != nil:
		s.log.Warn("ci run: default branches not read", "repository_id", repositoryID.String(), "error", logger.SanitizeError(err))
		return "the repository's default branch could not be read: this run closes no finding"
	case len(names) == 0:
		return "the repository's default branch is not known: this run closes no finding. Set the default branch on the repository"
	case len(names) > 1:
		return fmt.Sprintf("more than one branch is marked as the default (%s): this run closes no finding. Set one default branch on the repository",
			strings.Join(names, ", "))
	}
	return ""
}

// clearAssumedDefault repairs the repository's default branch mark on a
// verified run (audited). A failure is logged: reads of the default branch
// leave an assumed one out anyway.
func (s *Service) clearAssumedDefault(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, repoAssetID shared.ID, repository string) {
	c, ok := s.branches.(AssumedDefaultClearer)
	if !ok {
		return
	}
	cleared, err := c.ClearAssumedDefault(ctx, repoAssetID)
	if err != nil {
		s.log.Warn("ci exchange: assumed default branch not cleared", "repository", repository, "error", logger.SanitizeError(err))
		return
	}
	if !cleared {
		return
	}
	s.logAudit(ctx, tenantID, Actor{Email: "ci:" + string(cfg.Provider)},
		auditapp.NewSuccessEvent(auditdom.ActionBranchSetDefault, auditdom.ResourceTypeRepository, repoAssetID.String()).
			WithResourceName(repository).
			WithMessage(fmt.Sprintf("%s is no longer marked as the default branch of %s: nobody named it and nothing was ever reported on it",
				branch.AssumedDefaultName, repository)).
			WithMetadata("source", "assumed").
			WithMetadata("previous", branch.AssumedDefaultName))
}

// recordConnectionDefault stores the code host's default branch on the
// repository (creating the branch row when the repository has none of that
// name) unless an administrator set the default meanwhile. Failures are
// logged: the run still uses the code host's answer.
func (s *Service) recordConnectionDefault(ctx context.Context, tenantID, repoAssetID shared.ID, repository string,
	previous *branch.Branch, name string) {
	w, ok := s.branches.(DefaultBranchWriter)
	if !ok || s.branches == nil {
		return
	}
	b, err := s.branches.GetByName(ctx, repoAssetID, name)
	if err != nil || b == nil {
		nb, nerr := branch.NewBranch(repoAssetID, name, branch.DetectBranchType(name, nil, nil))
		if nerr != nil {
			s.log.Warn("ci exchange: code host default branch not recorded", "repository", repository, "error", logger.SanitizeError(nerr))
			return
		}
		if cerr := w.Create(ctx, nb); cerr != nil {
			// Created concurrently: read it back.
			if b, err = s.branches.GetByName(ctx, repoAssetID, name); err != nil || b == nil {
				s.log.Warn("ci exchange: code host default branch not recorded", "repository", repository,
					"error", logger.SanitizeError(cerr))
				return
			}
		} else {
			b = nb
		}
	}
	replaced, err := w.ReplaceDefaultBranch(ctx, repoAssetID, b.ID(), branch.DefaultSourceConnection)
	if err != nil {
		s.log.Warn("ci exchange: code host default branch not recorded", "repository", repository, "error", logger.SanitizeError(err))
		return
	}
	if !replaced {
		return
	}
	from := ""
	if previous != nil {
		from = previous.Name()
	}
	s.logAudit(ctx, tenantID, Actor{Email: "ci:" + string(cirun.ProviderGitLab)},
		auditapp.NewSuccessEvent(auditdom.ActionBranchSetDefault, auditdom.ResourceTypeRepository, repoAssetID.String()).
			WithResourceName(repository).
			WithMessage(fmt.Sprintf("Default branch of %s set to %s as the GitLab connection reports it (was %s)",
				repository, name, nonEmpty(from, "unknown"))).
			WithMetadata("source", string(branch.DefaultSourceConnection)).
			WithMetadata("branch", name).
			WithMetadata("previous", from))
}

// gitlabDefaultBranch returns the GitLab project's default branch when the
// trust configuration is GitLab's and one of the tenant's GitLab connections
// serves the project, or "". It never blocks the exchange for more than
// gitlabDefaultBranchTimeout; any failure gives "" (logged).
func (s *Service) gitlabDefaultBranch(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, repository, pushed string) string {
	if s.gitlab == nil || cfg == nil || cfg.Provider != cirun.ProviderGitLab {
		return ""
	}
	host, project, ok := gitlabHostProject(repository, cfg.Issuer)
	if !ok {
		return ""
	}
	key := gitlabBranchKey(tenantID, host, project)
	if b, hit := gitlabDefaultBranches.get(key, pushed, s.now()); hit {
		return b
	}
	ctx, cancel := context.WithTimeout(ctx, gitlabDefaultBranchTimeout)
	defer cancel()
	api, _, err := s.gitlab.GitLabClientFor(ctx, tenantID, host, project)
	if err != nil {
		// No connection serves the project (or it cannot be opened): the
		// configuration's default branch applies. Not cached, so a group
		// connected later is used at once.
		s.log.Debug("ci exchange: no GitLab connection for the default branch", "repository", repository,
			"error", logger.SanitizeError(err))
		return ""
	}
	p, err := api.GetProject(ctx, project)
	now := s.now()
	if err != nil || p == nil {
		s.log.Warn("ci exchange: GitLab project default branch not read, using the configuration's",
			"repository", repository, "error", logger.SanitizeError(err))
		gitlabDefaultBranches.put(key, "", now.Add(gitlabDefaultBranchRetry), now)
		return ""
	}
	b := cirun.CleanBranchName(p.DefaultBranch)
	gitlabDefaultBranches.put(key, b, now.Add(gitlabDefaultBranchTTL), now)
	return b
}
