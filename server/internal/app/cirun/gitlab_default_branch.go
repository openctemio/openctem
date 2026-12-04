package cirun

// A GitLab project's default branch, read through the organization's own
// GitLab connection (docs/how-to/gitlab-ci.md). The trust configuration's
// default branch is one value for every project it admits; a project whose
// default branch differs ("trunk", "master") would otherwise have every run
// of its real default branch judged as a branch run, and the first-run
// baseline never recorded. The value comes from GitLab, never from the job.

import (
	"context"
	"sync"
	"time"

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
	// gitlabDefaultBranchMax bounds the cache; a full cache drops expired
	// entries, then starts over.
	gitlabDefaultBranchMax = 10000
)

type gitlabBranchEntry struct {
	branch  string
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

func (c *gitlabBranchCache) get(key string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || !now.Before(e.expires) {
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
	c.m[key] = gitlabBranchEntry{branch: branch, expires: expires}
}

// runDefaultBranch is the default branch a run of the repository is judged
// against: the repository's stored default branch, else the GitLab
// project's as the organization's connection reads it, else the trust
// configuration's. Never the job's.
func (s *Service) runDefaultBranch(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig,
	repoAssetID shared.ID, repository string) string {
	if s.branches != nil {
		if b, err := s.branches.GetDefaultBranch(ctx, repoAssetID); err == nil && b != nil && b.Name() != "" {
			return b.Name()
		}
	}
	if b := s.gitlabDefaultBranch(ctx, tenantID, cfg, repository); b != "" {
		return b
	}
	return cfg.DefaultBranch
}

// gitlabDefaultBranch returns the GitLab project's default branch when the
// trust configuration is GitLab's and one of the tenant's GitLab connections
// serves the project, or "". It never blocks the exchange for more than
// gitlabDefaultBranchTimeout; any failure gives "" (logged).
func (s *Service) gitlabDefaultBranch(ctx context.Context, tenantID shared.ID, cfg *cirun.TrustConfig, repository string) string {
	if s.gitlab == nil || cfg == nil || cfg.Provider != cirun.ProviderGitLab {
		return ""
	}
	host, project, ok := gitlabHostProject(repository, cfg.Issuer)
	if !ok {
		return ""
	}
	key := gitlabBranchKey(tenantID, host, project)
	if b, hit := gitlabDefaultBranches.get(key, s.now()); hit {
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
