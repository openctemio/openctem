package scmapp

import (
	"context"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ProviderGitLab names GitLab connections.
const ProviderGitLab = "gitlab"

// GitLabConnection is a GitLab group access token an organization stored to
// post the CI gate as a commit status and a merge request note. The token
// stays encrypted; TokenEncrypted is never returned by the API.
type GitLabConnection struct {
	ID             shared.ID
	TenantID       shared.ID
	Host           string
	GroupPath      string
	GroupID        int64
	TokenEncrypted string
	TokenUserID    int64
	TokenExpiresAt *time.Time
	Status         string
	CreatedBy      *shared.ID
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Covers reports whether a project path ("group/sub/project") on host is in
// the connection's group.
func (c *GitLabConnection) Covers(host, projectPath string) bool {
	return strings.EqualFold(c.Host, host) && strings.HasPrefix(strings.ToLower(projectPath), strings.ToLower(c.GroupPath)+"/")
}

// GitLabRepository stores GitLab connections; every call is tenant-scoped.
type GitLabRepository interface {
	CreateGitLab(ctx context.Context, c *GitLabConnection) error
	ListGitLab(ctx context.Context, tenantID shared.ID) ([]GitLabConnection, error)
	DeleteGitLab(ctx context.Context, tenantID, id shared.ID) (*GitLabConnection, error)
	// GitLabForProject returns the tenant's active connection whose group
	// holds the project, chosen by PickGitLabConnection: ErrNotFound when
	// none does, ErrAmbiguousGitLab when the instance cannot be told apart.
	// host is the run's host, with the instance's URL path when known
	// ("gitlab.example.com/gitlab").
	GitLabForProject(ctx context.Context, tenantID shared.ID, host, projectPath string) (*GitLabConnection, error)
}

// PickGitLabConnection chooses among the tenant's active connections whose
// group holds the project, on host's host part (candidates, deepest group
// first). A connection whose address equals host (host and URL path) wins.
// Otherwise the candidates must all be one instance (one address): two
// instances on the same host under different paths ("example.com/a" and
// "example.com/b") give ErrAmbiguousGitLab, never a guess.
func PickGitLabConnection(candidates []GitLabConnection, host string) (*GitLabConnection, error) {
	if len(candidates) == 0 {
		return nil, ErrNotFound
	}
	want := normalizeGitLabAddress(host)
	for i := range candidates {
		if normalizeGitLabAddress(candidates[i].Host) == want {
			return &candidates[i], nil
		}
	}
	first := normalizeGitLabAddress(candidates[0].Host)
	for i := range candidates[1:] {
		if normalizeGitLabAddress(candidates[i+1].Host) != first {
			return nil, ErrAmbiguousGitLab
		}
	}
	return &candidates[0], nil
}

// normalizeGitLabAddress is a connection address compared case-insensitively
// without a trailing slash.
func normalizeGitLabAddress(a string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(a), "/"))
}
