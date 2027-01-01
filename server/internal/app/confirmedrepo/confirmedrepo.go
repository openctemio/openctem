// Package confirmedrepo is the one answer to "did this organization confirm
// that the repository is its own?". The name of a repository in a finding can
// come from any report that was sent in, so nobody is pointed to it until one of
// these three says the same:
//
//   - a Git connection of the organization that covers the repository,
//   - a CI pipeline whose identity was checked and that ran in it,
//   - a repository entry in the organization's scope.
//
// The entries of a bug-bounty program do not count: its scope is another
// organization's. See docs/specs/mcp-finding-details.md, "Where to read the code".
package confirmedrepo

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Connections lists the organization's Git connections.
type Connections interface {
	ListIntegrationsWithSCM(ctx context.Context, tenantID integration.ID) ([]*integration.IntegrationWithSCM, error)
}

// Apps lists where the organization installed the code host's app, and its
// GitLab groups.
type Apps interface {
	List(ctx context.Context, tenantID shared.ID) ([]scmapp.Installation, error)
	ListGitLab(ctx context.Context, tenantID shared.ID) ([]scmapp.GitLabConnection, error)
}

// Pipelines names, by repository asset, the repositories in which a CI run with
// a checked identity ran.
type Pipelines interface {
	VerifiedRepositories(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID][]string, error)
}

// Visible says which assets the caller may see (*datascope.Enforcer).
type Visible interface {
	FilterForCaller(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, error)
}

// Sources are what the answer is made of. All are required.
type Sources struct {
	Connections Connections
	Apps        Apps
	Pipelines   Pipelines
	Scope       scopeauth.Targets
	Roots       scopeauth.Roots
	Visible     Visible
	// AppHost is the host of the GitHub server the platform's app is on.
	AppHost string
}

// Service answers for the caller of a request.
type Service struct{ from Sources }

// New builds the service.
func New(from Sources) *Service { return &Service{from: from} }

// Confirmed returns those of the repositories that the organization confirmed
// and the caller may see. names holds the name of each asset. One that is not in
// the answer is either not confirmed or not visible; which of both is not told.
// The number of queries does not grow with the repositories.
func (s *Service) Confirmed(ctx context.Context, tenantID shared.ID, names map[shared.ID]string) (map[shared.ID]Repository, error) {
	f := s.from
	if f.Connections == nil || f.Apps == nil || f.Pipelines == nil || f.Visible == nil {
		return nil, errors.New("confirmed repositories are not configured")
	}
	asked := map[shared.ID]Address{}
	var ids []shared.ID
	for id, name := range names {
		if a, ok := ParseName(name); ok && !id.IsZero() {
			asked[id] = a
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	visible, err := f.Visible.FilterForCaller(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("repositories the caller may see: %w", err)
	}
	hosts, err := s.codeHosts(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scope, err := scopeauth.Load(ctx, tenantID, f.Scope, f.Roots)
	if err != nil {
		return nil, err
	}
	ran, err := f.Pipelines.VerifiedRepositories(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("repositories of verified pipelines: %w", err)
	}
	out := map[shared.ID]Repository{}
	for id, a := range asked {
		if !visible(id) {
			continue
		}
		r, covered := onHosts(a, hosts)
		if covered || scope.OwnRepository(a.server()+"/"+a.Path) || ranIn(a, ran[id]) {
			out[id] = r
		}
	}
	return out, nil
}

// ranIn: a checked run named the repository the asset is called after.
func ranIn(a Address, names []string) bool {
	for _, name := range names {
		if b, ok := ParseName(name); ok && a == b {
			return true
		}
	}
	return false
}

// codeHost is one Git connection: a server and what of it the connection holds.
type codeHost struct {
	provider   integration.Provider
	host, port string
	under      string // the path the code host is served under
	// owner is the organization, group or account; "" when the connection does
	// not say which repositories it holds.
	owner string
}

func (s *Service) codeHosts(ctx context.Context, tenantID shared.ID) ([]codeHost, error) {
	connections, err := s.from.Connections.ListIntegrationsWithSCM(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("git connections: %w", err)
	}
	apps, err := s.from.Apps.List(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("code host apps: %w", err)
	}
	groups, err := s.from.Apps.ListGitLab(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("gitlab connections: %w", err)
	}
	var out []codeHost
	add := func(h codeHost, ok bool, owner string) {
		if ok {
			h.owner = strings.ToLower(strings.Trim(owner, "/"))
			out = append(out, h)
		}
	}
	for _, c := range connections {
		if c == nil || c.Integration == nil || c.Status() != integration.StatusConnected {
			continue
		}
		owner := ""
		if c.SCM != nil {
			owner = c.SCM.SCMOrganization()
		}
		h, ok := hostOf(c.Provider(), c.BaseURL())
		add(h, ok, owner)
	}
	for _, i := range apps {
		if !i.Active() {
			continue
		}
		owner := ""
		if i.RepositorySelection == "all" {
			owner = i.AccountLogin
		}
		h, ok := hostOf(integration.ProviderGitHub, "https://"+s.from.AppHost)
		add(h, ok && s.from.AppHost != "", owner)
	}
	for _, g := range groups {
		if g.Status != scmapp.StatusActive {
			continue
		}
		h, ok := hostOf(integration.ProviderGitLab, "https://"+g.Host)
		add(h, ok, g.GroupPath)
	}
	return out, nil
}

// publicHosts are where the repositories of a connection without an address are.
var publicHosts = map[integration.Provider]string{ //nolint:gochecknoglobals // fixed table
	integration.ProviderGitHub:      "github.com",
	integration.ProviderGitLab:      "gitlab.com",
	integration.ProviderBitbucket:   bitbucketHost,
	integration.ProviderAzureDevOps: azureHost,
}

func hostOf(provider integration.Provider, address string) (codeHost, bool) {
	public, known := publicHosts[provider]
	if !known {
		return codeHost{}, false
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return codeHost{provider: provider, host: public}, true
	}
	u, err := url.Parse(address)
	at := cirun.ServerOf(address)
	if err != nil || !hostRE.MatchString(at.Host) {
		return codeHost{}, false
	}
	switch at.Host {
	case "api.github.com", "api.bitbucket.org":
		at.Host = strings.TrimPrefix(at.Host, "api.")
	}
	under := strings.ToLower(strings.Trim(u.Path, "/"))
	if i := strings.Index(under+"/", "api/v"); i >= 0 {
		under = strings.Trim(under[:i], "/")
	}
	return codeHost{provider: provider, host: at.Host, port: at.Port, under: under}, true
}

// onHosts is the repository as the organization's connections know it, and
// whether one of them covers it. A connection that does not cover it still tells
// what kind of code host its server is.
func onHosts(a Address, hosts []codeHost) (r Repository, covered bool) {
	r.Address = a
	for _, h := range hosts {
		if h.host != a.Host || (a.Port != "" && a.Port != h.port) {
			continue
		}
		path, under := a.Path, ""
		if rest, ok := strings.CutPrefix(path, h.under+"/"); ok && h.under != "" {
			path, under = rest, h.under
		}
		holds := h.owner != "" && strings.HasPrefix(path, h.owner+"/")
		if (holds && !covered) || r.Provider == "" {
			r.Provider, r.Port, r.under = h.provider, h.port, under
			covered = covered || holds
		}
	}
	return r, covered
}
