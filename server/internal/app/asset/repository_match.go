package asset

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RepositoryIdentity finds a stored repository by what identifies it at its
// code host (postgres.RepositoryIdentityRepository).
type RepositoryIdentity interface {
	RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]assetdom.RepositoryCandidate, error)
	StampRepositoryIdentity(ctx context.Context, tenantID, assetID shared.ID, host, path, repoID string) error
}

// SetRepositoryIdentity wires how an added repository is found among the
// stored ones.
func (s *AssetService) SetRepositoryIdentity(r RepositoryIdentity) { s.repoIdentity = r }

// codeServer is where a repository lives. Two servers on one machine differ
// by their port; an SSH address has a port of its own, which says nothing
// about the server.
type codeServer struct {
	host      string // lower case, "" when not known
	port      string // "" for the usual one of the scheme
	portKnown bool   // false for an SSH address
}

func serverOf(address string) codeServer {
	host, _ := cirun.RepositoryFromURL(address)
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return codeServer{host: host}
	}
	if host == "" {
		host = strings.ToLower(u.Hostname())
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	return codeServer{host: host, port: port, portKnown: true}
}

// serverOfName reads the server from an asset name host/path: CI writes the
// port of the server into it, repository import leaves it out.
func serverOfName(name, path string) codeServer {
	host, ok := strings.CutSuffix(strings.ToLower(name), "/"+strings.ToLower(path))
	if !ok || path == "" || strings.Contains(host, "/") || !strings.ContainsAny(host, ".:") {
		return codeServer{}
	}
	host, port, hasPort := strings.Cut(host, ":")
	return codeServer{host: host, port: port, portKnown: hasPort}
}

// serverMatch says how sure it is that two addresses are on one server.
type serverMatch int

const (
	otherServer       serverMatch = iota
	perhapsSameServer             // a port, or a host, is not known
	sameServer
)

func (a codeServer) compare(b codeServer) serverMatch {
	switch {
	case a.host == "" || b.host == "":
		return perhapsSameServer
	case a.host != b.host || (a.portKnown && b.portKnown && a.port != b.port):
		return otherServer
	case a.portKnown && b.portKnown:
		return sameServer
	}
	return perhapsSameServer
}

func (a codeServer) String() string {
	if a.port == "" {
		return a.host
	}
	return a.host + ":" + a.port
}

// repositoryKey is what an add request says about the repository.
type repositoryKey struct {
	server   codeServer // no host when the request has no usable address
	path     string     // "acme/shop"
	provider assetdom.Provider
	repoID   string // the code host's id
}

func keyOf(input CreateRepositoryAssetInput) repositoryKey {
	k := repositoryKey{provider: assetdom.ParseProvider(input.Provider), repoID: cmp.Or(input.RepoID, input.ExternalID)}
	for _, address := range []string{input.WebURL, input.CloneURL, input.SSHURL} {
		if k.server = serverOf(address); k.server.host != "" {
			break
		}
	}
	k.path = assetdom.NormalizeName(input.FullName, assetdom.AssetTypeRepository, "")
	if k.server.host != "" {
		k.path = strings.TrimPrefix(strings.TrimPrefix(k.path, k.server.String()+"/"), k.server.host+"/")
	}
	if strings.EqualFold(k.repoID, input.FullName) {
		k.repoID = "" // a path in the id's place
	}
	return k
}

// name is the asset name of the repository: host/path, the one CI gives it
// (with the port of a server that has its own), or the path without a known
// host.
func (k repositoryKey) name() string {
	if k.server.host == "" {
		return k.path
	}
	return k.server.String() + "/" + k.path
}

// ids is what to look the id up with.
func (k repositoryKey) ids() []string {
	if k.repoID == "" {
		return []string{}
	}
	return []string{k.repoID}
}

// names is what to look the path up with. Repository import names a
// repository without the port of its server.
func (k repositoryKey) names() []string {
	out := []string{k.path, k.name()}
	if k.server.port != "" {
		out = append(out, k.server.host+"/"+k.path)
	}
	return out
}

func (k repositoryKey) shortName() string { return k.path[strings.LastIndex(k.path, "/")+1:] }

// otherProvider reports whether both name a kind of code host, and not the
// same one. CI and repository import store none.
func (k repositoryKey) otherProvider(c assetdom.Provider) bool {
	return k.provider.IsSCM() && c.IsSCM() && k.provider != c
}

// match picks the stored repository that is the named one. In order: the
// same id at the same server; the same full path there; the same full path
// at a server that is not known in full (an SSH address, a row without an
// address), when it is the only one; a row that is nothing but the short name, when it
// is the only one. An equal short name or path end alone is no match: two
// groups, or two servers, each have their own.
//
// same is false when the row only may be it: the last kind, and a request
// without an address for a row that has one. Such a request does not say
// which server it means, so it must not move the default branch.
func (k repositoryKey) match(stored []assetdom.RepositoryCandidate) (found *assetdom.RepositoryCandidate, same bool) {
	var byPath, perhaps, bare []*assetdom.RepositoryCandidate
	sure := map[*assetdom.RepositoryCandidate]bool{}
	names := k.names()
	for i := range stored {
		c := &stored[i]
		at := serverOf(c.Address)
		if at.host == "" {
			at = serverOfName(c.Name, k.path)
		}
		if at.host == "" {
			at = serverOfName(c.Name, c.FullName)
		}
		server := k.server.compare(at)
		if server == otherServer {
			continue
		}
		sameID := server == sameServer && k.repoID != "" && c.RepoID == k.repoID && !k.otherProvider(c.Provider)
		samePath := slices.Contains(names, strings.ToLower(c.Name)) || slices.Contains(names, strings.ToLower(c.FullName))
		switch {
		case sameID:
			return c, true
		case samePath && server == sameServer:
			byPath = append(byPath, c)
		case samePath:
			perhaps = append(perhaps, c)
			sure[c] = k.server.host != "" || at.host == ""
		case c.OnlyShortName(k.shortName()):
			bare = append(bare, c)
		}
	}
	switch {
	case len(byPath) > 0:
		return byPath[0], true
	case len(perhaps) == 1:
		return perhaps[0], sure[perhaps[0]]
	case len(perhaps) == 0 && len(bare) == 1:
		return bare[0], false
	}
	return nil, false
}

// findStoredRepository returns the stored repository an add request names,
// nil when it is a new one. Only the tenant's assets are looked at.
func (s *AssetService) findStoredRepository(ctx context.Context, tenantID shared.ID, k repositoryKey) (a *assetdom.Asset, same bool, err error) {
	if tenantID.IsZero() {
		return nil, false, nil
	}
	if s.repoIdentity == nil {
		a, err = s.repo.GetByName(ctx, tenantID, k.name())
		if err != nil || a == nil || a.Type() != assetdom.AssetTypeRepository {
			return nil, false, nil //nolint:nilerr // not found: the create says what is wrong
		}
		return a, true, nil
	}
	stored, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, k.ids(), append(k.names(), k.shortName()))
	if err != nil {
		return nil, false, err
	}
	c, same := k.match(stored)
	if c == nil {
		return nil, false, nil
	}
	a, err = s.repo.GetByID(ctx, tenantID, c.AssetID)
	return a, same, err
}

// withoutStoredIdentity leaves out of an add request what already identifies
// the stored repository at its code host, so nothing takes it over.
func withoutStoredIdentity(input CreateRepositoryAssetInput, stored *assetdom.RepositoryExtension) CreateRepositoryAssetInput {
	if stored.RepoID() != "" {
		input.RepoID = ""
	}
	if stored.SCMOrganization() != "" {
		input.SCMOrganization = ""
	}
	if stored.WebURL() != "" {
		input.WebURL = ""
	}
	if stored.CloneURL() != "" {
		input.CloneURL = ""
	}
	if stored.SSHURL() != "" {
		input.SSHURL = ""
	}
	return input
}

// HostRepository is a repository as its code host lists it.
type HostRepository struct {
	Provider                       string
	ID, FullName, WebURL, CloneURL string
}

// StoredRepositories says for each repository of a code host's list whether
// it is stored already. One outside the caller's data scope counts as not
// stored: the list does not tell that it exists.
func (s *AssetService) StoredRepositories(ctx context.Context, tenantID shared.ID, repos []HostRepository) ([]bool, error) {
	out := make([]bool, len(repos))
	if s.repoIdentity == nil || tenantID.IsZero() || len(repos) == 0 {
		return out, nil
	}
	keys := make([]repositoryKey, len(repos))
	var ids, names []string
	for i, r := range repos {
		keys[i] = keyOf(CreateRepositoryAssetInput{Provider: r.Provider, RepoID: r.ID, FullName: r.FullName, WebURL: r.WebURL, CloneURL: r.CloneURL})
		ids = append(ids, keys[i].ids()...)
		names = append(names, keys[i].names()...)
	}
	stored, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, ids, names)
	if err != nil {
		return nil, err
	}
	found := make([]shared.ID, len(repos))
	var ask []shared.ID
	for i, k := range keys {
		if c, same := k.match(stored); c != nil && same {
			found[i] = c.AssetID
			ask = append(ask, c.AssetID)
		}
	}
	if len(ask) == 0 {
		return out, nil
	}
	visible, err := s.dataScope.FilterForCaller(ctx, tenantID, ask)
	if err != nil {
		return nil, err
	}
	for i, id := range found {
		out[i] = !id.IsZero() && visible(id)
	}
	return out, nil
}
