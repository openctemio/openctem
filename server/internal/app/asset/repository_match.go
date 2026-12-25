package asset

import (
	"cmp"
	"context"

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

func keyOf(input CreateRepositoryAssetInput) cirun.RepositoryKey {
	return cirun.NewRepositoryKey(assetdom.ParseProvider(input.Provider), cmp.Or(input.RepoID, input.ExternalID), input.FullName,
		input.WebURL, input.CloneURL, input.SSHURL)
}

// findStoredRepository returns the stored repository an add request names,
// nil and the name to store it under when it is a new one. Only the tenant's
// assets are looked at.
func (s *AssetService) findStoredRepository(ctx context.Context, tenantID shared.ID, k cirun.RepositoryKey) (a *assetdom.Asset, same bool, name string, err error) {
	name = k.NewName(nil)
	if tenantID.IsZero() {
		return nil, false, name, nil
	}
	if s.repoIdentity == nil {
		a, err = s.repo.GetByName(ctx, tenantID, name)
		if err != nil || a == nil || a.Type() != assetdom.AssetTypeRepository {
			return nil, false, name, nil //nolint:nilerr // not found: the create says what is wrong
		}
		return a, true, name, nil
	}
	stored, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, k.IDs(), append(k.Names(), k.ShortName()))
	if err != nil {
		return nil, false, "", err
	}
	c, same := k.Match(stored)
	if c == nil {
		return nil, false, k.NewName(stored), nil
	}
	a, err = s.repo.GetByID(ctx, tenantID, c.AssetID)
	return a, same, name, err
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
	keys := make([]cirun.RepositoryKey, len(repos))
	var ids, names []string
	for i, r := range repos {
		keys[i] = keyOf(CreateRepositoryAssetInput{Provider: r.Provider, RepoID: r.ID, FullName: r.FullName, WebURL: r.WebURL, CloneURL: r.CloneURL})
		ids = append(ids, keys[i].IDs()...)
		names = append(names, keys[i].Names()...)
	}
	stored, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, ids, names)
	if err != nil {
		return nil, err
	}
	found := make([]shared.ID, len(repos))
	var ask []shared.ID
	for i, k := range keys {
		if c, same := k.Match(stored); c != nil && same {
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
