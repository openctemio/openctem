package integration

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/scm"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	branchdom "github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// importPerPage is the page size used when listing repositories to import.
	importPerPage = 100
	// maxImportPages caps how many pages we walk, bounding a runaway import on
	// very large orgs (maxImportPages * importPerPage repositories).
	maxImportPages = 50
)

// ImportReposInput parameterizes ImportSCMRepositories.
type ImportReposInput struct {
	IntegrationID   string
	TenantID        string
	IncludeArchived bool // import archived repos too (default: skip them)
}

// ImportReposResult summarizes an import run.
type ImportReposResult struct {
	Created int `json:"created"`
	Updated int `json:"updated"`
	Skipped int `json:"skipped"`
	Total   int `json:"total"`
}

// SetRepoImportRepos wires the asset/branch stores used by ImportSCMRepositories.
// When the asset stores are unset, repository import returns an error rather than
// silently no-op'ing. branchRepo is optional — when nil, branches are not synced.
func (s *IntegrationService) SetRepoImportRepos(assetRepo assetdom.Repository, repoExtRepo assetdom.RepositoryExtensionRepository, branchRepo branchdom.Repository) {
	s.assetRepo = assetRepo
	s.repoExtRepo = repoExtRepo
	s.branchRepo = branchRepo
}

// ImportSCMRepositories lists repositories from an SCM integration and upserts
// them as repository assets for the tenant. Dedup is by (tenant, full_name):
// an existing repository refreshes its metadata, a new one is created with its
// repository extension. Archived repos are skipped unless IncludeArchived.
//
// It never deletes assets — repos the token can no longer see are simply left
// alone (their findings/history are preserved).
func (s *IntegrationService) ImportSCMRepositories(ctx context.Context, input ImportReposInput) (*ImportReposResult, error) {
	if s.assetRepo == nil || s.repoExtRepo == nil {
		return nil, fmt.Errorf("%w: repository import is not configured", shared.ErrValidation)
	}
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	// Page through all accessible repositories, reusing ListSCMRepositories
	// (which handles client creation, credentials and tenant ownership).
	repos := make([]scm.Repository, 0, importPerPage)
	for page := 1; page <= maxImportPages; page++ {
		res, err := s.ListSCMRepositories(ctx, IntegrationListReposInput{
			IntegrationID: input.IntegrationID,
			TenantID:      input.TenantID,
			Page:          page,
			PerPage:       importPerPage,
		})
		if err != nil {
			return nil, err
		}
		repos = append(repos, res.Repositories...)
		if !res.HasMore || len(res.Repositories) == 0 {
			break
		}
	}

	// Build one SCM client up front for branch sync (best-effort: if it fails,
	// repos still import, just without branches).
	var branchClient scm.Client
	if s.branchRepo != nil {
		if intgID, err := shared.IDFromString(input.IntegrationID); err == nil {
			branchClient, _ = s.scmClientForIntegration(ctx, tenantID, intgID)
		}
	}

	webHost, provider := "", assetdom.Provider("")
	if intgID, err := shared.IDFromString(input.IntegrationID); err == nil {
		if intg, err := s.repo.GetByTenantAndID(ctx, tenantID, intgID); err == nil && intg != nil {
			webHost, provider = integrationWebHost(intg.Provider(), intg.BaseURL()), assetdom.ParseProvider(string(intg.Provider()))
		}
	}

	result := &ImportReposResult{Total: len(repos)}
	for i := range repos {
		r := repos[i]
		if r.FullName == "" || (r.IsArchived && !input.IncludeArchived) {
			result.Skipped++
			continue
		}
		if !repositoryOnHost(r, webHost) {
			// Imported, but without an identity: no repository id is
			// recorded and the asset keeps the plain full name, so the
			// listing cannot claim another host's repository of that id.
			s.logger.Warn("repository imported without its id: its address is not on the integration's host",
				"integration_id", input.IntegrationID, "full_name", r.FullName)
			r = withoutIdentity(r)
		}
		id, created, err := s.upsertRepositoryAsset(ctx, tenantID, provider, r)
		if err != nil {
			s.logger.Warn("failed to import repository",
				"full_name", r.FullName, "error", err)
			result.Skipped++
			continue
		}
		if created {
			result.Created++
		} else {
			result.Updated++
		}

		// Sync branches (incl. authoritative default) for the imported repo.
		if branchClient != nil {
			s.syncBranches(ctx, branchClient, tenantID, id, r)
		}
	}

	s.logger.Info("imported SCM repositories",
		"tenant_id", tenantID.String(),
		"integration_id", input.IntegrationID,
		"created", result.Created, "updated", result.Updated, "skipped", result.Skipped, "total", result.Total)
	return result, nil
}

// SyncAllConnectedSCMIntegrations imports repositories (and branches) for every
// connected SCM integration across all tenants. Used by the scheduled SCM sync
// controller. Per-integration failures (e.g. an expired token — which also marks
// that integration's status) are logged and skipped so one bad connection does
// not abort the run. Returns the total repos created+updated.
func (s *IntegrationService) SyncAllConnectedSCMIntegrations(ctx context.Context) (int, error) {
	if s.assetRepo == nil || s.repoExtRepo == nil {
		return 0, nil // import not wired — nothing to do
	}
	category := integrationdom.CategorySCM
	// No status filter: we want connected integrations AND those previously
	// flipped to error/expired by a transient auth failure, so a recovered
	// token re-syncs and (via ListSCMRepositories' recovery edge) flips the
	// status back to connected. Integrations the user deliberately disabled or
	// disconnected are skipped in the loop below.
	// Page through every integration (oldest first, so a page does not shift
	// when one is added mid-run) instead of reading only the first 1000.
	const syncPageSize = 1000
	total, seen := 0, 0
	for page := 1; ; page++ {
		listed, err := s.repo.List(ctx, integrationdom.Filter{
			Category:  &category,
			Page:      page,
			PerPage:   syncPageSize,
			SortBy:    "created_at",
			SortOrder: "asc",
		})
		if err != nil {
			return total, fmt.Errorf("list SCM integrations: %w", err)
		}
		seen += len(listed.Data)
		for _, intg := range listed.Data {
			switch intg.Status() {
			case integrationdom.StatusConnected, integrationdom.StatusError, integrationdom.StatusExpired:
				// retry these — a successful sync recovers an errored connection
			default:
				continue // disabled / disconnected / pending — leave alone
			}
			res, err := s.ImportSCMRepositories(ctx, ImportReposInput{
				IntegrationID: intg.ID().String(),
				TenantID:      intg.TenantID().String(),
			})
			if err != nil {
				s.logger.Warn("scheduled SCM sync failed for integration",
					"integration_id", intg.ID().String(), "error", err)
				continue
			}
			total += res.Created + res.Updated
		}
		if len(listed.Data) == 0 || page >= listed.TotalPages {
			break
		}
	}
	s.logger.Info("scheduled SCM sync complete",
		"integrations", seen, "repos_synced", total)
	return total, nil
}

// RepositoryIdentity finds a repository asset by the code host's immutable
// repository id and renames it (postgres.RepositoryIdentityRepository).
type RepositoryIdentity interface {
	RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]assetdom.RepositoryCandidate, error)
	RenameRepositoryAsset(ctx context.Context, tenantID, assetID shared.ID, name string) (bool, error)
}

// RenameAuditor records repository asset renames (auditapp.AuditService).
type RenameAuditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// SetRepositoryIdentity makes repository import find a repository by its
// code host id first and name new assets host/path, the name CI uses, so one
// repository is one asset whichever reports it first. Renames are audited
// through audit (nil: logged only). Without it import dedups by full name
// only.
func (s *IntegrationService) SetRepositoryIdentity(r RepositoryIdentity, audit RenameAuditor) {
	s.repoIdentity, s.renameAudit = r, audit
}

// integrationWebHost is the lower-case host the integration's repositories
// live on: the configured base URL's host (a self-hosted server), else the
// provider's public host; an API host of a public provider maps to its web
// host (api.github.com -> github.com). "" when it cannot be told.
func integrationWebHost(provider integrationdom.Provider, baseURL string) string {
	if strings.TrimSpace(baseURL) == "" {
		switch provider {
		case integrationdom.ProviderGitHub:
			return "github.com"
		case integrationdom.ProviderGitLab:
			return "gitlab.com"
		case integrationdom.ProviderBitbucket:
			return "bitbucket.org"
		case integrationdom.ProviderAzureDevOps:
			return "dev.azure.com"
		}
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := cirun.ServerOf(strings.TrimSpace(baseURL)).String()
	switch host {
	case "api.github.com":
		return "github.com"
	case "api.bitbucket.org":
		return "bitbucket.org"
	}
	return host
}

// withoutIdentity drops what would tie an imported repository to a code host
// identity (its id and addresses), keeping the rest of its metadata.
func withoutIdentity(r scm.Repository) scm.Repository {
	r.ID, r.HTMLURL, r.CloneURL, r.SSHURL = "", "", "", ""
	return r
}

// repositoryOnHost reports whether a repository the code host listed lives
// on that code host: its web address, or else its clone address, is on host.
// A repository a code host lists on another host (a tenant's self-hosted
// server answering with github.com addresses) is imported without its id
// (withoutIdentity): the id would otherwise claim the public host's
// repository of that id. An unknown integration host trusts no address. An
// integration address with a port of its own is that server only; one without
// may be the same server behind another port.
func repositoryOnHost(r scm.Repository, host string) bool {
	if host == "" {
		return false
	}
	at := cirun.ServerOf(r.HTMLURL)
	if at.Host == "" {
		at = cirun.ServerOf(r.CloneURL)
	}
	own := cirun.ServerOf("https://" + host)
	return at.Host == "" || (at.Host == own.Host && (own.Port == "" || !at.PortKnown || at.Port == own.Port))
}

// upsertRepositoryAsset creates (or refreshes) a repository asset + extension
// from an SCM repository DTO. Returns created=true on first import.
//
// One repository is one asset, keyed by the code host and its immutable
// repository id: the asset is found by that id first (a renamed or
// transferred repository, or one CI reported first), then by its full path on
// that server, as an added repository is (cirun.RepositoryKey). A new asset is
// named host/path, with the port of a server that has its own, and an existing
// one is renamed to it when the name is free and more than the port differs.
func (s *IntegrationService) upsertRepositoryAsset(ctx context.Context, tenantID shared.ID, provider assetdom.Provider, r scm.Repository) (id shared.ID, created bool, err error) {
	visibility := assetdom.RepoVisibilityPublic
	if r.IsPrivate {
		visibility = assetdom.RepoVisibilityPrivate
	}
	key := hostKey(provider, r)
	refresh := func(ext *assetdom.RepositoryExtension) (shared.ID, bool, error) {
		applyRepoFields(ext, r, visibility)
		if err := s.repoExtRepo.Update(ctx, ext); err != nil {
			return shared.ID{}, false, fmt.Errorf("update repository extension: %w", err)
		}
		s.renameToCanonical(ctx, tenantID, ext.AssetID(), key)
		return ext.AssetID(), false, nil
	}

	stored, name, err := s.storedRepository(ctx, tenantID, key)
	if err != nil {
		return shared.ID{}, false, err
	}
	if stored != nil {
		return refresh(stored)
	}

	a, err := assetdom.NewAssetWithTenant(tenantID, name, assetdom.AssetTypeRepository, assetdom.CriticalityMedium)
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("new repository asset: %w", err)
	}
	if err := s.assetRepo.Create(ctx, a); err != nil {
		return shared.ID{}, false, fmt.Errorf("create repository asset: %w", err)
	}

	// asset Create may already have inserted a minimal asset_repositories row;
	// upsert the extension either way so rich metadata is stored.
	if cur, _ := s.repoExtRepo.GetByAssetID(ctx, a.ID()); cur != nil {
		applyRepoFields(cur, r, visibility)
		if err := s.repoExtRepo.Update(ctx, cur); err != nil {
			return shared.ID{}, false, fmt.Errorf("update repository extension: %w", err)
		}
		return a.ID(), true, nil
	}

	ext, err := assetdom.NewRepositoryExtension(a.ID(), r.FullName, visibility)
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("new repository extension: %w", err)
	}
	applyRepoFields(ext, r, visibility)
	if err := s.repoExtRepo.Create(ctx, ext); err != nil {
		return shared.ID{}, false, fmt.Errorf("create repository extension: %w", err)
	}
	return a.ID(), true, nil
}

// hostKey is what identifies a listed repository: its server, path and id.
func hostKey(provider assetdom.Provider, r scm.Repository) cirun.RepositoryKey {
	return cirun.NewRepositoryKey(provider, r.ID, r.FullName, r.HTMLURL, r.CloneURL, r.SSHURL)
}

// storedRepository returns the repository of the tenant that the key names,
// nil and the name to store it under when there is none. Without the lookup by identity it is found by name.
func (s *IntegrationService) storedRepository(ctx context.Context, tenantID shared.ID, key cirun.RepositoryKey) (*assetdom.RepositoryExtension, string, error) {
	if s.repoIdentity == nil {
		return s.repositoryNamed(ctx, tenantID, key.Path, key.NewName(nil)), key.NewName(nil), nil
	}
	c, name, err := s.repositoryOfKey(ctx, tenantID, key)
	if c == nil || err != nil {
		return nil, name, err
	}
	ext, err := s.repoExtRepo.GetByAssetID(ctx, c.AssetID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, name, nil
	}
	return ext, name, err
}

// repositoryOfKey looks for the id first: a sync asks for each repository, most
// are stored with their id, and the lookup by name reads all of them.
func (s *IntegrationService) repositoryOfKey(ctx context.Context, tenantID shared.ID, key cirun.RepositoryKey) (*assetdom.RepositoryCandidate, string, error) {
	if ids := key.IDs(); len(ids) > 0 {
		withID, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, ids, nil)
		if err != nil {
			return nil, "", err
		}
		if c := key.MatchID(withID); c != nil {
			return c, key.NewName(nil), nil
		}
	}
	candidates, err := s.repoIdentity.RepositoryCandidates(ctx, tenantID, key.IDs(), key.Names())
	if err != nil {
		return nil, "", err
	}
	if c, same := key.Match(candidates); same {
		return c, key.NewName(nil), nil
	}
	return nil, key.NewName(candidates), nil
}

// renameToCanonical gives an existing repository asset its host/path name
// when no other asset holds it (best effort: a name held by a duplicate is
// settled by the duplicate merge).
func (s *IntegrationService) renameToCanonical(ctx context.Context, tenantID, assetID shared.ID, key cirun.RepositoryKey) {
	if s.repoIdentity == nil || key.Server.Host == "" {
		return
	}
	canonical := key.NewName(nil)
	oldName := ""
	if a, err := s.assetRepo.GetByID(ctx, tenantID, assetID); err == nil && a != nil {
		oldName = a.Name()
	}
	if key.KeepsName(oldName) {
		return
	}
	renamed, err := s.repoIdentity.RenameRepositoryAsset(ctx, tenantID, assetID, canonical)
	if err == nil && !renamed && key.Server.Port != "" {
		canonical = key.Name() // the name without the port is taken
		renamed, err = s.repoIdentity.RenameRepositoryAsset(ctx, tenantID, assetID, canonical)
	}
	if err != nil {
		s.logger.Warn("repository asset not renamed", "asset_id", assetID.String(), "error", err)
		return
	}
	if !renamed || s.renameAudit == nil {
		return
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionAssetRenamed, auditdom.ResourceTypeAsset, assetID.String()).
		WithResourceName(canonical).
		WithMessage(fmt.Sprintf("Repository asset renamed from %s to %s by repository import", oldName, canonical)).
		WithMetadata("old_name", oldName).
		WithMetadata("new_name", canonical).
		WithMetadata("source", "repository_import")
	if err := s.renameAudit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "system:repository-import"}, ev); err != nil {
		s.logger.Warn("repository rename not audited", "asset_id", assetID.String(), "error", err)
	}
}

// applyRepoFields copies SCM repo metadata onto a repository extension.
func applyRepoFields(ext *assetdom.RepositoryExtension, r scm.Repository, visibility assetdom.RepoVisibility) {
	if r.ID != "" {
		ext.SetRepoID(r.ID)
	}
	// An address that is not given does not empty the stored one.
	ext.SetCloneURL(cmp.Or(r.CloneURL, ext.CloneURL()))
	ext.SetWebURL(cmp.Or(r.HTMLURL, ext.WebURL()))
	ext.SetSSHURL(cmp.Or(r.SSHURL, ext.SSHURL()))
	if r.DefaultBranch != "" {
		ext.SetDefaultBranch(r.DefaultBranch)
	}
	ext.SetVisibility(visibility)
	if r.Language != "" {
		ext.SetLanguage(r.Language)
	}
	if len(r.Topics) > 0 {
		ext.SetTopics(r.Topics)
	}
	ext.UpdateStats(r.Stars, r.Forks, 0, 0, 0, r.Size)
	if i := strings.Index(r.FullName, "/"); i > 0 {
		ext.SetSCMOrganization(r.FullName[:i])
	}
}

// scmClientForIntegration builds an SCM client for an integration of the
// tenant (resolving org, base URL and decrypted credentials), mirroring
// ListSCMRepositories. The lookup is tenant-scoped: an integration of another
// tenant is not found, so its credentials are never decrypted here.
func (s *IntegrationService) scmClientForIntegration(ctx context.Context, tenantID, intgID shared.ID) (scm.Client, error) {
	intg, err := s.repo.GetByTenantAndID(ctx, tenantID, intgID)
	if err != nil {
		return nil, err
	}
	if !intg.IsSCM() {
		return nil, fmt.Errorf("%w: not an SCM integration", shared.ErrValidation)
	}
	scmOrg := ""
	if scmExt, _ := s.scmExtRepo.GetByIntegrationID(ctx, intgID); scmExt != nil {
		scmOrg = scmExt.SCMOrganization()
	}
	baseURL := intg.BaseURL()
	if baseURL == "" {
		baseURL = s.getDefaultBaseURL(intg.Provider())
	}
	token, err := s.decryptCredentials(intg)
	if err != nil {
		return nil, err
	}
	return s.scmFactory.CreateClient(scm.Config{
		Provider:     toSCMProvider(intg.Provider()),
		BaseURL:      baseURL,
		AccessToken:  token,
		Organization: scmOrg,
		AuthType:     scm.AuthType(intg.AuthType()),
	})
}

// syncBranches lists a repository's branches from the provider and upserts them
// as repository_branches, and makes the provider's default branch the default
// (recordHostDefault), also when the branches cannot be listed. Best-effort:
// provider/listing errors are logged and skipped. Providers without
// ListBranches support are silently skipped (ErrBranchListingUnsupported).
func (s *IntegrationService) syncBranches(ctx context.Context, client scm.Client, tenantID, repositoryID shared.ID, r scm.Repository) {
	s.recordHostDefault(ctx, tenantID, repositoryID, r.FullName, r.DefaultBranch, "repository_import")
	branches, err := client.ListBranches(ctx, r.FullName, scm.ListOptions{})
	if err != nil {
		if !errors.Is(err, scm.ErrBranchListingUnsupported) {
			s.logger.Warn("failed to list branches", "full_name", r.FullName, "error", err)
		}
		return
	}

	now := time.Now().UTC()
	for _, b := range branches {
		existing, _ := s.branchRepo.GetByName(ctx, repositoryID, b.Name)
		if existing != nil {
			if b.CommitSHA != "" && b.CommitSHA != existing.LastCommitSHA() {
				existing.UpdateLastCommit(b.CommitSHA, "", "", "", now)
			}
			existing.SetProtectedBy(b.Protected, branchdom.ProtectedSourceProvider)
			if err := s.branchRepo.Update(ctx, existing); err != nil {
				s.logger.Warn("failed to update branch", "branch", b.Name, "error", err)
			}
			continue
		}

		nb, err := branchdom.NewBranch(repositoryID, b.Name, branchdom.DetectBranchType(b.Name, nil, nil))
		if err != nil {
			continue
		}
		nb.SetProtectedBy(b.Protected, branchdom.ProtectedSourceProvider)
		if b.CommitSHA != "" {
			nb.UpdateLastCommit(b.CommitSHA, "", "", "", now)
		}
		if err := s.branchRepo.Create(ctx, nb); err != nil {
			s.logger.Debug("branch not created", "repository_id", repositoryID.String(), "branch", b.Name, "error", err)
		}
	}
}

// repositoryNamed returns the tenant's repository of a code host: by its full
// name ("acme/api"), else by its host/path name, the one CI gives a
// repository it reported first ("" to leave that out). nil without one.
func (s *IntegrationService) repositoryNamed(ctx context.Context, tenantID shared.ID, fullName, canonical string) *assetdom.RepositoryExtension {
	if ext, err := s.repoExtRepo.GetByFullName(ctx, tenantID, fullName); err == nil && ext != nil {
		return ext
	}
	if canonical == "" || s.assetRepo == nil {
		return nil
	}
	a, err := s.assetRepo.GetByName(ctx, tenantID, canonical)
	if err != nil || a == nil || a.Type() != assetdom.AssetTypeRepository {
		return nil
	}
	ext, err := s.repoExtRepo.GetByAssetID(ctx, a.ID())
	if err != nil {
		return nil
	}
	return ext
}

// recordHostDefault makes the branch the code host names the repository's
// default branch (creating its row when there is none), unless an
// administrator chose another one. The mark moves in one write, so a default
// branch renamed at the code host never leaves two behind; the move is
// audited and in the repository's history. Failures are logged.
func (s *IntegrationService) recordHostDefault(ctx context.Context, tenantID, repositoryID shared.ID, repository, name, from string) {
	if name == "" || s.branchRepo == nil {
		return
	}
	if err := s.branchRepo.RecordHostDefault(ctx, repositoryID, name); err != nil {
		s.logger.Warn("default branch of the code host not kept", "repository_id", repositoryID.String(), "error", err)
	}
	previous := ""
	if cur, err := s.branchRepo.GetDefaultBranch(ctx, repositoryID); err == nil && cur != nil {
		previous = cur.Name()
	}
	b, err := s.branchRepo.GetByName(ctx, repositoryID, name)
	if err != nil || b == nil {
		nb, nerr := branchdom.NewBranch(repositoryID, name, branchdom.DetectBranchType(name, nil, nil))
		if nerr != nil {
			s.logger.Warn("default branch of the code host not recorded", "repository_id", repositoryID.String(), "error", nerr)
			return
		}
		b = nb
		if cerr := s.branchRepo.Create(ctx, nb); cerr != nil {
			// Created concurrently: read it back.
			if b, err = s.branchRepo.GetByName(ctx, repositoryID, name); err != nil || b == nil {
				s.logger.Warn("default branch of the code host not recorded", "repository_id", repositoryID.String(), "error", cerr)
				return
			}
		}
	}
	replaced, err := s.branchRepo.ReplaceDefaultBranch(ctx, repositoryID, b.ID(), branchdom.DefaultSourceProvider)
	if err != nil {
		s.logger.Warn("default branch of the code host not recorded", "repository_id", repositoryID.String(), "error", err)
		return
	}
	if !replaced || s.renameAudit == nil {
		return
	}
	was := previous
	if was == "" {
		was = "unknown"
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionBranchSetDefault, auditdom.ResourceTypeRepository, repositoryID.String()).
		WithResourceName(repository).
		WithMessage(fmt.Sprintf("Default branch of %s set to %s as the code host reports it (was %s)", repository, name, was)).
		WithMetadata("source", from).
		WithMetadata("branch", name).
		WithMetadata("previous", previous)
	if err := s.renameAudit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "system:code-host"}, ev); err != nil {
		s.logger.Warn("default branch change not audited", "repository_id", repositoryID.String(), "error", err)
	}
}
