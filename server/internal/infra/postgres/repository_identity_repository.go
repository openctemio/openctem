package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RepositoryIdentityRepository finds a tenant's repository asset by the code
// host's immutable repository id (GitHub repository_id, GitLab project_id,
// Bitbucket repository UUID) instead of its name, which changes on a rename
// or transfer and is written differently by repository import and CI.
//
// The id lives on the repository extension (asset_repositories.repo_id) with
// the host taken from its web or clone URL, so one id on two hosts (a GitHub
// id and a GitLab id that happen to be equal) never matches. Every query is
// scoped to the tenant through assets.tenant_id.
type RepositoryIdentityRepository struct {
	db *DB
}

// NewRepositoryIdentityRepository creates the repository.
func NewRepositoryIdentityRepository(db *DB) *RepositoryIdentityRepository {
	return &RepositoryIdentityRepository{db: db}
}

// repoHostSQL is the lower-case host of a repository extension's web URL
// (else clone URL), "" when neither is an absolute URL.
const repoHostSQL = `lower(COALESCE(substring(COALESCE(NULLIF(r.web_url, ''), r.clone_url, '') from '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/]*@)?([^/]+)'), ''))`

// FindRepositoryByProviderID returns the tenant's oldest repository asset
// whose extension carries the repository id on that host.
func (r *RepositoryIdentityRepository) FindRepositoryByProviderID(ctx context.Context, tenantID shared.ID, host, repoID string) (shared.ID, bool, error) {
	if host == "" || repoID == "" {
		return shared.ID{}, false, nil
	}
	var id string
	err := r.db.QueryRowContext(ctx, `SELECT a.id FROM asset_repositories r JOIN assets a ON a.id = r.asset_id
		WHERE a.tenant_id = $1 AND a.asset_type = 'repository' AND r.repo_id = $3 AND `+repoHostSQL+` = lower($2)
		ORDER BY a.created_at, a.id LIMIT 1`, tenantID.String(), host, repoID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, false, nil
	}
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("find repository by provider id: %w", err)
	}
	out, err := shared.IDFromString(id)
	return out, err == nil, err
}

// repositoryCandidateSQL reads the tenant's live repositories; the caller adds
// what they are looked up by.
const repositoryCandidateSQL = `SELECT a.id, a.name, COALESCE(r.full_name, ''), COALESCE(r.repo_id, ''), COALESCE(a.provider, ''), COALESCE(a.external_id, ''),
		COALESCE(NULLIF(r.web_url, ''), NULLIF(r.clone_url, ''), r.ssh_url, '')
	FROM assets a LEFT JOIN asset_repositories r ON r.asset_id = a.id
	WHERE a.tenant_id = $1 AND a.asset_type = 'repository' AND a.deleted_at IS NULL`

// RepositoryCandidates returns the tenant's repositories that carry one of the
// code host ids or one of the names (lower case) as their name or full name,
// oldest first. Ids alone are read through their index; names read all the
// tenant's repositories.
func (r *RepositoryIdentityRepository) RepositoryCandidates(ctx context.Context, tenantID shared.ID, repoIDs, names []string) ([]asset.RepositoryCandidate, error) {
	if len(names) == 0 {
		return r.candidates(ctx, repositoryCandidateSQL+`
		AND r.repo_id = ANY($2)
		ORDER BY a.created_at, a.id`, tenantID.String(), pq.Array(repoIDs))
	}
	return r.candidates(ctx, repositoryCandidateSQL+`
		AND (lower(a.name) = ANY($3) OR lower(r.full_name) = ANY($3) OR r.repo_id = ANY($2))
		ORDER BY a.created_at, a.id`, tenantID.String(), pq.Array(repoIDs), pq.Array(names))
}

// RepositoryCandidatesAnyPort returns the tenant's repositories that may be the
// path (lower case) on the host, whatever port their name carries, oldest
// first.
func (r *RepositoryIdentityRepository) RepositoryCandidatesAnyPort(ctx context.Context, tenantID shared.ID, host, path string) ([]asset.RepositoryCandidate, error) {
	return r.candidates(ctx, repositoryCandidateSQL+`
		AND ($3::text IN (lower(r.full_name), regexp_replace(lower(r.full_name), '^[^/]+/', ''))
			OR regexp_replace(lower(a.name), '^([^/:]+):[0-9]+/', '\1/') = $2::text || '/' || $3::text)
		ORDER BY a.created_at, a.id`, tenantID.String(), host, path)
}

func (r *RepositoryIdentityRepository) candidates(ctx context.Context, query string, args ...any) ([]asset.RepositoryCandidate, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("find repository: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []asset.RepositoryCandidate
	for rows.Next() {
		var c asset.RepositoryCandidate
		var id string
		if err := rows.Scan(&id, &c.Name, &c.FullName, &c.RepoID, &c.Provider, &c.ExternalID, &c.Address); err != nil {
			return nil, fmt.Errorf("find repository: %w", err)
		}
		if c.AssetID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// sourceCodeHost names the code host as the source of a history entry.
const sourceCodeHost = "code host"

// repositoryIDAttribute is the history entry of a code host id that changed.
const repositoryIDAttribute = "repository_id"

// StampRepositoryIdentity records the repository id and web address on a
// repository asset's extension where they are still empty, so later lookups
// by id find it. An id already recorded is never replaced: another one means
// that the repository was made again at the host under the same path, and the
// asset's history says so, once for each new id.
func (r *RepositoryIdentityRepository) StampRepositoryIdentity(ctx context.Context, tenantID, assetID shared.ID, host, path, repoID string) error {
	if host == "" || path == "" || repoID == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `UPDATE asset_repositories r SET
			repo_id = CASE WHEN COALESCE(r.repo_id, '') = '' THEN $3 ELSE r.repo_id END,
			web_url = CASE WHEN COALESCE(r.web_url, '') = '' THEN $4 ELSE r.web_url END
		FROM assets a
		WHERE a.id = r.asset_id AND a.tenant_id = $1 AND r.asset_id = $2 AND a.asset_type = 'repository'
		  AND (COALESCE(r.repo_id, '') = '' OR COALESCE(r.web_url, '') = '')`,
		tenantID.String(), assetID.String(), repoID, "https://"+host+"/"+path)
	if err != nil {
		return fmt.Errorf("stamp repository identity: %w", err)
	}
	const known = `SELECT r.repo_id FROM asset_repositories r JOIN assets a ON a.id = r.asset_id
		WHERE a.tenant_id = $1 AND r.asset_id = $2 AND r.repo_id <> $3
		  AND NOT EXISTS (SELECT 1 FROM asset_change_events e WHERE e.tenant_id = $1 AND e.asset_id = $2
			AND e.attribute = '` + repositoryIDAttribute + `' AND e.new_value = $3)`
	var stored string
	args := []any{tenantID.String(), assetID.String(), repoID}
	if err := r.db.QueryRowContext(ctx, known, args...).Scan(&stored); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("compare repository id: %w", err)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Jobs at once take the repository's row in turn. The comparison is a
	// statement of its own after the lock: the one that waited for the lock
	// reads the history as it was before it waited.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM asset_repositories r JOIN assets a ON a.id = r.asset_id
		WHERE a.tenant_id = $1 AND r.asset_id = $2 FOR UPDATE OF r`, tenantID.String(), assetID.String()); err != nil {
		return fmt.Errorf("lock repository: %w", err)
	}
	if err := tx.QueryRowContext(ctx, known, args...).Scan(&stored); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("compare repository id: %w", err)
	}
	at := time.Now().UTC()
	if err := recordChangeEvent(ctx, tx, asset.ChangeEvent{ID: shared.NewID(), TenantID: tenantID, AssetID: assetID, At: at,
		Attribute: repositoryIDAttribute, Old: stored, New: repoID, SourceKind: asset.SourceKindIntegration, SourceName: sourceCodeHost,
		Reason: asset.ChangeReasonNewerObservation}, at); err != nil {
		return err
	}
	return tx.Commit()
}

// RenameRepositoryAsset gives a repository asset a new name when no other
// asset of the tenant holds it, and keeps the old one in its history; renamed
// says whether it did.
func (r *RepositoryIdentityRepository) RenameRepositoryAsset(ctx context.Context, tenantID, assetID shared.ID, name string) (bool, error) {
	res, err := r.db.ExecContext(ctx, renameRepositorySQL,
		tenantID.String(), assetID.String(), name)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return false, nil
		}
		return false, fmt.Errorf("rename repository asset: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RepositoryAssetOfPipelineRepo returns the repository asset of the tenant's
// most recently updated CI pipeline for a provider's repository id: the
// asset a renamed or transferred repository already has.
func (r *RepositoryIdentityRepository) RepositoryAssetOfPipelineRepo(ctx context.Context, tenantID shared.ID, provider, issuer, externalRepoID string) (shared.ID, bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `SELECT p.repository_asset_id FROM ci_pipelines p
		JOIN assets a ON a.id = p.repository_asset_id AND a.tenant_id = p.tenant_id AND a.asset_type = 'repository'
		WHERE p.tenant_id = $1 AND p.provider = $2 AND p.issuer = $3 AND p.external_repo_id = $4
		ORDER BY p.updated_at DESC LIMIT 1`, tenantID.String(), provider, issuer, externalRepoID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, false, nil
	}
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("find pipeline repository: %w", err)
	}
	out, err := shared.IDFromString(id)
	return out, err == nil, err
}

// RepositoryAssetOfPipeline returns the repository asset one pipeline of the
// tenant reports to.
func (r *RepositoryIdentityRepository) RepositoryAssetOfPipeline(ctx context.Context, tenantID shared.ID, key cirun.PipelineKey) (shared.ID, bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `SELECT p.repository_asset_id FROM ci_pipelines p
		JOIN assets a ON a.id = p.repository_asset_id AND a.tenant_id = p.tenant_id AND a.asset_type = 'repository'
		WHERE p.tenant_id = $1 AND p.provider = $2 AND p.issuer = $3 AND p.external_repo_id = $4 AND p.workflow_path = $5`,
		tenantID.String(), string(key.Provider), key.Issuer, key.ExternalRepoID, key.WorkflowPath).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, false, nil
	}
	if err != nil {
		return shared.ID{}, false, fmt.Errorf("find pipeline repository: %w", err)
	}
	out, err := shared.IDFromString(id)
	return out, err == nil, err
}

// RenamePipelineRepository sets the display name of the tenant's pipelines of
// a provider repository (matched by the host's repository id, never by name).
func (r *RepositoryIdentityRepository) RenamePipelineRepository(ctx context.Context, tenantID shared.ID, provider, issuer, repoID, name string) (int64, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE ci_pipelines SET repository_name = $5, updated_at = NOW()
		WHERE tenant_id = $1 AND provider = $2 AND issuer = $3 AND external_repo_id = $4 AND repository_name <> $5`,
		tenantID.String(), provider, issuer, repoID, name)
	if err != nil {
		return 0, fmt.Errorf("rename pipelines: %w", err)
	}
	return res.RowsAffected()
}

// SetPipelinesRepositoryArchived marks (or clears) the code host's archived
// flag on the tenant's pipelines of a provider repository.
func (r *RepositoryIdentityRepository) SetPipelinesRepositoryArchived(ctx context.Context, tenantID shared.ID, provider, issuer, repoID string, archived bool) (int64, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE ci_pipelines SET updated_at = NOW(),
			repository_archived_at = CASE WHEN $5 THEN COALESCE(repository_archived_at, NOW()) ELSE NULL END
		WHERE tenant_id = $1 AND provider = $2 AND issuer = $3 AND external_repo_id = $4
		  AND (repository_archived_at IS NOT NULL) <> $5`,
		tenantID.String(), provider, issuer, repoID, archived)
	if err != nil {
		return 0, fmt.Errorf("set pipelines archived: %w", err)
	}
	return res.RowsAffected()
}
