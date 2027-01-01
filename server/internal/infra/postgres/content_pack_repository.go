package postgres

// Content packs (docs/rfcs/RFC-061-content-packs.md; migration 001384).
// Every statement is tenant-scoped, and a pack's blob is the same tenant's
// by the composite foreign key (tenant_id, digest).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ContentPackRepository implements contentpack.Repository.
type ContentPackRepository struct {
	db *DB
}

// NewContentPackRepository creates a ContentPackRepository.
func NewContentPackRepository(db *DB) *ContentPackRepository {
	return &ContentPackRepository{db: db}
}

var _ contentpack.Repository = (*ContentPackRepository)(nil)

// GetBlob returns the tenant's blob of digest.
func (r *ContentPackRepository) GetBlob(ctx context.Context, tenantID shared.ID, digest string) (*contentpack.Blob, error) {
	b := &contentpack.Blob{TenantID: tenantID, Digest: digest}
	err := r.db.QueryRowContext(ctx, `
		SELECT size_bytes, file_count, storage_key, created_at, missing_since
		FROM content_pack_blobs WHERE tenant_id = $1 AND digest = $2`,
		tenantID.String(), digest).Scan(&b.SizeBytes, &b.FileCount, &b.StorageKey, &b.CreatedAt, &b.MissingSince)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, contentpack.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get content pack blob: %w", err)
	}
	return b, nil
}

// CreateBlob stores b unless the tenant already has its digest.
func (r *ContentPackRepository) CreateBlob(ctx context.Context, b *contentpack.Blob) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO content_pack_blobs (tenant_id, digest, size_bytes, file_count, storage_key, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id, digest) DO NOTHING`,
		b.TenantID.String(), b.Digest, b.SizeBytes, b.FileCount, b.StorageKey, b.CreatedAt)
	if err != nil {
		return false, fmt.Errorf("create content pack blob: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// MarkBlobMissing records that the archive at storageKey is gone.
func (r *ContentPackRepository) MarkBlobMissing(ctx context.Context, tenantID shared.ID, digest, storageKey string, at time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE content_pack_blobs SET missing_since = $4
		WHERE tenant_id = $1 AND digest = $2 AND storage_key = $3 AND missing_since IS NULL`,
		tenantID.String(), digest, storageKey, at)
	return oneRow(res, err, "mark content pack blob missing")
}

// RestoreBlob records that the archive is there, now at newKey.
func (r *ContentPackRepository) RestoreBlob(ctx context.Context, tenantID shared.ID, digest, oldKey, newKey string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE content_pack_blobs SET storage_key = $4, missing_since = NULL
		WHERE tenant_id = $1 AND digest = $2 AND storage_key = $3`,
		tenantID.String(), digest, oldKey, newKey)
	return oneRow(res, err, "restore content pack blob")
}

func oneRow(res sql.Result, err error, what string) (bool, error) {
	if err != nil {
		return false, fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("%s: %w", what, err)
	}
	return n == 1, nil
}

// Create stores a pack.
func (r *ContentPackRepository) Create(ctx context.Context, p *contentpack.Pack) error {
	lint, err := json.Marshal(p.Lint)
	if err != nil {
		return fmt.Errorf("encode lint report: %w", err)
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO content_packs (id, tenant_id, name, version, kind, digest, tier, status, source,
			source_ref, lint, signature, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		p.ID.String(), p.TenantID.String(), p.Name, p.Version, p.Kind, p.Digest, string(p.Tier),
		string(p.Status), string(p.Source), nullString(p.SourceRef), lint, p.Signature,
		nullIDPtr(p.CreatedBy), p.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return contentpack.ErrExists
		}
		return fmt.Errorf("create content pack: %w", err)
	}
	return nil
}

const contentPackSelect = `
	SELECT p.id, p.tenant_id, p.name, p.version, p.kind, p.digest, b.size_bytes, b.file_count,
		p.tier, p.status, p.source, p.source_ref, p.lint, p.signature, p.created_by, p.created_at,
		p.revoked_at, p.revoked_by, p.revoke_reason
	FROM content_packs p
	JOIN content_pack_blobs b ON b.tenant_id = p.tenant_id AND b.digest = p.digest`

func scanContentPack(row interface{ Scan(...any) error }) (*contentpack.Pack, error) {
	var (
		p                    contentpack.Pack
		id, tenantID         string
		tier, status, source string
		sourceRef, reason    sql.NullString
		createdBy, revokedBy sql.NullString
		revokedAt            sql.NullTime
		lint                 []byte
	)
	if err := row.Scan(&id, &tenantID, &p.Name, &p.Version, &p.Kind, &p.Digest, &p.SizeBytes, &p.FileCount,
		&tier, &status, &source, &sourceRef, &lint, &p.Signature, &createdBy, &p.CreatedAt,
		&revokedAt, &revokedBy, &reason); err != nil {
		return nil, err
	}
	p.ID, _ = shared.IDFromString(id)
	p.TenantID, _ = shared.IDFromString(tenantID)
	p.Tier, p.Status, p.Source = contentpack.Tier(tier), contentpack.Status(status), contentpack.Source(source)
	p.SourceRef, p.RevokeReason = sourceRef.String, reason.String
	if err := json.Unmarshal(lint, &p.Lint); err != nil {
		return nil, fmt.Errorf("decode lint report: %w", err)
	}
	if createdBy.Valid {
		if cid, err := shared.IDFromString(createdBy.String); err == nil {
			p.CreatedBy = &cid
		}
	}
	if revokedBy.Valid {
		if rid, err := shared.IDFromString(revokedBy.String); err == nil {
			p.RevokedBy = &rid
		}
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		p.RevokedAt = &t
	}
	return &p, nil
}

// GetByID returns a pack of the tenant.
func (r *ContentPackRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*contentpack.Pack, error) {
	p, err := scanContentPack(r.db.QueryRowContext(ctx, contentPackSelect+` WHERE p.tenant_id = $1 AND p.id = $2`,
		tenantID.String(), id.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, contentpack.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get content pack: %w", err)
	}
	return p, nil
}

// List returns a page of the tenant's packs, newest first, and the total.
func (r *ContentPackRepository) List(ctx context.Context, tenantID shared.ID, f contentpack.Filter, limit, offset int) ([]*contentpack.Pack, int, error) {
	where := ` WHERE p.tenant_id = $1
		AND ($2::text = '' OR p.kind = $2)
		AND ($3::text = '' OR p.name = $3)
		AND ($4::text = '' OR p.status = $4)
		AND (NOT $5::boolean OR p.source <> 'git' OR EXISTS (
			SELECT 1 FROM content_source_snapshots s
			JOIN content_sources c ON c.id = s.source_id AND c.tenant_id = s.tenant_id
			WHERE s.tenant_id = p.tenant_id AND s.content_pack_id = p.id
			  AND c.current_snapshot_id = s.id))`
	args := []any{tenantID.String(), f.Kind, f.Name, string(f.Status), f.Deliverable}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM content_packs p`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count content packs: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, contentPackSelect+where+` ORDER BY p.created_at DESC, p.id DESC LIMIT $6 OFFSET $7`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list content packs: %w", err)
	}
	defer rows.Close()
	out := []*contentpack.Pack{} // limit is bounded by the service; not used as a capacity
	for rows.Next() {
		p, err := scanContentPack(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("list content packs: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list content packs: %w", err)
	}
	return out, total, nil
}

// Revoke revokes an active pack of the tenant.
func (r *ContentPackRepository) Revoke(ctx context.Context, tenantID, id shared.ID, by *shared.ID, reason string, at time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE content_packs SET status = 'revoked', revoked_at = $3, revoked_by = $4, revoke_reason = $5
		WHERE tenant_id = $1 AND id = $2 AND status = 'active'`,
		tenantID.String(), id.String(), at, nullIDPtr(by), nullString(reason))
	if err != nil {
		return fmt.Errorf("revoke content pack: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := r.GetByID(ctx, tenantID, id); err != nil {
		return err
	}
	return contentpack.ErrNotActive
}

// Usage is the tenant's pack count and stored bytes.
func (r *ContentPackRepository) Usage(ctx context.Context, tenantID shared.ID) (int, int64, error) {
	var (
		packs int
		bytes int64
	)
	if err := r.db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM content_packs WHERE tenant_id = $1 AND source <> 'git'),
		       (SELECT COALESCE(sum(size_bytes), 0) FROM content_pack_blobs WHERE tenant_id = $1)`,
		tenantID.String()).Scan(&packs, &bytes); err != nil {
		return 0, 0, fmt.Errorf("content pack usage: %w", err)
	}
	return packs, bytes, nil
}

// DeleteSourcePack deletes a snapshot pack no snapshot references, and its
// blob when no other pack of the tenant uses the digest.
func (r *ContentPackRepository) DeleteSourcePack(ctx context.Context, tenantID, id shared.ID) (string, error) {
	var key string
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var digest string
		err := tx.QueryRowContext(ctx, `
			DELETE FROM content_packs p
			WHERE p.tenant_id = $1 AND p.id = $2 AND p.source = 'git'
			  AND NOT EXISTS (SELECT 1 FROM content_source_snapshots s WHERE s.tenant_id = p.tenant_id AND s.content_pack_id = p.id)
			RETURNING p.digest`, tenantID.String(), id.String()).Scan(&digest)
		if errors.Is(err, sql.ErrNoRows) {
			return contentpack.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("delete content pack: %w", err)
		}
		err = tx.QueryRowContext(ctx, `
			DELETE FROM content_pack_blobs b
			WHERE b.tenant_id = $1 AND b.digest = $2
			  AND NOT EXISTS (SELECT 1 FROM content_packs p WHERE p.tenant_id = b.tenant_id AND p.digest = b.digest)
			RETURNING b.storage_key`, tenantID.String(), digest).Scan(&key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("delete content pack blob: %w", err)
		}
		return nil
	})
	return key, err
}
