package postgres

// Scope snapshots per scan run (RFC-065 §9): one stored body per distinct
// hash and tenant, and one link per run. Tenant-composite keys keep a run's
// link inside its tenant.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrScopeSnapshotNotFound: the run has no snapshot (or is not the tenant's).
var ErrScopeSnapshotNotFound = fmt.Errorf("%w: scope snapshot not found", shared.ErrNotFound)

// ScopeSnapshotRepository stores scope snapshots.
type ScopeSnapshotRepository struct{ db *DB }

// NewScopeSnapshotRepository creates the repository.
func NewScopeSnapshotRepository(db *DB) *ScopeSnapshotRepository {
	return &ScopeSnapshotRepository{db: db}
}

// Record stores the body once per (tenant, hash), links the run to it and
// stores the run's decisions: all or nothing.
func (r *ScopeSnapshotRepository) Record(ctx context.Context, tenantID, runID shared.ID, sha256 string, body, decisions []byte, takenAt time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO scope_snapshots (tenant_id, sha256, body) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, sha256) DO NOTHING`, tenantID.String(), sha256, body); err != nil {
		return fmt.Errorf("store scope snapshot: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO scan_run_scope_snapshots (tenant_id, run_id, sha256, taken_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (run_id) DO NOTHING`, tenantID.String(), runID.String(), sha256, takenAt); err != nil {
		return fmt.Errorf("link scope snapshot: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO scan_run_scope_decisions (tenant_id, run_id, body, recorded_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (run_id) DO NOTHING`, tenantID.String(), runID.String(), decisions, takenAt); err != nil {
		return fmt.Errorf("store scope decisions: %w", err)
	}
	return tx.Commit()
}

// RunSnapshot is a run's snapshot.
type RunSnapshot struct {
	SHA256  string
	TakenAt time.Time
	Body    []byte
}

// GetForRun returns the snapshot of one run of the tenant.
func (r *ScopeSnapshotRepository) GetForRun(ctx context.Context, tenantID, runID shared.ID) (*RunSnapshot, error) {
	var out RunSnapshot
	err := r.db.QueryRowContext(ctx, `
		SELECT l.sha256, l.taken_at, s.body
		FROM scan_run_scope_snapshots l
		JOIN scope_snapshots s ON s.tenant_id = l.tenant_id AND s.sha256 = l.sha256
		WHERE l.tenant_id = $1 AND l.run_id = $2`, tenantID.String(), runID.String()).Scan(&out.SHA256, &out.TakenAt, &out.Body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrScopeSnapshotNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read scope snapshot: %w", err)
	}
	return &out, nil
}

// RunDecisionsRecord is the stored decisions of a run.
type RunDecisionsRecord struct {
	RecordedAt time.Time
	Body       []byte
}

// ErrScopeDecisionsNotFound: the run has no decisions record (or is not the
// tenant's).
var ErrScopeDecisionsNotFound = fmt.Errorf("%w: scope decisions not found", shared.ErrNotFound)

// DecisionsForRun returns the decisions of one run of the tenant.
func (r *ScopeSnapshotRepository) DecisionsForRun(ctx context.Context, tenantID, runID shared.ID) (*RunDecisionsRecord, error) {
	var out RunDecisionsRecord
	err := r.db.QueryRowContext(ctx, `
		SELECT recorded_at, body FROM scan_run_scope_decisions
		WHERE tenant_id = $1 AND run_id = $2`, tenantID.String(), runID.String()).Scan(&out.RecordedAt, &out.Body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrScopeDecisionsNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read scope decisions: %w", err)
	}
	return &out, nil
}

// AssetNameVisibility answers, for each of names (lower case) that names an
// asset of the tenant, whether scope may see one such asset. A name of no
// asset is absent from the answer.
func (r *ScopeSnapshotRepository) AssetNameVisibility(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, names []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(names) == 0 || scope == nil {
		return out, nil
	}
	cond, args := dataScopeCondAt("a.id", scope, 3)
	rows, err := r.db.QueryContext(ctx, `
		SELECT lower(a.name), bool_or(`+cond+`) FROM assets a
		WHERE a.tenant_id = $1 AND lower(a.name) = ANY($2)
		GROUP BY 1`, append([]any{tenantID.String(), pq.Array(names)}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("read asset name visibility: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var visible bool
		if err := rows.Scan(&name, &visible); err != nil {
			return nil, err
		}
		out[name] = visible
	}
	return out, rows.Err()
}
