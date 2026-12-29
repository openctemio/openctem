package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/threat"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// KEVEscalator marks the findings whose CVEs are in the CISA KEV catalog.
type KEVEscalator struct {
	db *DB
}

// NewKEVEscalator creates a new KEVEscalator.
func NewKEVEscalator(db *DB) *KEVEscalator {
	return &KEVEscalator{db: db}
}

// kevMarkBatch and kevMarkTimeout bound one write of the job: an import that
// meets the same findings waits for a few hundred rows, not for the whole run.
const (
	kevMarkBatch   = 500
	kevMarkTimeout = time.Minute
)

// kevMark is one of the two things the job writes. where selects the findings
// (alias f) that still need it; it is checked again under the row lock.
type kevMark struct{ name, where, set string }

var (
	// is_in_kev is a fact about the CVE, so every open finding gets it,
	// whatever its severity. A closed one (accepted, duplicate, ...) stays as
	// the person who decided it left it.
	kevFlag = kevMark{
		name: "flag",
		where: `f.is_in_kev = false AND f.cve_id <> '' AND ` + vulnerability.OpenStatusSQL("f.status") + `
			AND f.cve_id IN (SELECT cve_id FROM kev_catalog)`,
		set: `is_in_kev = true, updated_at = NOW()`,
	}
	// A CVE CISA removed (the sync prunes kev_catalog). On every status: a
	// resolved finding must not keep claiming a fact that stopped being true.
	kevUnflag = kevMark{
		name:  "unflag",
		where: `f.is_in_kev = true AND (f.cve_id IS NULL OR f.cve_id NOT IN (SELECT cve_id FROM kev_catalog))`,
		set:   `is_in_kev = false, kev_due_date = NULL, updated_at = NOW()`,
	}
)

// EscalateKEVFindings reconciles findings against the CISA KEV catalog, for
// every tenant: KEV is a global catalog, and a finding with a KEV CVE is
// marked whoever it belongs to. It sets is_in_kev on the open findings whose
// CVE is in KEV and clears it, with kev_due_date, on those whose CVE left.
//
// Severity is never rewritten: KEV membership is exploitation evidence, not
// technical severity. It feeds the priority classifier's exploitation floor
// (a KEV finding is at least P1), so an analyst's or a tool's severity stands
// and KEV is not counted twice. Severities an earlier version raised to
// critical stay as they are (forward only). The threat-intel refresh queues
// the affected assets for a priority recompute (EnqueueIntelChanges).
//
// It works tenant by tenant in small transactions (applyKEVMark). A tenant
// that fails keeps what its finished batches wrote and does not stop the others;
// the result is complete either way, and the error names the first failure.
func (r *KEVEscalator) EscalateKEVFindings(ctx context.Context) (threat.KEVEscalationResult, error) {
	result := threat.KEVEscalationResult{}
	tenants, err := r.tenantIDs(ctx)
	if err != nil {
		result.LeftUnmarked = threat.LeftUnmarkedUnknown
		return result, err
	}
	var failed []shared.ID
	var firstErr error
	for _, tenant := range tenants {
		// Independent of each other: one that fails does not hold up the other.
		flagged, err := r.applyKEVMark(ctx, tenant, kevFlag)
		unflagged, uerr := r.applyKEVMark(ctx, tenant, kevUnflag)
		if err == nil {
			err = uerr
		}
		result.Flagged += flagged
		result.Unflagged += unflagged
		if flagged+unflagged > 0 {
			result.Tenants = append(result.Tenants, tenant)
		}
		if err != nil {
			failed = append(failed, tenant)
			if firstErr == nil {
				firstErr = fmt.Errorf("tenant %s: %w", tenant, err)
			}
		}
		if ctx.Err() != nil {
			result.LeftUnmarked = threat.LeftUnmarkedUnknown
			return result, fmt.Errorf("reconcile known-exploited findings: %w", ctx.Err())
		}
	}
	if len(failed) == 0 {
		return result, nil
	}
	result.FailedTenants = len(failed)
	result.LeftUnmarked, err = r.countUnmarked(ctx, failed)
	if err != nil {
		result.LeftUnmarked = threat.LeftUnmarkedUnknown
	}
	return result, fmt.Errorf("reconcile known-exploited findings: %d tenants failed, the first: %w", len(failed), firstErr)
}

// applyKEVMark writes mark to the tenant's findings that need it and returns
// how many changed. The findings are read once, without a lock, and written in batches:
// each batch is its own transaction, locks its rows in the global order
// (finding_lock_order.go), waits for a busy row instead of leaving it out, and
// runs again when it loses a write conflict.
func (r *KEVEscalator) applyKEVMark(ctx context.Context, tenant shared.ID, mark kevMark) (int, error) {
	ids, err := r.pending(ctx, tenant, mark)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", mark.name, err)
	}
	//nolint:gosec // G202: fixed SQL from the two kevMark values above
	q := `WITH ` + findingLockCTE("findings f", "f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND "+mark.where) + `
		UPDATE findings SET ` + mark.set + `
		FROM locked WHERE findings.tenant_id = $1 AND findings.id = locked.locked_id`
	changed := 0
	for start := 0; start < len(ids); start += kevMarkBatch {
		batch := pq.Array(ids[start:min(start+kevMarkBatch, len(ids))])
		var n int64
		err := retryWriteConflict(ctx, func() error {
			res, err := execWithTimeout(ctx, r.db.DB, kevMarkTimeout, q, tenant.String(), batch)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return changed, fmt.Errorf("%s: %w", mark.name, err)
		}
		changed += int(n)
	}
	return changed, nil
}

// pending lists the tenant's findings that need mark, in the global lock order.
func (r *KEVEscalator) pending(ctx context.Context, tenant shared.ID, mark kevMark) ([]string, error) {
	var ids []string
	err := withStatementTimeout(ctx, r.db.DB, timeoutBatch, func(tx *sql.Tx) error {
		//nolint:gosec // G202: fixed SQL from the two kevMark values above
		rows, err := tx.QueryContext(ctx, `SELECT f.id::text FROM findings f
			WHERE f.tenant_id = $1 AND `+mark.where+` ORDER BY f.`+findingLockOrderSQL, tenant.String())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	return ids, nil
}

// countUnmarked counts the open findings of the tenants whose CVE is in KEV
// and that do not say so.
func (r *KEVEscalator) countUnmarked(ctx context.Context, tenants []shared.ID) (int, error) {
	ids := make([]string, 0, len(tenants))
	for _, t := range tenants {
		ids = append(ids, t.String())
	}
	var n int
	//nolint:gosec // G202: fixed SQL from kevFlag
	err := queryRowWithTimeout(ctx, r.db.DB, timeoutBatch, `SELECT COUNT(*) FROM findings f
		WHERE f.tenant_id = ANY($1::uuid[]) AND `+kevFlag.where, []any{pq.Array(ids)}, &n)
	return n, err
}

func (r *KEVEscalator) tenantIDs(ctx context.Context) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list tenants for the known-exploited reconcile: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
