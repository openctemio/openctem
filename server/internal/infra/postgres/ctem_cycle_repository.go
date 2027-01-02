package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/pkg/domain/attackerprofile"
	"github.com/openctemio/openctem/server/pkg/domain/ctemcycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CTEMCycleRepository stores CTEM cycles, their scope snapshots and their
// linked attacker profiles. Every statement filters on the caller's tenant:
// the child tables (ctem_cycle_scope_snapshots, ctem_cycle_attacker_profiles)
// have no tenant_id, so each statement on them joins ctem_cycles on it.
type CTEMCycleRepository struct {
	db *DB
}

// NewCTEMCycleRepository creates the repository.
func NewCTEMCycleRepository(db *DB) *CTEMCycleRepository {
	return &CTEMCycleRepository{db: db}
}

var _ ctemcycle.Repository = (*CTEMCycleRepository)(nil)

// ctemCycleColumns is the column list scanCTEMCycle reads.
const ctemCycleColumns = `id, name, status, start_date, end_date, charter,
	closed_by, closed_at, created_by, created_at, updated_at, charter_evaluation, description,
	(SELECT COUNT(DISTINCT s.asset_id) FROM ctem_cycle_scope_snapshots s WHERE s.cycle_id = ctem_cycles.id)`

// List returns one page of the tenant's cycles and the tenant's total.
func (r *CTEMCycleRepository) List(ctx context.Context, tenantID shared.ID, limit, offset int) ([]ctemcycle.Record, int64, error) {
	var total int64
	if err := r.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM ctem_cycles WHERE tenant_id = $1", tenantID.String(),
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count ctem cycles: %w", err)
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+ctemCycleColumns+`
		   FROM ctem_cycles
		  WHERE tenant_id = $1
		  ORDER BY created_at DESC, id DESC
		  LIMIT $2 OFFSET $3`,
		tenantID.String(), limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list ctem cycles: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	items := make([]ctemcycle.Record, 0, min(max(limit, 0), 100))
	for rows.Next() {
		c, err := scanCTEMCycle(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan ctem cycle: %w", err)
		}
		items = append(items, c)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("ctem cycle rows: %w", err)
	}
	return items, total, nil
}

// Get returns one of the tenant's cycles.
func (r *CTEMCycleRepository) Get(ctx context.Context, tenantID, id shared.ID) (ctemcycle.Record, error) {
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`SELECT `+ctemCycleColumns+` FROM ctem_cycles WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(),
	))
	return c, ctemCycleErr(err, "get ctem cycle")
}

// Exists reports whether the cycle exists in the tenant.
func (r *CTEMCycleRepository) Exists(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	var exists bool
	if err := r.db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM ctem_cycles WHERE tenant_id = $1 AND id = $2)",
		tenantID.String(), id.String(),
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("look up ctem cycle: %w", err)
	}
	return exists, nil
}

// Create stores a new cycle for the tenant.
func (r *CTEMCycleRepository) Create(ctx context.Context, tenantID, createdBy shared.ID, in ctemcycle.Input) (ctemcycle.Record, error) {
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`INSERT INTO ctem_cycles
		        (tenant_id, name, start_date, end_date, charter, created_by, description)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), in.Name, cycleDateArg(in.StartDate), cycleDateArg(in.EndDate),
		in.Charter, createdBy.String(), in.Description,
	))
	if err != nil {
		return c, fmt.Errorf("create ctem cycle: %w", err)
	}
	return c, nil
}

// Update rewrites one of the tenant's cycles while it is in planning.
func (r *CTEMCycleRepository) Update(ctx context.Context, tenantID, id shared.ID, in ctemcycle.UpdateInput) (ctemcycle.Record, error) {
	var description any
	if in.Description != nil {
		description = *in.Description
	}
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`UPDATE ctem_cycles
		    SET name = $3, start_date = $4, end_date = $5, charter = $6,
		        description = COALESCE($7, description), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'planning'
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), id.String(), in.Name, cycleDateArg(in.StartDate), cycleDateArg(in.EndDate),
		in.Charter, description,
	))
	return c, ctemCycleErr(err, "update ctem cycle")
}

// Activate moves a planning cycle to active and snapshots its scope in one
// transaction: a cycle is never active without its snapshot.
func (r *CTEMCycleRepository) Activate(
	ctx context.Context, tenantID, id shared.ID, services func(charter map[string]any) []string,
) (ctemcycle.Record, int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ctemcycle.Record{}, 0, fmt.Errorf("activate ctem cycle: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// activated_at is stamped on the first activation only, so per-cycle
	// metrics have a true window start [activated_at, closed_at].
	c, err := scanCTEMCycle(tx.QueryRowContext(ctx,
		`UPDATE ctem_cycles
		    SET status = 'active', activated_at = COALESCE(activated_at, NOW()), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'planning'
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), id.String(),
	))
	if err != nil {
		return c, 0, ctemCycleErr(err, "activate ctem cycle")
	}

	var inScope []string
	if services != nil {
		inScope = services(c.Charter)
	}
	var result sql.Result
	if len(inScope) > 0 {
		// Targeted scope: only assets linked to the named business services,
		// each once; scope_target_id is the service that selected the asset.
		result, err = tx.ExecContext(ctx, `
			INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id, scope_target_id)
			SELECT DISTINCT ON (bsa.asset_id) c.id, bsa.asset_id, bsa.service_id
			  FROM ctem_cycles c
			  JOIN business_service_assets bsa ON bsa.service_id = ANY($3::uuid[])
			  JOIN business_services bs ON bs.id = bsa.service_id AND bs.tenant_id = $2
			  JOIN assets a ON a.id = bsa.asset_id AND a.tenant_id = $2
			 WHERE c.id = $1 AND c.tenant_id = $2
			   AND a.deleted_at IS NULL AND a.status <> 'archived'
			 ORDER BY bsa.asset_id, bsa.service_id
			ON CONFLICT DO NOTHING`,
			id.String(), tenantID.String(), pq.Array(inScope))
	} else {
		// No scope filter declared: freeze every asset.
		result, err = tx.ExecContext(ctx, `
			INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id)
			SELECT c.id, a.id
			  FROM ctem_cycles c
			  JOIN assets a ON a.tenant_id = c.tenant_id AND a.deleted_at IS NULL AND a.status <> 'archived'
			 WHERE c.id = $1 AND c.tenant_id = $2
			ON CONFLICT DO NOTHING`,
			id.String(), tenantID.String())
	}
	if err != nil {
		return c, 0, errors.Join(ctemcycle.ErrScopeSnapshot, err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return c, 0, errors.Join(ctemcycle.ErrScopeSnapshot, err)
	}
	// An empty snapshot would leave a cycle that measures nothing: refuse, and
	// the rollback leaves it in planning.
	if n == 0 {
		if len(inScope) > 0 {
			return ctemcycle.Record{}, 0, ctemcycle.ErrNoServiceAssets
		}
		return ctemcycle.Record{}, 0, ctemcycle.ErrNoAssets
	}
	c.ScopeAssets = n
	if err := tx.Commit(); err != nil {
		return c, 0, errors.Join(ctemcycle.ErrScopeSnapshot, err)
	}
	return c, n, nil
}

// Transition moves one of the tenant's cycles from one status to another.
func (r *CTEMCycleRepository) Transition(ctx context.Context, tenantID, id shared.ID, from, to string) (ctemcycle.Record, error) {
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`UPDATE ctem_cycles
		    SET status = $4, updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = $3
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), id.String(), from, to,
	))
	return c, ctemCycleErr(err, "transition ctem cycle")
}

// ReviewWindow returns the dates of one of the tenant's cycles in review.
func (r *CTEMCycleRepository) ReviewWindow(ctx context.Context, tenantID, id shared.ID) (string, string, error) {
	var start, end sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT start_date, end_date FROM ctem_cycles
		  WHERE tenant_id = $1 AND id = $2 AND status = 'review'`,
		tenantID.String(), id.String(),
	).Scan(&start, &end)
	if err != nil {
		return "", "", ctemCycleErr(err, "load ctem cycle window")
	}
	return start.String, end.String, nil
}

// Close closes one of the tenant's cycles in review.
func (r *CTEMCycleRepository) Close(ctx context.Context, tenantID, id shared.ID, closedBy *shared.ID) (ctemcycle.Record, error) {
	var by any
	if closedBy != nil {
		by = closedBy.String()
	}
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`UPDATE ctem_cycles
		    SET status = 'closed', closed_by = $3, closed_at = NOW(), updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status = 'review'
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), id.String(), by,
	))
	return c, ctemCycleErr(err, "close ctem cycle")
}

// SetScopeRefinementNotes writes the notes under the charter's
// scope_refinement_notes key, leaving the rest of the charter untouched.
func (r *CTEMCycleRepository) SetScopeRefinementNotes(ctx context.Context, tenantID, id shared.ID, notes string) (ctemcycle.Record, error) {
	c, err := scanCTEMCycle(r.db.QueryRowContext(ctx,
		`UPDATE ctem_cycles
		    SET charter = jsonb_set(CASE WHEN jsonb_typeof(charter) = 'object' THEN charter ELSE '{}'::jsonb END,
		                            '{scope_refinement_notes}', to_jsonb($3::text), true),
		        updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND status IN ('review', 'closed')
		 RETURNING `+ctemCycleColumns,
		tenantID.String(), id.String(), notes,
	))
	return c, ctemCycleErr(err, "set ctem cycle scope refinement notes")
}

// MetricsState returns the cycle's status and whether it has success
// criteria that were never evaluated (a cycle closed before charter
// evaluation existed).
func (r *CTEMCycleRepository) MetricsState(ctx context.Context, tenantID, id shared.ID) (string, bool, error) {
	var status string
	var needsEvaluation bool
	err := r.db.QueryRowContext(ctx,
		`SELECT status,
		        COALESCE(charter_evaluation IS NULL
		                 AND jsonb_typeof(charter->'success_criteria') = 'array'
		                 AND jsonb_array_length(charter->'success_criteria') > 0, FALSE)
		   FROM ctem_cycles WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(),
	).Scan(&status, &needsEvaluation)
	if err != nil {
		return "", false, ctemCycleErr(err, "load ctem cycle status")
	}
	return status, needsEvaluation, nil
}

// ListScope returns the cycle's scope snapshot. Assets are LEFT JOINed: a
// snapshot row outlives a deleted asset (no FK), and then the name, type and
// criticality come back empty.
func (r *CTEMCycleRepository) ListScope(ctx context.Context, tenantID, id shared.ID) ([]ctemcycle.ScopeEntry, error) {
	rows, err := r.db.QueryContext(ctx,
		// One entry per asset: snapshots taken before an asset was counted
		// once may hold it once per service.
		`SELECT s.id, s.asset_id, s.scope_target_id, s.included_at,
		        COALESCE(a.name, ''), COALESCE(a.asset_type, ''), COALESCE(a.criticality, '')
		   FROM (SELECT DISTINCT ON (asset_id) id, cycle_id, asset_id, scope_target_id, included_at
		           FROM ctem_cycle_scope_snapshots
		          WHERE cycle_id = $1
		          ORDER BY asset_id, included_at, id) s
		   JOIN ctem_cycles c ON c.id = s.cycle_id AND c.tenant_id = $2
		   LEFT JOIN assets a ON a.id = s.asset_id AND a.tenant_id = $2
		  ORDER BY s.included_at, s.id`,
		id.String(), tenantID.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("list ctem cycle scope: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	items := make([]ctemcycle.ScopeEntry, 0)
	for rows.Next() {
		var s ctemcycle.ScopeEntry
		var scopeTargetID sql.NullString
		if err := rows.Scan(&s.ID, &s.AssetID, &scopeTargetID, &s.IncludedAt,
			&s.AssetName, &s.AssetType, &s.AssetCriticality); err != nil {
			return nil, fmt.Errorf("scan ctem cycle scope: %w", err)
		}
		s.ScopeTargetID = scopeTargetID.String
		items = append(items, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ctem cycle scope rows: %w", err)
	}
	return items, nil
}

// LinkProfiles links the tenant's profiles among profileIDs to the tenant's
// cycle, all in one statement.
func (r *CTEMCycleRepository) LinkProfiles(ctx context.Context, tenantID, id shared.ID, profileIDs []shared.ID) error {
	if len(profileIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(profileIDs))
	for _, p := range profileIDs {
		ids = append(ids, p.String())
	}
	if _, err := r.db.ExecContext(ctx,
		`INSERT INTO ctem_cycle_attacker_profiles (cycle_id, profile_id)
		 SELECT c.id, p.id
		   FROM ctem_cycles c
		   JOIN attacker_profiles p ON p.tenant_id = c.tenant_id AND p.id = ANY($2::uuid[])
		  WHERE c.id = $1 AND c.tenant_id = $3
		 ON CONFLICT DO NOTHING`,
		id.String(), pq.Array(ids), tenantID.String(),
	); err != nil {
		return fmt.Errorf("link ctem cycle profiles: %w", err)
	}
	return nil
}

// ListProfiles returns the tenant's profiles linked to the tenant's cycle.
func (r *CTEMCycleRepository) ListProfiles(ctx context.Context, tenantID, id shared.ID) ([]attackerprofile.Record, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT ap.id, ap.name, ap.profile_type, ap.description, ap.capabilities, ap.assumptions,
		        ap.is_default, ap.created_by, ap.created_at, ap.updated_at
		   FROM ctem_cycle_attacker_profiles cap
		   JOIN ctem_cycles c ON c.id = cap.cycle_id AND c.tenant_id = $2
		   JOIN attacker_profiles ap ON ap.id = cap.profile_id AND ap.tenant_id = $2
		  WHERE cap.cycle_id = $1
		  ORDER BY ap.is_default DESC, ap.name`,
		id.String(), tenantID.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("list ctem cycle profiles: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	items := make([]attackerprofile.Record, 0)
	for rows.Next() {
		p, err := ScanAttackerProfile(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ctem cycle profile: %w", err)
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ctem cycle profile rows: %w", err)
	}
	return items, nil
}

// UnlinkProfile removes a profile from the tenant's cycle. The link table
// has no tenant_id, so the delete reaches the row only through a cycle of
// the caller's tenant.
func (r *CTEMCycleRepository) UnlinkProfile(ctx context.Context, tenantID, id, profileID shared.ID) error {
	if _, err := r.db.ExecContext(ctx,
		`DELETE FROM ctem_cycle_attacker_profiles cap
		  USING ctem_cycles c
		  WHERE cap.cycle_id = c.id AND c.tenant_id = $3
		    AND cap.cycle_id = $1 AND cap.profile_id = $2`,
		id.String(), profileID.String(), tenantID.String(),
	); err != nil {
		return fmt.Errorf("unlink ctem cycle profile: %w", err)
	}
	return nil
}

// ValidationCoverage is the tenant's validation coverage over a cycle
// window (ValidationCoverageByPriority over the whole organization).
func (r *CTEMCycleRepository) ValidationCoverage(ctx context.Context, tenantID shared.ID, startDate, endDate string) (validation.ValidationCoverage, error) {
	return ValidationCoverageByPriority(ctx, r.db, tenantID.String(), startDate, endDate, nil)
}

// ctemCycleErr maps a missing row to shared.ErrNotFound and wraps any other
// error with what was being done.
func ctemCycleErr(err error, what string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return shared.ErrNotFound
	default:
		return fmt.Errorf("%s: %w", what, err)
	}
}

// scanCTEMCycle scans the ctemCycleColumns list.
func scanCTEMCycle(scanner interface{ Scan(dest ...any) error }) (ctemcycle.Record, error) {
	var c ctemcycle.Record
	var startDate, endDate, closedBy sql.NullString
	var closedAt sql.NullTime
	var charter, evaluation []byte
	if err := scanner.Scan(
		&c.ID, &c.Name, &c.Status, &startDate, &endDate, &charter,
		&closedBy, &closedAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
		&evaluation, &c.Description, &c.ScopeAssets,
	); err != nil {
		return c, err
	}
	if len(evaluation) > 0 {
		var ev ctemcycle.CharterEvaluation
		if err := json.Unmarshal(evaluation, &ev); err == nil {
			c.CharterEvaluation = &ev
		} else {
			c.EvaluationUndecodable = true
		}
	}
	c.StartDate = startDate.String
	c.EndDate = endDate.String
	c.ClosedBy = closedBy.String
	if closedAt.Valid {
		t := closedAt.Time
		c.ClosedAt = &t
	}
	if charter != nil {
		_ = json.Unmarshal(charter, &c.Charter)
	}
	if c.Charter == nil {
		c.Charter = map[string]any{}
	}
	c.Charter = ctemcycle.ReadableCharter(c.Charter)
	return c, nil
}

// cycleDateArg stores an empty date as NULL.
func cycleDateArg(s string) any {
	if s == "" {
		return nil
	}
	return s
}
