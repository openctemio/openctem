package postgres

// Continuous retest persistence (RFC-039, docs/rfcs/RFC-039-continuous-retest.md):
// finding_retests (one row per attempt), finding_retest_cursors (the
// auto-retest scheduler's per-tenant tick) and the settle transaction that
// completes a retest, moves its finding and writes the activity entry at once.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/audit"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding's retest history is listed 20 at a time by default, 100 at most.
const (
	listFindingRetestsDefault = 20
	listFindingRetestsMax     = 100
)

// FindingRetestRepository stores retests.
type FindingRetestRepository struct {
	db *DB
}

// NewFindingRetestRepository creates the repository.
func NewFindingRetestRepository(db *DB) *FindingRetestRepository {
	return &FindingRetestRepository{db: db}
}

const findingRetestColumns = `id, tenant_id, finding_id, asset_id, trigger, requested_by, status, outcome, reason,
	reason_code, sensor_id, prior_status, result_status, template_id, target, check_command_id, reach_command_id,
	deadline_at, created_at, completed_at, run_id, retest_check_id, check_digest, check_path, method`

// Create inserts a pending retest. A second pending retest of the same finding
// violates ux_finding_retests_one_pending and returns retest.ErrInFlight.
func (r *FindingRetestRepository) Create(ctx context.Context, rt *retest.Retest) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO finding_retests (id, tenant_id, finding_id, asset_id, trigger, requested_by, status,
			prior_status, template_id, target, deadline_at, created_at, retest_check_id, check_digest, check_path, method)
		VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		rt.ID.String(), rt.TenantID.String(), rt.FindingID.String(), nullIDValue(rt.AssetID),
		string(rt.Trigger), nullIDPtr(rt.RequestedBy), string(rt.PriorStatus),
		rt.TemplateID, rt.Target, rt.DeadlineAt, rt.CreatedAt,
		nullID(rt.CheckID), nullString(rt.CheckDigest), nullString(rt.CheckPath), nullString(rt.Method))
	if err != nil {
		if isUniqueViolation(err) {
			return retest.ErrInFlight
		}
		return fmt.Errorf("create finding retest: %w", err)
	}
	return nil
}

// SetCommands records the two commands a pending retest dispatched.
func (r *FindingRetestRepository) SetCommands(ctx context.Context, tenantID, id shared.ID, check, reach *shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE finding_retests SET check_command_id = $3, reach_command_id = $4
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`,
		tenantID.String(), id.String(), nullIDPtr(check), nullIDPtr(reach))
	if err != nil {
		return fmt.Errorf("set retest commands: %w", err)
	}
	return nil
}

// SetRun records the scan run that holds a pending retest's commands. The
// run must belong to the same tenant (composite foreign key).
func (r *FindingRetestRepository) SetRun(ctx context.Context, tenantID, id, runID shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE finding_retests SET run_id = $3
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`,
		tenantID.String(), id.String(), runID.String())
	if err != nil {
		return fmt.Errorf("set retest run: %w", err)
	}
	return nil
}

// GetByID returns one retest of the tenant.
func (r *FindingRetestRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*retest.Retest, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+findingRetestColumns+` FROM finding_retests WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String())
	rt, err := scanRetest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: retest not found", shared.ErrNotFound)
	}
	return rt, err
}

// FindPendingByCommand returns the pending retest one of whose commands is
// commandID, or nil when there is none (already settled, or not a retest).
func (r *FindingRetestRepository) FindPendingByCommand(ctx context.Context, tenantID, commandID shared.ID) (*retest.Retest, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+findingRetestColumns+` FROM finding_retests
		WHERE tenant_id = $1 AND status = 'pending' AND (check_command_id = $2 OR reach_command_id = $2)
		LIMIT 1`, tenantID.String(), commandID.String())
	rt, err := scanRetest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rt, err
}

// ListByFinding returns a finding's retests, newest first.
func (r *FindingRetestRepository) ListByFinding(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]*retest.Retest, error) {
	if limit <= 0 || limit > listFindingRetestsMax {
		limit = listFindingRetestsDefault
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+findingRetestColumns+` FROM finding_retests
		WHERE tenant_id = $1 AND finding_id = $2 ORDER BY created_at DESC LIMIT $3`,
		tenantID.String(), findingID.String(), limit)
	if err != nil {
		return nil, fmt.Errorf("list finding retests: %w", err)
	}
	defer rows.Close()
	// Not pre-sized from limit: the caller's value comes from a query
	// parameter (clamped above, but the allocation must not depend on it).
	out := make([]*retest.Retest, 0, listFindingRetestsDefault)
	for rows.Next() {
		rt, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
	}
	return out, rows.Err()
}

// ListByIDs returns the tenant's retests among ids, in no order.
func (r *FindingRetestRepository) ListByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*retest.Retest, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	want := make([]string, 0, len(ids))
	for _, id := range ids {
		want = append(want, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+findingRetestColumns+` FROM finding_retests
		WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, tenantID.String(), pq.Array(want))
	if err != nil {
		return nil, fmt.Errorf("list retests: %w", err)
	}
	defer rows.Close()
	var out []*retest.Retest
	for rows.Next() {
		rt, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
	}
	return out, rows.Err()
}

// A plain re-check (a "validate" command about a finding) counts against the
// same cooldown and in-flight limits as a retest. A retest's own commands and
// an attack simulation's are not plain re-checks.
const plainCheck = `c.type = 'validate' AND COALESCE(c.payload->>'finding_id', '') <> ''
	AND COALESCE(c.payload->>'retest_id', '') = '' AND COALESCE(c.payload->>'simulation_run_id', '') = ''`

// plainCheckRunning narrows plainCheck to the ones still in flight. A command
// older than a retest's deadline (30 minutes) no longer holds a slot.
const plainCheckRunning = plainCheck + ` AND c.status IN ('pending', 'acknowledged', 'running')
	AND c.created_at > NOW() - INTERVAL '30 minutes'`

// LastRequestedAt is when the finding was last checked (retest or plain
// re-check), or nil.
func (r *FindingRetestRepository) LastRequestedAt(ctx context.Context, tenantID, findingID shared.ID) (*time.Time, error) {
	var at sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT GREATEST(
			(SELECT MAX(created_at) FROM finding_retests WHERE tenant_id = $1 AND finding_id = $2),
			(SELECT MAX(c.created_at) FROM commands c WHERE c.tenant_id = $1 AND `+plainCheck+`
				AND c.payload->>'finding_id' = $3 AND c.created_at > NOW() - INTERVAL '7 days'))`,
		tenantID.String(), findingID.String(), findingID.String()).Scan(&at)
	if err != nil {
		return nil, fmt.Errorf("last retest: %w", err)
	}
	if !at.Valid {
		return nil, nil
	}
	return &at.Time, nil
}

// CountPendingPlain counts the tenant's plain re-checks in flight.
func (r *FindingRetestRepository) CountPendingPlain(ctx context.Context, tenantID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM commands c WHERE c.tenant_id = $1 AND `+plainCheckRunning,
		tenantID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count pending re-checks: %w", err)
	}
	return n, nil
}

// CountPending counts the tenant's pending retests of one trigger.
func (r *FindingRetestRepository) CountPending(ctx context.Context, tenantID shared.ID, trigger retest.Trigger) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_retests WHERE tenant_id = $1 AND trigger = $2 AND status = 'pending'`,
		tenantID.String(), string(trigger)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count pending retests: %w", err)
	}
	return n, nil
}

// CountPendingForAsset counts checks in flight against one asset: pending
// retests of every trigger and plain re-checks.
func (r *FindingRetestRepository) CountPendingForAsset(ctx context.Context, tenantID, assetID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM finding_retests WHERE tenant_id = $1 AND asset_id = $2 AND status = 'pending')
			+ (SELECT COUNT(*) FROM commands c WHERE c.tenant_id = $1 AND `+plainCheckRunning+`
				AND c.payload->'target'->>'asset_id' = $3)`,
		tenantID.String(), assetID.String(), assetID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count pending asset retests: %w", err)
	}
	return n, nil
}

// CountCreatedSince counts the tenant's retests of one trigger requested since t.
func (r *FindingRetestRepository) CountCreatedSince(ctx context.Context, tenantID shared.ID, trigger retest.Trigger, since time.Time) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_retests WHERE tenant_id = $1 AND trigger = $2 AND created_at >= $3`,
		tenantID.String(), string(trigger), since).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count retests: %w", err)
	}
	return n, nil
}

// ListSettleCandidates returns pending retests, across tenants, that the sweep
// should settle now: their deadline passed, or every command they dispatched
// reached a terminal state (or none was recorded — the dispatch failed).
func (r *FindingRetestRepository) ListSettleCandidates(ctx context.Context, now time.Time, limit int) ([]*retest.Retest, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+prefixColumns("fr", findingRetestColumns)+`
		FROM finding_retests fr
		LEFT JOIN commands cc ON cc.id = fr.check_command_id
		LEFT JOIN commands rc ON rc.id = fr.reach_command_id
		WHERE fr.status = 'pending'
			AND (
				fr.deadline_at <= $1
				OR (
					(fr.check_command_id IS NULL OR cc.status IS NULL OR cc.status IN ('completed', 'failed', 'canceled', 'expired'))
					AND (fr.reach_command_id IS NULL OR rc.status IS NULL OR rc.status IN ('completed', 'failed', 'canceled', 'expired'))
					AND fr.created_at <= $1 - INTERVAL '1 minute'
					-- A version re-check waits for its fingerprint run.
					AND NOT (fr.method = 'version' AND EXISTS (
						SELECT 1 FROM scan_runs sr WHERE sr.id = fr.run_id AND sr.tenant_id = fr.tenant_id
							AND sr.status IN ('pending', 'running')))
				)
			)
		ORDER BY fr.deadline_at
		LIMIT $2`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("list retests to settle: %w", err)
	}
	defer rows.Close()
	out := make([]*retest.Retest, 0)
	for rows.Next() {
		rt, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
	}
	return out, rows.Err()
}

// Settle completes a pending retest in one transaction: it locks the retest row
// (a concurrent settle waits, then sees it completed and does nothing), locks
// the finding row and reads its current status, moves the finding when the
// decision says so, completes the retest and writes the retest_completed
// activity with actor "system: retest". Nothing is half-applied.
func (r *FindingRetestRepository) Settle(ctx context.Context, in retest.SettleInput) (retest.SettleResult, error) {
	var res retest.SettleResult
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM finding_retests WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			in.TenantID.String(), in.RetestID.String()).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && status != string(retest.StatusPending)) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock retest: %w", err)
		}

		var current, severity, priorityClass, toolName string
		var lastSeen sql.NullTime
		var kev, keptOpen bool
		err = tx.QueryRowContext(ctx, `SELECT status, GREATEST(last_seen_at, last_reopened_at), LOWER(severity::text),
				COALESCE(priority_class, ''), COALESCE(is_in_kev, false), `+keptOpenSQL("findings")+`, COALESCE(tool_name, '')
			FROM findings WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			in.TenantID.String(), in.FindingID.String()).Scan(&current, &lastSeen, &severity, &priorityClass, &kev, &keptOpen, &toolName)
		findingGone := errors.Is(err, sql.ErrNoRows)
		if err != nil && !findingGone {
			return fmt.Errorf("lock finding: %w", err)
		}
		res.PriorStatus = vulnerability.FindingStatus(current)
		res.ResultStatus = res.PriorStatus

		// A scan that sighted the finding after the check ran outranks the
		// check's no-match: the fix is not applied.
		if !findingGone && in.Outcome == retest.OutcomeConfirmedFixed && !in.CheckedAt.IsZero() &&
			lastSeen.Valid && lastSeen.Time.After(in.CheckedAt) {
			stale := retest.StaleFixVerdict()
			in.Outcome, in.ReasonCode, in.Reason = stale.Outcome, stale.Code, stale.Reason
			in.Decide = nil
			res.Stale = true
			if in.Activity != nil {
				act := make(map[string]any, len(in.Activity))
				for k, v := range in.Activity {
					act[k] = v
				}
				act["outcome"], act["reason_code"], act["reason"] = string(stale.Outcome), string(stale.Code), stale.Reason
				in.Activity = act
			}
		}

		// A conclusive outcome is the finding's validation verdict, whether or
		// not it moves the status; still vulnerable also means it is present.
		// A false positive's re-check is stamped too (never moved here): a
		// reproduced one is the proof the material-change controller acts on.
		if vo := retest.ValidationOutcome(in.Outcome); !findingGone && vo != "" && retest.CheckableStatus(res.PriorStatus) {
			if _, err := tx.ExecContext(ctx, `
				UPDATE findings SET validation_outcome = $3::text,
					observation_state = CASE WHEN $3::text = 'reproducible' THEN 'present' ELSE observation_state END
				WHERE tenant_id = $1 AND id = $2`,
				in.TenantID.String(), in.FindingID.String(), vo); err != nil {
				return fmt.Errorf("stamp retest validation: %w", err)
			}
		}

		// A confirmed fix speaks for the tool whose check ran: while another
		// tool still sees the finding it stays as it is.
		fixed := !findingGone && in.Outcome == retest.OutcomeConfirmedFixed && vulnerability.IsOpenStatus(res.PriorStatus)
		if fixed {
			if res.StillSeenBy, err = otherToolsSeeing(ctx, tx, in.TenantID, in.FindingID); err != nil {
				return err
			}
		}

		if !findingGone && in.Decide != nil && len(res.StillSeenBy) == 0 {
			d := in.Decide(res.PriorStatus)
			// A person's "Keep open" stands against a check nobody asked for.
			keep := keptOpen && in.Trigger.IsSystem() && !vulnerability.IsOpenStatus(d.Next)
			if d.Change && d.Next != res.PriorStatus && !keep {
				if err := moveFindingInTx(ctx, tx, in, res.PriorStatus, d.Next); err != nil {
					return err
				}
				tier := vulnerability.FindingRiskTier(vulnerability.Severity(severity), priorityClass, kev)
				if err := auditRetestMove(ctx, tx, in, res.PriorStatus, d.Next, severity, tier); err != nil {
					return err
				}
				res.Moved = true
				res.ResultStatus = d.Next
			}
		}

		if fixed && (len(res.StillSeenBy) > 0 || res.Moved) {
			if _, err := tx.ExecContext(ctx, markToolStoppedSQL, in.TenantID.String(), pq.Array([]string{in.FindingID.String()}), toolName); err != nil {
				return fmt.Errorf("mark the retested tool's records: %w", err)
			}
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE finding_retests
			SET status = 'completed', outcome = $3, reason = $4, result_status = $5, reason_code = $6, sensor_id = $7,
				completed_at = NOW()
			WHERE tenant_id = $1 AND id = $2`,
			in.TenantID.String(), in.RetestID.String(), string(in.Outcome), truncateReason(in.Reason),
			nullString(string(res.ResultStatus)), nullString(string(in.ReasonCode)), nullIDPtr(in.SensorID)); err != nil {
			return fmt.Errorf("complete retest: %w", err)
		}

		if !findingGone {
			changes := make(map[string]any)
			for k, v := range in.Activity {
				changes[k] = v
			}
			changes["old_status"] = string(res.PriorStatus)
			changes["new_status"] = string(res.ResultStatus)
			changes["moved"] = res.Moved
			if len(res.StillSeenBy) > 0 {
				changes["still_seen_by"] = res.StillSeenBy
			}
			if err := insertRetestActivity(ctx, tx, in.TenantID, in.FindingID, vulnerability.ActivityRetestCompleted, nil, changes, in.Source); err != nil {
				return err
			}
		}
		res.Applied = true
		return nil
	})
	return res, err
}

// Audit metadata keys of a status move.
const (
	auditKeyOldStatus = "old_status"
	auditKeyNewStatus = "new_status"
	auditKeyTrigger   = "trigger"
	auditKeySeverity  = "severity"
)

// retestAuditKeys are the retest activity fields copied onto its audit row.
var retestAuditKeys = map[string]bool{
	"retest_id": true, auditKeyTrigger: true, "method": true, "requested_by": true, "closure_decision": true, "regression": true,
}

// auditRetestMove writes the audit row of a retest's status change in the
// settle transaction: the same finding.status_changed action every other
// status change writes, so a move by the platform is accountable like a
// person's (the timeline goes with the finding; audit_logs stay). Closing a
// finding of the critical tier is high, any other move medium.
func auditRetestMove(ctx context.Context, tx *sql.Tx, in retest.SettleInput, prior, next vulnerability.FindingStatus,
	severity string, tier vulnerability.RiskTier) error {
	level := audit.SeverityMedium
	if !vulnerability.IsOpenStatus(next) && tier == vulnerability.RiskTierCritical {
		level = audit.SeverityHigh
	}
	meta := map[string]any{
		auditKeySeverity: severity, "actor": retest.ActorName, "outcome": string(in.Outcome),
		"actor_kind": string(vulnerability.ActorTypeSystem),
	}
	meta[auditKeyOldStatus], meta[auditKeyNewStatus] = string(prior), string(next)
	for k, v := range in.Activity {
		if retestAuditKeys[k] {
			meta[k] = v
		}
	}
	if next == vulnerability.FindingStatusResolved {
		meta["closure_reason"] = string(vulnerability.ClosureReasonFixed)
		meta["verification"] = string(vulnerability.VerificationRetest)
	}
	return insertDecisionAudit(ctx, tx, in.TenantID, in.FindingID, string(audit.ActionFindingStatusChanged), string(level),
		fmt.Sprintf("Finding status changed from %s to %s", prior, next), meta)
}

// moveFindingInTx writes the retest's status change on a locked finding row.
// A move the finding lifecycle does not allow is refused, and the whole
// settle rolls back.
func moveFindingInTx(ctx context.Context, tx *sql.Tx, in retest.SettleInput, prior, next vulnerability.FindingStatus) error {
	if err := vulnerability.CheckPlatformTransitions(next, prior); err != nil {
		return fmt.Errorf("move finding: %w", err)
	}
	var err error
	if next == vulnerability.FindingStatusResolved {
		_, err = tx.ExecContext(ctx, `
			UPDATE findings
			SET status = 'resolved', resolution = $3, closure_reason = 'fixed', verification = $4,
				resolved_at = NOW(), resolved_by = $5, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2`,
			in.TenantID.String(), in.FindingID.String(), retest.ResolutionNote(in.TemplateID),
			string(vulnerability.VerificationRetest), nullIDPtr(in.ResolvedBy))
	} else {
		_, err = tx.ExecContext(ctx, `
			UPDATE findings
			SET status = $3, resolution = NULL, closure_reason = NULL, verification = NULL,
				resolved_at = NULL, resolved_by = NULL, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2`,
			in.TenantID.String(), in.FindingID.String(), string(next))
	}
	if err != nil {
		return fmt.Errorf("move finding: %w", err)
	}
	return nil
}

// RecordRequested writes the retest_requested activity entry.
func (r *FindingRetestRepository) RecordRequested(ctx context.Context, rt *retest.Retest, source vulnerability.ActivitySource) error {
	changes := map[string]any{
		"retest_id":   rt.ID.String(),
		"trigger":     string(rt.Trigger),
		"template_id": rt.TemplateID,
		"target":      rt.Target,
		"status":      string(rt.PriorStatus),
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		return insertRetestActivity(ctx, tx, rt.TenantID, rt.FindingID, vulnerability.ActivityRetestRequested, rt.RequestedBy, changes, source)
	})
}

// insertRetestActivity appends a finding activity. A user-requested entry has
// that user as actor; otherwise the actor is the system, named "system: retest".
func insertRetestActivity(ctx context.Context, tx *sql.Tx, tenantID, findingID shared.ID, typ vulnerability.ActivityType,
	actor *shared.ID, changes map[string]any, source vulnerability.ActivitySource,
) error {
	raw, err := json.Marshal(changes)
	if err != nil {
		return fmt.Errorf("marshal retest activity: %w", err)
	}
	actorType, actorName := vulnerability.ActorTypeSystem, sql.NullString{String: retest.ActorName, Valid: true}
	if actor != nil {
		actorType, actorName = vulnerability.ActorTypeUser, sql.NullString{}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, actor_name,
			changes, source, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())`,
		shared.NewID().String(), tenantID.String(), findingID.String(), string(typ), nullIDPtr(actor),
		string(actorType), actorName, raw, nullString(string(source)))
	if err != nil {
		return fmt.Errorf("insert retest activity: %w", err)
	}
	return nil
}

// --- auto-retest scheduler ---

// ListDueAutoTenants lists tenants with settings.retest.auto_enabled whose tick
// is due (no cursor yet, next_run_at <= now, or a tick claimed in the future
// while the clock ran ahead), least recently served first.
func (r *FindingRetestRepository) ListDueAutoTenants(ctx context.Context, now time.Time, limit int) ([]retest.AutoTenant, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.id, c.next_run_at,
			COALESCE(NULLIF(t.settings->'retest'->>'interval_hours', '')::int, 0),
			COALESCE(NULLIF(t.settings->'retest'->>'daily_cap', '')::int, 0)
		FROM tenants t
		LEFT JOIN finding_retest_cursors c ON c.tenant_id = t.id
		WHERE (t.settings->'retest'->>'auto_enabled') = 'true'
			AND t.status = 'active'
			AND (c.next_run_at IS NULL OR c.next_run_at <= $1 OR `+stampedInFutureSQL("c.updated_at")+`)
		ORDER BY c.next_run_at NULLS FIRST
		LIMIT $2`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("list auto-retest tenants: %w", err)
	}
	defer rows.Close()
	out := make([]retest.AutoTenant, 0)
	for rows.Next() {
		var (
			idStr string
			next  sql.NullTime
			t     retest.AutoTenant
		)
		if err := rows.Scan(&idStr, &next, &t.IntervalHours, &t.DailyCap); err != nil {
			return nil, fmt.Errorf("scan auto-retest tenant: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			continue
		}
		t.TenantID = id
		if next.Valid {
			at := next.Time
			t.NextRunAt = &at
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ClaimTenantTick claims one tick of a tenant for this caller by moving
// next_run_at from the value it listed (seen; nil = no cursor yet) to next.
// Every API replica runs the scheduler and lists the same due tenants; a
// concurrent claim waits on the row lock, re-reads next_run_at, finds it moved
// and matches no row (or loses the INSERT race). Exactly one replica queues the
// tick's retests, and nothing is locked while it does.
func (r *FindingRetestRepository) ClaimTenantTick(ctx context.Context, tenantID shared.ID, seen *time.Time, next time.Time) (bool, error) {
	var (
		res sql.Result
		err error
	)
	if seen == nil {
		res, err = r.db.ExecContext(ctx, `
			INSERT INTO finding_retest_cursors (tenant_id, next_run_at, updated_at) VALUES ($1, $2, NOW())
			ON CONFLICT (tenant_id) DO NOTHING`, tenantID.String(), next)
	} else {
		res, err = r.db.ExecContext(ctx, `
			UPDATE finding_retest_cursors SET next_run_at = $3, updated_at = NOW()
			WHERE tenant_id = $1 AND next_run_at = $2`, tenantID.String(), *seen, next)
	}
	if err != nil {
		return false, fmt.Errorf("claim retest tick: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("claim retest tick: %w", err)
	}
	return n == 1, nil
}

// ListAutoCandidates returns up to limit findings of the tenant due for an auto
// retest: findings of one of tools (the tools an online sensor of the tenant
// can re-check) with a rule id, in an eligible status (resolved
// only when resolved after resolvedSince), on an active asset, with no pending
// retest and no retest requested after retestedBefore. Never-retested and
// least recently retested first.
func (r *FindingRetestRepository) ListAutoCandidates(ctx context.Context, tenantID shared.ID, tools []string, retestedBefore, resolvedSince time.Time, limit int) ([]shared.ID, error) {
	if limit <= 0 {
		limit = 50
	}
	if len(tools) == 0 {
		return nil, nil
	}
	lower := make([]string, 0, len(tools))
	for _, t := range tools {
		lower = append(lower, strings.ToLower(strings.TrimSpace(t)))
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id
		FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.status = 'active'
		LEFT JOIN LATERAL (
			SELECT MAX(fr.created_at) AS last_at,
				BOOL_OR(fr.status = 'pending') AS pending
			FROM finding_retests fr
			WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
		) lr ON TRUE
		WHERE f.tenant_id = $1
			AND LOWER(f.tool_name) = ANY($6)
			AND COALESCE(f.rule_id, '') <> ''
			AND f.status = ANY($2)
			AND (f.status <> 'resolved' OR f.resolved_at >= $3)
			AND (f.status <> 'resolved' OR f.resolution IS NULL OR f.resolution <> 'suppressed')
			AND COALESCE(lr.pending, FALSE) = FALSE
			AND (lr.last_at IS NULL OR lr.last_at < $4)
		ORDER BY lr.last_at NULLS FIRST, f.created_at
		LIMIT $5`,
		tenantID.String(), pq.Array(retest.EligibleStatuses()), resolvedSince, retestedBefore, limit, pq.Array(lower))
	if err != nil {
		return nil, fmt.Errorf("list auto-retest candidates: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, limit)
	for rows.Next() {
		var idStr string
		if err := rows.Scan(&idStr); err != nil {
			return nil, fmt.Errorf("scan auto-retest candidate: %w", err)
		}
		if id, err := shared.IDFromString(idStr); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// --- scanning ---

type retestScanner interface {
	Scan(dest ...any) error
}

func scanRetest(s retestScanner) (*retest.Retest, error) {
	var (
		id, tenantID, findingID                string
		assetID, requestedBy, outcome, reason  sql.NullString
		reasonCode, sensorID                   sql.NullString
		resultStatus, checkCmd, reachCmd       sql.NullString
		trigger, status, priorStatus, template string
		target                                 string
		deadline, created                      time.Time
		completed                              sql.NullTime
		runID                                  sql.NullString
		checkID, checkDigest, checkPath        sql.NullString
		method                                 sql.NullString
	)
	if err := s.Scan(&id, &tenantID, &findingID, &assetID, &trigger, &requestedBy, &status, &outcome, &reason,
		&reasonCode, &sensorID, &priorStatus, &resultStatus, &template, &target, &checkCmd, &reachCmd, &deadline, &created, &completed, &runID,
		&checkID, &checkDigest, &checkPath, &method); err != nil {
		return nil, err
	}
	rt := &retest.Retest{
		Trigger:      retest.Trigger(trigger),
		Status:       retest.Status(status),
		Outcome:      retest.Outcome(outcome.String),
		Reason:       reason.String,
		ReasonCode:   retest.ReasonCode(reasonCode.String),
		SensorID:     optionalID(sensorID),
		PriorStatus:  vulnerability.FindingStatus(priorStatus),
		ResultStatus: vulnerability.FindingStatus(resultStatus.String),
		TemplateID:   template,
		Target:       target,
		DeadlineAt:   deadline,
		CreatedAt:    created,
		RunID:        optionalID(runID),
		CheckID:      optionalID(checkID),
		CheckDigest:  checkDigest.String,
		CheckPath:    checkPath.String,
		Method:       method.String,
	}
	var err error
	if rt.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("retest id: %w", err)
	}
	if rt.TenantID, err = shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("retest tenant: %w", err)
	}
	if rt.FindingID, err = shared.IDFromString(findingID); err != nil {
		return nil, fmt.Errorf("retest finding: %w", err)
	}
	if assetID.Valid {
		rt.AssetID, _ = shared.IDFromString(assetID.String)
	}
	rt.RequestedBy = optionalID(requestedBy)
	rt.CheckCommandID = optionalID(checkCmd)
	rt.ReachCommandID = optionalID(reachCmd)
	if completed.Valid {
		at := completed.Time
		rt.CompletedAt = &at
	}
	return rt, nil
}

func optionalID(s sql.NullString) *shared.ID {
	if !s.Valid {
		return nil
	}
	id, err := shared.IDFromString(s.String)
	if err != nil {
		return nil
	}
	return &id
}

// truncateReason bounds the free-text reason (it can carry a sensor summary).
func truncateReason(s string) string {
	const maxReason = 1000
	if len(s) > maxReason {
		return s[:maxReason]
	}
	return s
}

// prefixColumns qualifies a comma-separated column list with a table alias.
func prefixColumns(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = alias + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}
