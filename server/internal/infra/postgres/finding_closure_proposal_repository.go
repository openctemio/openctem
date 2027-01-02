package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Ready to close (docs/architecture/finding-verification-plan.md): the
// proposals store and the "Recently auto-closed" read. Every statement is
// tenant-scoped ($1) and, for a person's read or decision, narrowed to the
// caller's data scope like the findings list (asset scope, or the finding's
// assignee).

var _ vulnerability.ClosureProposalRepository = (*FindingRepository)(nil)

// maxProposalEvidenceBytes bounds the evidence a proposal stores.
const maxProposalEvidenceBytes = 4096

// onDefaultBranchSQL is true when finding f is of its repository's default
// branch.
const onDefaultBranchSQL = `EXISTS (SELECT 1 FROM repository_branches pb
	WHERE pb.id = f.branch_id AND pb.repository_id = f.asset_id AND pb.is_default)`

// proposedRepositoriesSQL lists the repositories that have a pending proposal
// of the organization ($1). The proposal's finding is a lookup by id, for the
// reason given at proposalFindingSQL.
const proposedRepositoriesSQL = `SELECT DISTINCT (SELECT CASE WHEN pf.branch_id IS NOT NULL THEN pf.asset_id END
		FROM findings pf WHERE pf.id = pp.finding_id AND (pf.tenant_id = pp.tenant_id) IS TRUE)
	FROM finding_closure_proposals pp WHERE pp.tenant_id = $1 AND pp.state = 'pending'`

// proposalBranchSQL is true when a person may close finding f from a proposal
// as far as its branch goes: it has none (a host, an application), or it is of
// the repository's default branch and no other counting branch has it open,
// the rule of the automatic close (ResolveRepoCoverageStale). While the
// repository has several default branches nothing is offered: gone from one of
// them does not mean fixed. A finding that lives only on a side branch is not
// one of the repository's findings yet.
var proposalBranchSQL = `(f.branch_id IS NULL OR (
	` + onDefaultBranchSQL + `
	AND f.asset_id = ANY(` + withOneDefaultSQL(proposedRepositoriesSQL) + `)
	AND NOT ` + openOnOtherCountingBranchSQL("f") + `))`

// proposalEligibleSQL is true for a pending proposal that a person may still
// confirm: the finding is open (a status a platform close starts from), on no
// side branch, not a secret or a protected source, and not seen after the
// proposal's evidence. The status is compared in a form no index serves, for
// the reason given at proposalFindingSQL. The list, its count and the confirm
// share it.
var proposalEligibleSQL = `p.state = 'pending'
	AND ` + autoCloseableSQL("f") + ` IS TRUE
	AND ` + proposalBranchSQL + `
	AND f.source NOT IN ` + coverageProtectedSources + `
	AND NOT ` + secretFindingSQL("f") + `
	AND COALESCE(f.last_seen_at, f.created_at) <= p.evidence_at`

// proposalScope is the caller's data scope over the finding f, with its
// arguments numbered from first. A nil scope (an internal call) is not
// narrowed.
func proposalScope(scope *shared.DataScope, first int) (string, []any) {
	if scope == nil {
		return "TRUE", nil
	}
	return filterspec.AssigneeScopeSQL("f.asset_id", "f.assigned_to", scope, first)
}

func proposalIDStrings(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// RecordClosureProposals inserts one pending proposal per open finding, or
// refreshes the pending one with a later look: evidence, evidence_at and the
// number of clean looks in a row. The same look delivered again, or an older
// one arriving late, changes nothing. The count starts again at 1 when the
// finding was seen after the pending evidence, and stays unknown (NULL) for a
// proposal made before looks were counted.
func (r *FindingRepository) RecordClosureProposals(ctx context.Context, tenantID shared.ID, recs []vulnerability.ClosureProposalRecord) (int, error) {
	if len(recs) == 0 {
		return 0, nil
	}
	findings := make([]string, 0, len(recs))
	methods := make([]string, 0, len(recs))
	commands := make([]sql.NullString, 0, len(recs))
	evidence := make([]string, 0, len(recs))
	evidenceAt := make([]time.Time, 0, len(recs))
	now := time.Now().UTC()
	for _, rec := range recs {
		raw, err := json.Marshal(rec.Evidence)
		if err != nil || len(raw) > maxProposalEvidenceBytes || rec.Evidence == nil {
			raw = []byte(`{}`)
		}
		findings = append(findings, rec.FindingID.String())
		methods = append(methods, string(rec.Method))
		var cmd sql.NullString
		if !rec.CommandID.IsZero() {
			cmd = sql.NullString{String: rec.CommandID.String(), Valid: true}
		}
		commands = append(commands, cmd)
		evidence = append(evidence, string(raw))
		at := rec.EvidenceAt.UTC()
		if at.IsZero() || at.After(now) {
			at = now
		}
		evidenceAt = append(evidenceAt, at)
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO finding_closure_proposals AS p (tenant_id, finding_id, method, command_id, evidence, evidence_at, looks)
		SELECT $1, f.id, x.method, x.command_id::uuid, x.evidence::jsonb, x.evidence_at, 1
		FROM unnest($2::uuid[], $3::text[], $4::text[], $5::text[], $6::timestamptz[]) AS x(finding_id, method, command_id, evidence, evidence_at)
		JOIN findings f ON f.tenant_id = $1 AND f.id = x.finding_id
		WHERE `+autoCloseableSQL("f")+`
		ON CONFLICT (tenant_id, finding_id) WHERE state = 'pending'
		DO UPDATE SET method = EXCLUDED.method, command_id = EXCLUDED.command_id,
			evidence = EXCLUDED.evidence, evidence_at = EXCLUDED.evidence_at,
			looks = CASE WHEN p.looks IS NULL THEN NULL
				WHEN (SELECT COALESCE(s.last_seen_at, s.created_at) FROM findings s
					WHERE s.tenant_id = p.tenant_id AND s.id = p.finding_id) > p.evidence_at THEN 1
				ELSE p.looks + 1 END
		WHERE EXCLUDED.evidence_at > p.evidence_at`,
		tenantID.String(), pq.Array(findings), pq.Array(methods), pq.Array(commands), pq.Array(evidence), pq.Array(evidenceAt))
	if err != nil {
		return 0, fmt.Errorf("record closure proposals: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// CancelStaleClosureProposals cancels the tenant's pending proposals whose
// finding is no longer open (status_changed), was seen after the evidence
// (seen_again), is kept open by a person (kept_open), or is of a repository but not of its default branch any more
// (not_default_branch). One that a protected branch still has open, or whose
// repository has several default branches, stays pending, unlisted: it is
// offered once that is settled.
func (r *FindingRepository) CancelStaleClosureProposals(ctx context.Context, tenantID shared.ID) (int, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE finding_closure_proposals p
		SET state = 'canceled', decided_at = now(),
			reason = CASE WHEN f.status NOT IN `+stillOpenSQL+` THEN 'status_changed'
				WHEN COALESCE(f.last_seen_at, f.created_at) > p.evidence_at THEN 'seen_again' WHEN `+keptOpenSQL("f")+` THEN 'kept_open' ELSE 'not_default_branch' END
		FROM findings f
		WHERE p.tenant_id = $1 AND p.state = 'pending'
			AND `+proposalFindingSQL+`
			AND (f.status NOT IN `+stillOpenSQL+` OR COALESCE(f.last_seen_at, f.created_at) > p.evidence_at
				OR `+keptOpenSQL("f")+`
				OR (f.branch_id IS NOT NULL AND NOT `+onDefaultBranchSQL+`))`,
		tenantID.String())
	if err != nil {
		return 0, fmt.Errorf("cancel stale closure proposals: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// proposalFindingSQL joins the finding f of proposal p. The organization is
// compared in a form no index serves, which leaves the finding's id as the way
// to it: with table statistics from before the data grew, the database would
// otherwise compare every proposal with every open finding.
const proposalFindingSQL = `f.id = p.finding_id AND (f.tenant_id = p.tenant_id) IS TRUE`

// proposalFromSQL is the proposals with their findings, for the statements of
// a decision. It is a plain join so that ConfirmClosureProposals takes its
// row locks after its ORDER BY.
const proposalFromSQL = `
	FROM finding_closure_proposals p
	JOIN findings f ON ` + proposalFindingSQL + `
	LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
	WHERE p.tenant_id = $1 AND `

// proposalReadFromSQL is proposalFromSQL for the reads that lock nothing (the
// list and its count). It looks the finding of each proposal up in its own
// subquery, where the id is the only condition: PostgreSQL 16, with statistics
// that say the table is empty, rates reading a whole index and testing the id
// there the same as looking the id up. OFFSET 0 keeps the subquery from being
// folded into the join. Never use it with FOR UPDATE: the lock would be taken
// inside the subquery, in the order the plan reads the proposals.
const proposalReadFromSQL = `
	FROM finding_closure_proposals p
	CROSS JOIN LATERAL (SELECT * FROM findings f WHERE f.id = p.finding_id OFFSET 0) f
	LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
	WHERE p.tenant_id = $1 AND (f.tenant_id = p.tenant_id) IS TRUE AND `

// confirmChosenSQL selects and locks the pending, eligible proposals named in
// $2 that a confirm decides, with their findings. The rows are locked in the
// order of every batched writer of findings (finding_lock_order.go). cond is the
// caller's data scope.
func confirmChosenSQL(cond string) string {
	return `SELECT p.id, p.finding_id, p.method` + proposalFromSQL + proposalEligibleSQL + ` AND p.id = ANY($2::uuid[]) AND ` + cond + `
		ORDER BY f.` + findingLockOrderSQL + `, p.finding_id
		FOR UPDATE OF p, f`
}

// ListClosureProposals lists the pending, eligible proposals in the caller's
// scope: critical first, then the oldest proposal.
func (r *FindingRepository) ListClosureProposals(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, page pagination.Pagination) (pagination.Result[*vulnerability.ClosureProposalItem], error) {
	cond, args := proposalScope(scope, 2)
	args = append([]any{tenantID.String()}, args...)
	where := proposalReadFromSQL + proposalEligibleSQL + " AND " + cond
	var total int64
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*)"+where, args...).Scan(&total); err != nil {
		return pagination.Result[*vulnerability.ClosureProposalItem]{}, fmt.Errorf("count closure proposals: %w", err)
	}
	args = append(args, page.Limit(), page.Offset())
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.id::text, p.finding_id::text, p.method, p.evidence, p.proposed_at, p.evidence_at,
			COALESCE(NULLIF(f.title, ''), `+findingMessageSQL+`, ''), LOWER(f.severity::text), f.status, COALESCE(f.tool_name, ''),
			COALESCE(f.asset_id::text, ''), COALESCE(a.name, ''), COALESCE(f.priority_class, ''), COALESCE(f.is_in_kev, false)`+
		where+fmt.Sprintf(`
		ORDER BY CASE LOWER(f.severity::text) WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
			p.proposed_at, p.id
		LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return pagination.Result[*vulnerability.ClosureProposalItem]{}, fmt.Errorf("list closure proposals: %w", err)
	}
	defer rows.Close()
	const maxCap = 100
	items := make([]*vulnerability.ClosureProposalItem, 0, maxCap)
	for rows.Next() {
		var (
			it                       vulnerability.ClosureProposalItem
			id, fid, method, sev, st string
			assetID, pc              string
			evidence                 []byte
			kev                      bool
		)
		if err := rows.Scan(&id, &fid, &method, &evidence, &it.ProposedAt, &it.EvidenceAt,
			shown(&it.Title), &sev, &st, &it.ToolName, &assetID, &it.AssetName, &pc, &kev); err != nil {
			return pagination.Result[*vulnerability.ClosureProposalItem]{}, fmt.Errorf("scan closure proposal: %w", err)
		}
		it.ID, _ = shared.IDFromString(id)
		it.FindingID, _ = shared.IDFromString(fid)
		if assetID != "" {
			it.AssetID, _ = shared.IDFromString(assetID)
		}
		it.Method = vulnerability.ClosureMethod(method)
		it.Severity = vulnerability.Severity(sev)
		it.Status = vulnerability.FindingStatus(st)
		it.Tier = vulnerability.FindingRiskTier(it.Severity, pc, kev)
		_ = json.Unmarshal(evidence, &it.Evidence)
		items = append(items, &it)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[*vulnerability.ClosureProposalItem]{}, fmt.Errorf("list closure proposals: %w", err)
	}
	return pagination.NewResult(items, total, page), nil
}

// CountClosureProposals counts what ListClosureProposals would list.
func (r *FindingRepository) CountClosureProposals(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (int, error) {
	cond, args := proposalScope(scope, 2)
	args = append([]any{tenantID.String()}, args...)
	var n int
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*)"+proposalReadFromSQL+proposalEligibleSQL+" AND "+cond, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count closure proposals: %w", err)
	}
	return n, nil
}

// ClosureProposalOfFinding returns the pending, eligible proposal of one
// finding in the caller's scope, or nil, with how often the finding came back
// after an earlier proposal.
func (r *FindingRepository) ClosureProposalOfFinding(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, findingID shared.ID) (*vulnerability.FindingClosureProposal, error) {
	cond, args := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String(), findingID.String()})
	var (
		out        vulnerability.FindingClosureProposal
		id, method string
		looks      sql.NullInt64
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT p.id::text, p.method, COALESCE(NULLIF(p.evidence->>'tool', ''), NULLIF(f.tool_name, ''), 'scanner'),
			p.evidence_at, p.looks, COALESCE(f.last_seen_at, f.created_at),
			(SELECT COUNT(*) FROM finding_closure_proposals c
				WHERE c.tenant_id = $1 AND c.finding_id = $2 AND c.state = 'canceled' AND c.reason = 'seen_again')`+
		proposalReadFromSQL+proposalEligibleSQL+" AND p.finding_id = $2 AND "+cond, args...).
		Scan(&id, &method, &out.Tool, &out.EvidenceAt, &looks, &out.CleanSince, &out.CameBack)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("closure proposal of finding: %w", err)
	}
	out.ID, _ = shared.IDFromString(id)
	out.Method = vulnerability.ClosureMethod(method)
	if looks.Valid {
		n := int(looks.Int64)
		out.Looks = &n
	}
	return &out, nil
}

// decideSkipped fills Skipped for every requested id not in decided: a
// pending proposal in the caller's scope whose finding is no longer
// eligible is not_eligible, anything else not_found.
func (r *FindingRepository) decideSkipped(ctx context.Context, tx *sql.Tx, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID, decided map[string]bool) (map[shared.ID]string, error) {
	skipped := map[shared.ID]string{}
	rest := make([]string, 0, len(ids))
	for _, id := range ids {
		if !decided[id.String()] {
			rest = append(rest, id.String())
			skipped[id] = "not_found"
		}
	}
	if len(rest) == 0 {
		return skipped, nil
	}
	cond, args := proposalScope(scope, 3)
	args = append([]any{tenantID.String(), pq.Array(rest)}, args...)
	//nolint:gosec // G202: cond is fixed SQL with numbered placeholders
	rows, err := tx.QueryContext(ctx, `SELECT p.id::text`+proposalFromSQL+`p.state = 'pending' AND p.id = ANY($2::uuid[]) AND `+cond, args...)
	if err != nil {
		return nil, fmt.Errorf("closure proposals not decided: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if id, err := shared.IDFromString(s); err == nil {
			skipped[id] = "not_eligible"
		}
	}
	return skipped, rows.Err()
}

// ConfirmClosureProposals closes the findings of the eligible proposals as
// fixed, as the person's decision, in one transaction: the proposal rows,
// the finding moves and their timeline entries commit together. The
// verification is the proposal's method.
func (r *FindingRepository) ConfirmClosureProposals(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID,
	actorID shared.ID, actorName, note string) (vulnerability.ClosureDecisionResult, error) {
	out := vulnerability.ClosureDecisionResult{}
	if len(ids) == 0 {
		return out, nil
	}
	t := findingTransition{
		Source: "closure_review", Reason: "closure_proposal_confirmed", ActorType: "user", ActorID: actorID.String(), ActorName: actorName,
		Message: "Closed after review: a covered scan no longer found it", Changes: map[string]any{"note": note},
	}
	cond, args := proposalScope(scope, 4)
	args = append([]any{tenantID.String(), pq.Array(proposalIDStrings(ids)), actorID.String()}, args...)
	decide := func(tx *sql.Tx) error {
		// A person's move: the regression trigger does not count it.
		if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.person_move', 'on', true)`); err != nil {
			return fmt.Errorf("mark person move: %w", err)
		}
		decided, err := collectDecided(ctx, tx, &out, `
			WITH chosen AS (
				`+confirmChosenSQL(cond)+`
			), closed AS (
				UPDATE findings f
				SET status = 'resolved', resolution = 'fixed', closure_reason = 'fixed',
					verification = CASE WHEN chosen.method IN ('covered_scan', 'source_reported') THEN chosen.method WHEN chosen.method = 'ci_default_branch' THEN 'covered_scan' WHEN chosen.method = 'retest_verified' THEN 'retest' ELSE 'unknown' END, resolved_at = NOW(), resolved_by = $3::uuid, updated_at = NOW()
				FROM chosen
				WHERE f.tenant_id = $1 AND f.id = chosen.finding_id
				RETURNING f.id
			)
			UPDATE finding_closure_proposals p
			SET state = 'confirmed', decided_by = $3::uuid, decided_at = now()
			FROM chosen
			WHERE p.tenant_id = $1 AND p.id = chosen.id AND chosen.finding_id IN (SELECT id FROM closed)
			RETURNING p.id::text, p.finding_id::text, p.method`, args...)
		if err != nil {
			return err
		}
		out.Skipped, err = r.decideSkipped(ctx, tx, tenantID, scope, ids, decided)
		return err
	}
	// A writer outside the lock order can still meet these rows: run again.
	err := retryWriteConflict(ctx, func() error {
		out = vulnerability.ClosureDecisionResult{}
		return r.db.withFindingTransition(ctx, t, decide)
	})
	if err != nil {
		return vulnerability.ClosureDecisionResult{}, fmt.Errorf("confirm closure proposals: %w", err)
	}
	return out, nil
}

// collectDecided runs a decision statement returning (proposal id, finding
// id) rows and records them in out. The statement is fixed SQL; its scope
// condition has numbered placeholders only.
func collectDecided(ctx context.Context, tx *sql.Tx, out *vulnerability.ClosureDecisionResult, query string, args ...any) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	decided := map[string]bool{}
	for rows.Next() {
		var pid, fid, method string
		if err := rows.Scan(&pid, &fid, &method); err != nil {
			return nil, err
		}
		decided[pid] = true
		if !slices.Contains(out.Methods, method) {
			out.Methods = append(out.Methods, method)
		}
		if id, err := shared.IDFromString(pid); err == nil {
			out.Applied = append(out.Applied, id)
		}
		if id, err := shared.IDFromString(fid); err == nil {
			out.Findings = append(out.Findings, id)
		}
	}
	return decided, rows.Err()
}

// DismissClosureProposals keeps the findings open and records the reason
// (dismissProposalsSQL). Eligibility is not re-checked, except that a finding
// closed meanwhile cannot be kept open.
func (r *FindingRepository) DismissClosureProposals(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, ids []shared.ID,
	actorID shared.ID, actorName string, reason vulnerability.ClosureDismissReason, note string) (vulnerability.ClosureDecisionResult, error) {
	out := vulnerability.ClosureDecisionResult{}
	if len(ids) == 0 {
		return out, nil
	}
	cond, args := proposalScope(scope, 7)
	args = append([]any{tenantID.String(), pq.Array(proposalIDStrings(ids)), actorID.String(), string(reason), note, actorName}, args...)
	err := retryWriteConflict(ctx, func() error {
		out = vulnerability.ClosureDecisionResult{}
		return r.db.Transaction(ctx, func(tx *sql.Tx) error {
			decided, err := collectDecided(ctx, tx, &out, dismissProposalsSQL(cond), args...)
			if err != nil {
				return err
			}
			out.Skipped, err = r.decideSkipped(ctx, tx, tenantID, scope, ids, decided)
			return err
		})
	})
	if err != nil {
		return vulnerability.ClosureDecisionResult{}, fmt.Errorf("dismiss closure proposals: %w", err)
	}
	return out, nil
}

// autoClosedSQL selects the findings the platform closed by itself within
// the window ($2, seconds) and still closed: no person resolved them.
const autoClosedSQL = `
	FROM findings f
	LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
	WHERE f.tenant_id = $1 AND f.status = 'resolved' AND f.resolution = 'auto_fixed'
		AND f.resolved_by IS NULL AND f.resolved_at >= NOW() - make_interval(secs => $2)
		AND f.source <> 'pentest' AND `

// ListRecentlyAutoClosed lists the findings the platform closed by itself
// within RecentlyAutoClosedWindow, newest first, with the evidence of their
// latest automatic close entry.
func (r *FindingRepository) ListRecentlyAutoClosed(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, page pagination.Pagination) (pagination.Result[*vulnerability.AutoClosedItem], error) {
	cond, args := proposalScope(scope, 3)
	args = append([]any{tenantID.String(), vulnerability.RecentlyAutoClosedWindow.Seconds()}, args...)
	var total int64
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*)"+autoClosedSQL+cond, args...).Scan(&total); err != nil {
		return pagination.Result[*vulnerability.AutoClosedItem]{}, fmt.Errorf("count auto-closed findings: %w", err)
	}
	args = append(args, page.Limit(), page.Offset())
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, COALESCE(NULLIF(f.title, ''), `+findingMessageSQL+`, ''), LOWER(f.severity::text), COALESCE(f.tool_name, ''), COALESCE(f.asset_id::text, ''),
			COALESCE(a.name, ''), COALESCE(f.verification, ''), f.resolved_at,
			COALESCE((SELECT fa.changes FROM finding_activities fa
				WHERE fa.tenant_id = f.tenant_id AND fa.finding_id = f.id AND fa.activity_type = 'auto_resolved'
				ORDER BY fa.created_at DESC LIMIT 1), '{}'::jsonb)`+
		autoClosedSQL+cond+fmt.Sprintf(` ORDER BY f.resolved_at DESC, f.id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return pagination.Result[*vulnerability.AutoClosedItem]{}, fmt.Errorf("list auto-closed findings: %w", err)
	}
	defer rows.Close()
	const maxCap = 100
	items := make([]*vulnerability.AutoClosedItem, 0, maxCap)
	for rows.Next() {
		var (
			it               vulnerability.AutoClosedItem
			id, sev, assetID string
			changes          []byte
			resolvedAt       sql.NullTime
		)
		if err := rows.Scan(&id, shown(&it.Title), &sev, &it.ToolName, &assetID, &it.AssetName, &it.Verification, &resolvedAt, &changes); err != nil {
			return pagination.Result[*vulnerability.AutoClosedItem]{}, fmt.Errorf("scan auto-closed finding: %w", err)
		}
		it.FindingID, _ = shared.IDFromString(id)
		if assetID != "" {
			it.AssetID, _ = shared.IDFromString(assetID)
		}
		it.Severity = vulnerability.Severity(sev)
		if resolvedAt.Valid {
			it.ResolvedAt = resolvedAt.Time
		}
		it.Evidence = autoCloseEvidence(changes)
		items = append(items, &it)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[*vulnerability.AutoClosedItem]{}, fmt.Errorf("list auto-closed findings: %w", err)
	}
	return pagination.NewResult(items, total, page), nil
}

// autoCloseEvidenceKeys are the timeline evidence fields shown with an
// automatic close (the scan behind it); anything else stays on the timeline.
var autoCloseEvidenceKeys = []string{"scanner", "scan_id", "profile_id", "reason", "run_id", "pipeline_run_id"}

func autoCloseEvidence(raw []byte) map[string]any {
	var all map[string]any
	if json.Unmarshal(raw, &all) != nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(autoCloseEvidenceKeys))
	for _, k := range autoCloseEvidenceKeys {
		if v, ok := all[k]; ok {
			if s, isStr := v.(string); isStr && len(s) > 256 {
				v = strings.ToValidUTF8(s[:256], "")
			}
			out[k] = v
		}
	}
	return out
}

// ReopenAutoClosedNotFixed reopens one finding the platform closed by itself
// within the window, as a person saying the close was wrong. It reopens as
// confirmed (a person says it is real) and is not counted as a regression:
// the fix never happened.
func (r *FindingRepository) ReopenAutoClosedNotFixed(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, findingID, actorID shared.ID,
	actorName, note string) (bool, error) {
	t := findingTransition{
		Source: "closure_review", Reason: "auto_close_not_fixed", ActorType: "user",
		ActorID: actorID.String(), ActorName: actorName,
		Message: "Reopened: the automatic close was wrong, it is not fixed", Changes: map[string]any{"note": note},
	}
	cond, args := proposalScope(scope, 4)
	args = append([]any{tenantID.String(), vulnerability.RecentlyAutoClosedWindow.Seconds(), findingID.String()}, args...)
	var n int64
	err := r.db.withFindingTransition(ctx, t, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.person_move', 'on', true)`); err != nil {
			return fmt.Errorf("mark person move: %w", err)
		}
		//nolint:gosec // G202: cond is fixed SQL with numbered placeholders
		res, err := tx.ExecContext(ctx, `
			UPDATE findings
			SET status = 'confirmed', resolution = NULL, closure_reason = NULL, verification = NULL,
				resolved_at = NULL, resolved_by = NULL, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $3::uuid AND id IN (SELECT f.id`+autoClosedSQL+cond+`)`, args...)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("reopen auto-closed finding: %w", err)
	}
	return n == 1, nil
}
