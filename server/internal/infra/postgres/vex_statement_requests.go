package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vex"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The waiting false-positive requests the organization's VEX statements made.
// A statement's request names it in its justification (vex.ResolutionText); a
// request of a scan report or an uploaded document has another form and stands
// on its own, so nothing here touches it.

const (
	// statementIDSQL cuts the statement's id out of a justification column:
	// a well-formed UUID as text, or NULL when no statement made the request.
	statementIDSQL = ` from '^VEX not_affected: [a-z_]+ \(statement ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\)$')`

	// statementOfRequestSQL is the id of the statement request p names, as
	// text; NULL when a statement did not make it.
	statementOfRequestSQL = `substring(p.justification` + statementIDSQL

	// waitingStatementRequestSQL is true for a request p a statement made and
	// nobody has decided.
	waitingStatementRequestSQL = `(p.status = 'pending' AND p.batch_id IS NULL
		AND p.requested_by_actor = '` + vulnerability.ApprovalActorVEX + `' AND p.requested_status = 'false_positive'
		AND ` + statementOfRequestSQL + ` IS NOT NULL)`

	// vexAlreadyAskedSQL is true for a request p that keeps VEX from asking
	// about the same finding again: one still waits, or a person turned an
	// earlier one down. One closed because its statement was withdrawn does not.
	vexAlreadyAskedSQL = `(p.status = 'pending' OR (p.requested_by_actor = '` + vulnerability.ApprovalActorVEX + `'
		AND (p.status = 'rejected' OR (p.status = 'canceled'
			AND p.rejection_reason IS DISTINCT FROM '` + vulnerability.ApprovalVEXWithdrawn + `'))))`
)

// statementOfApprovalSQL is the statement (vs), of the same organization, that
// made the request alias: a FROM item with its WHERE; no row for any other
// request.
func statementOfApprovalSQL(alias string) string {
	return `vex_statements vs WHERE vs.tenant_id = ` + alias + `.tenant_id
			 AND ` + alias + `.requested_by_actor = '` + vulnerability.ApprovalActorVEX + `'
			 AND vs.id = (substring(` + alias + `.justification` + statementIDSQL + `)::uuid`
}

// waitingRequest is a waiting statement request, locked by the transaction.
type waitingRequest struct{ id, finding shared.ID }

// lockStatementRequests locks the waiting statement requests whose column (id
// or finding_id) is one of ids.
// An approval locks its request, then the finding; taking them in the same
// order keeps a withdrawal and an approval from waiting for each other.
func lockStatementRequests(ctx context.Context, tx *sql.Tx, tenantID shared.ID, column string, ids []shared.ID) ([]waitingRequest, error) {
	//nolint:gosec // G202: fixed SQL fragments with numbered placeholders
	rows, err := tx.QueryContext(ctx, `
		SELECT p.id::text, p.finding_id::text FROM finding_status_approvals p
		WHERE p.tenant_id = $1 AND p.`+column+` = ANY($2::uuid[]) AND `+waitingStatementRequestSQL+`
		ORDER BY p.id FOR UPDATE`, tenantID.String(), pq.Array(vexIDStrings(ids)))
	if err != nil {
		return nil, fmt.Errorf("lock vex requests: %w", err)
	}
	defer rows.Close()
	var out []waitingRequest
	for rows.Next() {
		var id, finding string
		if err := rows.Scan(&id, &finding); err != nil {
			return nil, fmt.Errorf("lock vex requests: %w", err)
		}
		var w waitingRequest
		if w.id, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("lock vex requests: %w", err)
		}
		if w.finding, err = shared.IDFromString(finding); err != nil {
			return nil, fmt.Errorf("lock vex requests: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("lock vex requests: %w", err)
	}
	return out, nil
}

// settleStatementRequests closes the locked requests no statement backs any
// more, each with a timeline entry, and lets the others name the statement
// that backs them now. The version moves with both, so an approver who read
// the request before must read it again. Returns the findings whose request
// was closed.
//
// The statements are read here, with the requests locked: one written since the
// caller read them still counts. One written later finds its request waiting
// or, once this transaction closed it, asks again.
func settleStatementRequests(ctx context.Context, tx *sql.Tx, tenantID shared.ID, waiting []waitingRequest, force vex.InForce) ([]shared.ID, error) {
	if len(waiting) == 0 {
		return nil, nil
	}
	governing, err := governingStatements(ctx, tx, tenantID, waiting, force)
	if err != nil {
		return nil, err
	}
	var gone, kept, reasons, codes []string
	for _, w := range waiting {
		s := governing[w.finding]
		if !vex.BacksRequest(s) {
			gone = append(gone, w.id.String())
			continue
		}
		kept = append(kept, w.id.String())
		reasons = append(reasons, vex.ResolutionText(s))
		codes = append(codes, string(vulnerability.ClosureReasonFromVEXJustification(s.Justification)))
	}
	if len(kept) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE finding_status_approvals p
			SET justification = m.reason, closure_reason = m.code, version = p.version + 1
			FROM unnest($2::uuid[], $3::text[], $4::text[]) AS m(id, reason, code)
			WHERE p.tenant_id = $1 AND p.id = m.id AND `+waitingStatementRequestSQL+`
			  AND (p.justification <> m.reason OR p.closure_reason IS DISTINCT FROM m.code)`,
			tenantID.String(), pq.Array(kept), pq.Array(reasons), pq.Array(codes)); err != nil {
			return nil, fmt.Errorf("name the statement of vex requests: %w", err)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	//nolint:gosec // G202: fixed SQL fragments with numbered placeholders
	rows, err := tx.QueryContext(ctx, `
		WITH closed AS (
			UPDATE finding_status_approvals p
			SET status = 'canceled', rejection_reason = '`+vulnerability.ApprovalVEXWithdrawn+`', version = p.version + 1
			WHERE p.tenant_id = $1 AND p.id = ANY($2::uuid[]) AND `+waitingStatementRequestSQL+`
			RETURNING p.id, p.finding_id, `+statementOfRequestSQL+` AS statement_id
		), timeline AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT $1::uuid, c.finding_id, 'approval_canceled', 'system', 'system: VEX statement',
			       jsonb_build_object('approval_id', c.id, 'approval_status', 'canceled', 'requested_status', 'false_positive',
			                          'reason', '`+vulnerability.ApprovalVEXWithdrawn+`', 'vex_statement_id', c.statement_id),
			       'auto', 'The VEX statement was withdrawn'
			FROM closed c
		)
		SELECT finding_id::text FROM closed`, tenantID.String(), pq.Array(gone))
	if err != nil {
		return nil, fmt.Errorf("close withdrawn vex requests: %w", err)
	}
	return scanIDs(rows)
}

// governingStatements is the statement in force that governs each request's
// finding; a finding none governs is left out.
func governingStatements(ctx context.Context, tx *sql.Tx, tenantID shared.ID, waiting []waitingRequest, force vex.InForce) (map[shared.ID]*vex.Statement, error) {
	findings := make([]shared.ID, len(waiting))
	for i, w := range waiting {
		findings[i] = w.finding
	}
	refs, err := queryFindingRefs(ctx, tx, findingRefSelect+`
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(vexIDStrings(findings)))
	if err != nil {
		return nil, err
	}
	products := make([]shared.ID, 0, 4)
	for i := range refs {
		if !slices.Contains(products, refs[i].ProductID) {
			products = append(products, refs[i].ProductID)
		}
	}
	stmts, err := activeForProducts(ctx, tx, tenantID, products, force.Now)
	if err != nil {
		return nil, err
	}
	if force.Without != nil {
		stmts = slices.DeleteFunc(stmts, func(s *vex.Statement) bool { return s.ID == *force.Without })
	}
	out := make(map[shared.ID]*vex.Statement, len(refs))
	for i := range refs {
		if s := vex.Pick(stmts, &refs[i], force.Now); s != nil {
			out[refs[i].ID] = s
		}
	}
	return out, nil
}

// UnbackedRequests returns waiting statement requests whose statement no longer
// stands behind them, across tenants.
func (r *VEXStatementRepository) UnbackedRequests(ctx context.Context, now time.Time, after shared.ID, limit int) ([]vex.WaitingRequest, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.id::text, p.tenant_id::text, p.finding_id::text
		FROM finding_status_approvals p
		JOIN findings f ON f.tenant_id = p.tenant_id AND f.id = p.finding_id
		LEFT JOIN vex_statements s ON s.tenant_id = p.tenant_id AND s.id = `+statementOfRequestSQL+`::uuid
		WHERE `+waitingStatementRequestSQL+` AND p.id > $1::uuid
		  AND (s.id IS NULL OR s.status <> 'not_affected' OR s.expires_at <= $2 OR f.vex_statement_id IS DISTINCT FROM s.id)
		ORDER BY p.id
		LIMIT $3`, after.String(), now, limit)
	if err != nil {
		return nil, fmt.Errorf("list unbacked vex requests: %w", err)
	}
	defer rows.Close()
	var out []vex.WaitingRequest
	for rows.Next() {
		var id, tenant, finding string
		if err := rows.Scan(&id, &tenant, &finding); err != nil {
			return nil, fmt.Errorf("scan unbacked vex request: %w", err)
		}
		var w vex.WaitingRequest
		for dst, src := range map[*shared.ID]string{&w.ID: id, &w.TenantID: tenant, &w.FindingID: finding} {
			if *dst, err = shared.IDFromString(src); err != nil {
				return nil, fmt.Errorf("scan unbacked vex request: %w", err)
			}
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list unbacked vex requests: %w", err)
	}
	return out, nil
}

// SettleRequests settles the waiting statement requests with these ids.
func (r *VEXStatementRepository) SettleRequests(ctx context.Context, tenantID shared.ID, requests []shared.ID, force vex.InForce) ([]shared.ID, error) {
	if len(requests) == 0 {
		return nil, nil
	}
	var closed []shared.ID
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		waiting, err := lockStatementRequests(ctx, tx, tenantID, "id", requests)
		if err != nil {
			return err
		}
		closed, err = settleStatementRequests(ctx, tx, tenantID, waiting, force)
		return err
	})
	return closed, err
}
