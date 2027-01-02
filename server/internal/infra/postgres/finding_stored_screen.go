package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Screen of stored findings (docs/architecture/held-findings.md, "Stored
// findings").

// storedScreenSource marks the sweep's timeline row, and so that it held the
// finding once: a finding released later is not held again by the sweep.
const storedScreenSource = "held_for_a_check"

// screenableSQL is true for a finding row f the sweep may hold: new, never
// checked, above informational, not a person's report, never confirmed by a
// person and never held by the sweep before.
const screenableSQL = `f.status = 'new' AND f.verification_state = 'unchecked' AND f.severity NOT IN ` + vulnerability.InformationalSeveritiesSQL + `
	AND f.source NOT IN ` + vulnerability.PersonOwnedSourcesSQL + `
	AND NOT EXISTS (SELECT 1 FROM finding_activities a
		WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id
			AND (a.source = '` + storedScreenSource + `'
				OR a.changes->>'new_status' IN ('confirmed', 'in_progress', 'fix_applied')))`

// ScreenCandidates returns the tenant's next findings to screen, by id after
// `after`, that have a stored HTTP exchange.
func (r *FindingRepository) ScreenCandidates(ctx context.Context, tenantID, after shared.ID, limit int) ([]vulnerability.ScreenCandidate, error) {
	afterID := uuid.Nil.String()
	if !after.IsZero() {
		afterID = after.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.severity, COALESCE(f.cve_id, ''), f.tags
		FROM findings f
		WHERE f.tenant_id = $1 AND f.id > $2::uuid AND NOT f.asset_out_of_scope AND `+screenableSQL+`
			AND EXISTS (SELECT 1 FROM finding_evidence e
				WHERE e.tenant_id = $1 AND e.finding_id = f.id AND e.kind = 'http_exchange')
		ORDER BY f.id
		LIMIT $3`, tenantID.String(), afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list findings to screen: %w", err)
	}
	defer rows.Close()

	var out []vulnerability.ScreenCandidate
	at := map[string]int{}
	var ids []string
	for rows.Next() {
		var (
			id   string
			c    vulnerability.ScreenCandidate
			tags pq.StringArray
		)
		if err := rows.Scan(&id, &c.Severity, &c.CVEID, &tags); err != nil {
			return nil, fmt.Errorf("scan finding to screen: %w", err)
		}
		if c.ID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("finding to screen: %w", err)
		}
		c.Tags = tags
		at[id] = len(out)
		ids = append(ids, id)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list findings to screen: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}

	evRows, err := r.db.QueryContext(ctx, `
		SELECT finding_id, content FROM finding_evidence
		WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[]) AND kind = 'http_exchange'`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("read evidence to screen: %w", err)
	}
	defer evRows.Close()
	for evRows.Next() {
		var (
			id      string
			content []byte
		)
		if err := evRows.Scan(&id, &content); err != nil {
			return nil, fmt.Errorf("scan evidence to screen: %w", err)
		}
		if i, ok := at[id]; ok {
			out[i].Evidence = append(out[i].Evidence, json.RawMessage(content))
		}
	}
	if err := evRows.Err(); err != nil {
		return nil, fmt.Errorf("read evidence to screen: %w", err)
	}
	return out, nil
}

// HoldScreened holds one finding of the tenant and writes its timeline row in
// the same statement; false when it no longer qualifies.
func (r *FindingRepository) HoldScreened(ctx context.Context, tenantID, findingID shared.ID, reasons []string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		WITH held AS (
			UPDATE findings f
			SET verification_state = 'held', hold_reasons = $3::text[], updated_at = NOW()
			WHERE f.tenant_id = $1 AND f.id = $2 AND NOT f.asset_out_of_scope AND `+screenableSQL+`
			RETURNING f.tenant_id, f.id
		)
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
		SELECT tenant_id, id, 'metadata_updated', 'system', 'system: stored evidence check',
			jsonb_build_object('reason', $4::text, 'hold_reasons', to_jsonb($3::text[])), $4::text,
			'Held for a check: every stored answer refused the request or was a block page. Nothing shows the product answered'
		FROM held`,
		tenantID.String(), findingID.String(), pq.Array(reasons), storedScreenSource)
	if err != nil {
		return false, fmt.Errorf("hold a screened finding: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("hold a screened finding: %w", err)
	}
	return n > 0, nil
}
