package postgres

// What an AI concluded about a finding (docs/specs/ai-acts.md). The database
// ends a result when the finding changes; see migration finding_ai_results.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	// aiResultOfComment is the source of a result that came with a comment.
	aiResultOfComment = "comment"
	// aiResultOfPlatform is the source of a result of the built-in AI.
	aiResultOfPlatform = "platform"
)

// findingAIResult is a new row of finding_ai_results.
type findingAIResult struct {
	TenantID, FindingID shared.ID
	Source              string
	CommentID           shared.ID
	Conclusion          vulnerability.AIConclusion
	ConnectionID        shared.ID
}

// errAIResultNeedsLabel: only what an AI application concluded is a result.
var errAIResultNeedsLabel = errors.New("a result of an AI must name the application it came through")

// sameApplicationSQL is about two labels, la and lb, of one application of one
// person; a query completes it with their ids. A renamed application has
// another label (via_labels).
const sameApplicationSQL = `SELECT 1 FROM via_labels la JOIN via_labels lb ON lb.tenant_id = la.tenant_id AND lb.kind = la.kind AND lb.ref = la.ref
		AND lb.person_id IS NOT DISTINCT FROM la.person_id`

// insertFindingAIResult stores r as the current result of its application on
// the finding; the one it had there is kept, ended as replaced. The finding is
// locked for others that do the same.
func insertFindingAIResult(ctx context.Context, tx *sql.Tx, r findingAIResult) error {
	if _, ok := labelOf(ctx); !ok && r.Source != aiResultOfPlatform {
		return errAIResultNeedsLabel
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('finding_ai_result:' || $1, 0))`, r.FindingID.String()); err != nil {
		return fmt.Errorf("lock the AI results of a finding: %w", err)
	}
	// The transaction carries the label of the agent it runs for.
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_ai_results r SET ended_at = NOW(), ended_why = 'replaced'
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.ended_at IS NULL
		  AND ($3 = 'platform' AND r.source = 'platform'
		       OR EXISTS (`+sameApplicationSQL+` WHERE la.id = r.via_id AND lb.id = NULLIF(current_setting('openctem.via_label', true), '')::uuid))`,
		r.TenantID.String(), r.FindingID.String(), r.Source); err != nil {
		return fmt.Errorf("replace the AI result of a finding: %w", err)
	}
	needs := append([]string{}, r.Conclusion.Needs...) // never NULL
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_ai_results (tenant_id, finding_id, source, comment_id, result, needs, mcp_grant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		r.TenantID.String(), r.FindingID.String(), r.Source, nullID(&r.CommentID), string(r.Conclusion.Result), pq.Array(needs),
		connectionArg(r.ConnectionID)); err != nil {
		return fmt.Errorf("store the AI result of a finding: %w", err)
	}
	return nil
}

// aiChecksSQL is written once: what holds here is what the list's filter counts.
var aiChecksSQL = `
	SELECT DISTINCT ON (r.finding_id) r.finding_id, r.result, r.needs, r.created_at, h.holds,
		h.holds AND EXISTS (SELECT 1 FROM finding_ai_results o
			WHERE o.tenant_id = r.tenant_id AND o.finding_id = r.finding_id AND o.result <> r.result AND ` + vulnerability.AIResultHoldsSQL("o", "f") + `)
	FROM finding_ai_results r
	JOIN findings f ON f.id = r.finding_id AND f.tenant_id = r.tenant_id
	CROSS JOIN LATERAL (SELECT ` + vulnerability.AIResultHoldsSQL("r", "f") + ` AS holds) h
	WHERE r.tenant_id = $1 AND r.finding_id = ANY($2::uuid[]) AND r.ended_why IS DISTINCT FROM 'withdrawn'
	ORDER BY r.finding_id, h.holds DESC, r.created_at DESC, r.id DESC`

// AIChecks is the newest result about each of ids: one that still holds
// before one that does not. A result whose text was deleted is not among them.
func (r *FindingRepository) AIChecks(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingAICheck, error) {
	rows, err := r.db.QueryContext(ctx, aiChecksSQL, tenantID.String(), idArray(ids))
	if err != nil {
		return nil, fmt.Errorf("read the AI results of findings: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]vulnerability.FindingAICheck{}
	for rows.Next() {
		var id, result string
		var c vulnerability.FindingAICheck
		if err := rows.Scan(&id, &result, pq.Array(&c.Needs), &c.At, &c.Current, &c.Disputed); err != nil {
			return nil, fmt.Errorf("read an AI result: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read an AI result: %w", err)
		}
		c.Result = vulnerability.AIResult(result)
		out[fid] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the AI results of findings: %w", err)
	}
	return out, nil
}
