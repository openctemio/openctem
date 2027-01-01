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

// aiDisputedSQL is "results contradict each other about the current result r
// and no person has decided": r itself, or one that answered it and did not
// take its place. A judgement settles what was said before it.
func aiDisputedSQL(r string) string {
	return `((` + r + `.judged_at IS NULL AND ` + r + `.disputes) OR EXISTS (SELECT 1 FROM finding_ai_results o
		WHERE o.tenant_id = ` + r + `.tenant_id AND o.answers_id = ` + r + `.id AND o.disputes
		  AND (` + r + `.judged_at IS NULL OR o.created_at > ` + r + `.judged_at)))`
}

// insertFindingAIResult stores r as a result of the finding. A finding has one
// current result: whether r takes its place, agrees with it or leaves it is
// vulnerability.SettleAIResult's, and never depends on who wrote either. Every
// row is kept. The finding is locked for others that do the same.
func insertFindingAIResult(ctx context.Context, tx *sql.Tx, r findingAIResult) error {
	if _, ok := labelOf(ctx); !ok && r.Source != aiResultOfPlatform {
		return errAIResultNeedsLabel
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('finding_ai_result:' || $1, 0))`, r.FindingID.String()); err != nil {
		return fmt.Errorf("lock the AI results of a finding: %w", err)
	}
	cur, err := currentAIResult(ctx, tx, r.TenantID, r.FindingID)
	if err != nil {
		return err
	}
	// A result that is not about the finding as it is now gives way.
	var standing *vulnerability.AIStanding
	if cur != nil && cur.holds {
		standing = &cur.AIStanding
	}
	stands, disputes, why := vulnerability.SettleAIResult(standing, r.Conclusion)
	// Neither does a result about the finding before a reported fix take the
	// place of one about the fix.
	if stands && standing != nil && cur.fixReported && !holdsAfterFix(r.Conclusion.Result) {
		stands, why = false, vulnerability.AIEndedEarlierStays
	}
	var answers, endedWhy any
	if cur != nil {
		answers = cur.id
	}
	if !stands {
		endedWhy = string(why)
	} else if cur != nil {
		if _, err := tx.ExecContext(ctx, `
			UPDATE finding_ai_results SET ended_at = NOW(), ended_why = 'replaced'
			WHERE tenant_id = $1 AND finding_id = $2 AND id = $3 AND ended_at IS NULL`,
			r.TenantID.String(), r.FindingID.String(), cur.id); err != nil {
			return fmt.Errorf("replace the AI result of a finding: %w", err)
		}
	}
	needs := append([]string{}, r.Conclusion.Needs...) // never NULL
	// The transaction carries the label of the agent it runs for.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_ai_results (tenant_id, finding_id, source, comment_id, result, needs, mcp_grant_id,
			known_by, new_evidence, answers_id, disputes, ended_at, ended_why)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''), $10, $11,
			CASE WHEN $12::varchar IS NULL THEN NULL ELSE NOW() END, $12::varchar)`,
		r.TenantID.String(), r.FindingID.String(), r.Source, nullID(&r.CommentID), string(r.Conclusion.Result), pq.Array(needs),
		connectionArg(r.ConnectionID), string(r.Conclusion.KnownBy), r.Conclusion.NewEvidence, answers, disputes, endedWhy); err != nil {
		return fmt.Errorf("store the AI result of a finding: %w", err)
	}
	return nil
}

func holdsAfterFix(r vulnerability.AIResult) bool {
	switch r {
	case vulnerability.AIResultFixHolds, vulnerability.AIResultFixFails, vulnerability.AIResultNeedsPerson, vulnerability.AIResultNotEnoughData:
		return true
	}
	return false
}

// currentAI is the current result of a finding as a new one meets it.
type currentAI struct {
	vulnerability.AIStanding
	id                 string
	holds, fixReported bool
}

// currentAIResult is nil without a current result.
func currentAIResult(ctx context.Context, tx *sql.Tx, tenantID, findingID shared.ID) (*currentAI, error) {
	var c currentAI
	var result, knownBy string
	err := tx.QueryRowContext(ctx, `
		SELECT r.id, r.result, r.needs, COALESCE(r.known_by, ''), COALESCE(r.judged = 'right', false), `+aiDisputedSQL("r")+`,
			`+vulnerability.AIResultHoldsSQL("r", "f")+`, f.status = '`+string(vulnerability.FindingStatusFixApplied)+`'
		FROM finding_ai_results r
		JOIN findings f ON f.id = r.finding_id AND f.tenant_id = r.tenant_id
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.ended_at IS NULL`,
		tenantID.String(), findingID.String()).Scan(&c.id, &result, pq.Array(&c.Needs), &knownBy, &c.Right, &c.Disputed, &c.holds, &c.fixReported)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil //nolint:nilnil // no current result
	case err != nil:
		return nil, fmt.Errorf("read the current AI result of a finding: %w", err)
	}
	c.Result, c.KnownBy = vulnerability.AIResult(result), vulnerability.AIKnownBy(knownBy)
	return &c, nil
}

// aiOutcome is what became of the result that came with a comment. It is nil
// for a comment without one.
func aiOutcome(ctx context.Context, tx *sql.Tx, tenantID, findingID, commentID shared.ID) (*vulnerability.AIOutcome, error) {
	var why string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(ended_why, '') FROM finding_ai_results
		WHERE tenant_id = $1 AND finding_id = $2 AND comment_id = $3`,
		tenantID.String(), findingID.String(), commentID.String()).Scan(&why)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil //nolint:nilnil // no result came with it
	case err != nil:
		return nil, fmt.Errorf("read what became of an AI result: %w", err)
	}
	out := &vulnerability.AIOutcome{Kept: "yours"}
	switch vulnerability.AIEndedWhy(why) {
	case vulnerability.AIEndedAgrees:
		out.Kept = "same"
	case vulnerability.AIEndedEarlierStays:
		out.Kept = "earlier"
	}
	checks, err := aiChecks(ctx, tx, tenantID, []shared.ID{findingID})
	if err != nil {
		return nil, err
	}
	if c, ok := checks[findingID]; ok {
		out.Current, out.Disputed = &c, c.Disputed
	}
	return out, nil
}

// aiChecksSQL is written once: what holds here is what the list's filter
// counts. A result that did not stand is never the check of a finding.
var aiChecksSQL = `
	SELECT DISTINCT ON (r.finding_id) r.finding_id, r.result, r.needs, COALESCE(r.known_by, ''), r.comment_id, r.created_at, h.holds,
		h.holds AND ` + aiDisputedSQL("r") + `
	FROM finding_ai_results r
	JOIN findings f ON f.id = r.finding_id AND f.tenant_id = r.tenant_id
	CROSS JOIN LATERAL (SELECT ` + vulnerability.AIResultHoldsSQL("r", "f") + ` AS holds) h
	WHERE r.tenant_id = $1 AND r.finding_id = ANY($2::uuid[])
	  AND (r.ended_why IS NULL OR r.ended_why NOT IN ('withdrawn', 'agrees', 'earlier_stays'))
	ORDER BY r.finding_id, h.holds DESC, (r.ended_at IS NULL) DESC, r.created_at DESC, r.id DESC`

// AIChecks is the result of each of ids: the current one, else the last that
// stood. A result whose text was deleted is not among them.
func (r *FindingRepository) AIChecks(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingAICheck, error) {
	return aiChecks(ctx, r.db, tenantID, ids)
}

func aiChecks(ctx context.Context, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingAICheck, error) {
	rows, err := db.QueryContext(ctx, aiChecksSQL, tenantID.String(), idArray(ids))
	if err != nil {
		return nil, fmt.Errorf("read the AI results of findings: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]vulnerability.FindingAICheck{}
	for rows.Next() {
		var id, result, knownBy string
		var comment sql.NullString
		var c vulnerability.FindingAICheck
		if err := rows.Scan(&id, &result, pq.Array(&c.Needs), &knownBy, &comment, &c.At, &c.Current, &c.Disputed); err != nil {
			return nil, fmt.Errorf("read an AI result: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read an AI result: %w", err)
		}
		if comment.Valid {
			if c.CommentID, err = shared.IDFromString(comment.String); err != nil {
				return nil, fmt.Errorf("read an AI result: %w", err)
			}
		}
		c.Result, c.KnownBy = vulnerability.AIResult(result), vulnerability.AIKnownBy(knownBy)
		out[fid] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the AI results of findings: %w", err)
	}
	return out, nil
}
