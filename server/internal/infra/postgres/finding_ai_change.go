package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The record of the changes a connected application makes at once
// (mcp_ai_changes, docs/specs/ai-acts.md). It is written by the findings
// writes themselves (execStatusWrite, queryStatusWriteIDs) and by the write
// that gives findings to a team, in their transaction.

// aiRunGap is how far apart two changes of one connection may be and still be
// one run.
const aiRunGap = "30 minutes"

// recordAIChange runs write inside tx. When ctx carries an AI change it also
// records every named finding the write changed; an error rolls both back.
func recordAIChange(ctx context.Context, tx *sql.Tx, write func() error) error {
	c, ok := vulnerability.AIChangeFrom(ctx)
	if !ok {
		return write()
	}
	before, err := lockAIChangeFindings(ctx, tx, c)
	if err != nil {
		return err
	}
	if err := write(); err != nil {
		return err
	}
	return insertAIChanges(ctx, tx, c, before, nil)
}

// recordAITeams runs write, which gives findings to teams and returns the
// team each finding did not have before, inside tx, and records it as
// recordAIChange does.
func recordAITeams(ctx context.Context, tx *sql.Tx, c vulnerability.AIChange, write func() (map[string]string, error)) error {
	before, err := lockAIChangeFindings(ctx, tx, c)
	if err != nil {
		return err
	}
	added, err := write()
	if err != nil {
		return err
	}
	return insertAIChanges(ctx, tx, c, before, added)
}

// insertAIChanges records the findings that are not as in before, and those
// that got a team (finding to team).
func insertAIChanges(ctx context.Context, tx *sql.Tx, c vulnerability.AIChange, before string, teams map[string]string) error {
	teamsJSON := []byte("{}")
	if len(teams) > 0 {
		var err error
		if teamsJSON, err = json.Marshal(teams); err != nil {
			return fmt.Errorf("record AI change: teams: %w", err)
		}
	}
	// One record at a time per connection, so changes made side by side join
	// one run.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mcp_ai_changes:' || $1, 0))`,
		c.GrantID.String()); err != nil {
		return fmt.Errorf("record AI change: lock the run: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mcp_ai_changes AS c (tenant_id, user_id, grant_id, client_name, call_id, run_id, reason, finding_id,
			old_status, new_status, old_closure_reason, new_closure_reason,
			old_acceptance_expires_at, new_acceptance_expires_at, old_assignee_id, new_assignee_id,
			tags_added, tags_removed, team_added_id)
		SELECT $1, $2, $3, $4, $5,
			COALESCE((SELECT run_id FROM mcp_ai_changes
				WHERE tenant_id = $1 AND grant_id = $3 AND created_at > now() - $7::interval
				ORDER BY created_at DESC LIMIT 1), $8::uuid),
			$6, f.id,
			b.status, f.status, b.closure_reason, f.closure_reason,
			b.acceptance, f.acceptance_expires_at, b.assignee, f.assigned_to,
			ARRAY(SELECT unnest(COALESCE(f.tags, '{}')) EXCEPT SELECT unnest(b.tags)),
			ARRAY(SELECT unnest(b.tags) EXCEPT SELECT unnest(COALESCE(f.tags, '{}'))),
			($10::jsonb ->> f.id::text)::uuid
		FROM jsonb_to_recordset($9::jsonb) AS b(id uuid, status text, closure_reason text,
			acceptance timestamptz, assignee uuid, tags text[])
		JOIN findings f ON f.id = b.id AND f.tenant_id = $1
		WHERE (f.status, f.closure_reason, f.acceptance_expires_at, f.assigned_to)
				IS DISTINCT FROM (b.status, b.closure_reason, b.acceptance, b.assignee)
			OR NOT (COALESCE(f.tags, '{}') @> b.tags AND b.tags @> COALESCE(f.tags, '{}'))
			OR $10::jsonb ? f.id::text
		ON CONFLICT (tenant_id, call_id, finding_id) DO UPDATE SET
			new_status = EXCLUDED.new_status, new_closure_reason = EXCLUDED.new_closure_reason,
			new_acceptance_expires_at = EXCLUDED.new_acceptance_expires_at, new_assignee_id = EXCLUDED.new_assignee_id,
			team_added_id = COALESCE(EXCLUDED.team_added_id, c.team_added_id),
			-- A tag added by one write and removed by the next is in neither list.
			tags_added = ARRAY(SELECT unnest(c.tags_added || EXCLUDED.tags_added)
				EXCEPT SELECT unnest(c.tags_removed || EXCLUDED.tags_removed)),
			tags_removed = ARRAY(SELECT unnest(c.tags_removed || EXCLUDED.tags_removed)
				EXCEPT SELECT unnest(c.tags_added || EXCLUDED.tags_added))`,
		c.TenantID.String(), c.UserID.String(), c.GrantID.String(), c.ClientName, c.CallID.String(), c.Reason,
		aiRunGap, shared.NewID().String(), before, string(teamsJSON)); err != nil {
		return fmt.Errorf("record AI change: %w", err)
	}
	return nil
}

// lockAIChangeFindings locks the named findings in the global order of
// findings rows and returns, as JSON, what they hold before the write.
func lockAIChangeFindings(ctx context.Context, tx *sql.Tx, c vulnerability.AIChange) (string, error) {
	ids := make([]string, len(c.Findings))
	for i, id := range c.Findings {
		ids[i] = id.String()
	}
	var before string
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(jsonb_agg(to_jsonb(s)), '[]')::text FROM (
			SELECT id, status, closure_reason, acceptance_expires_at AS acceptance, assigned_to AS assignee,
				COALESCE(tags, '{}') AS tags
			FROM findings WHERE tenant_id = $1 AND id = ANY($2::uuid[])
			ORDER BY `+findingLockOrderSQL+`
			FOR NO KEY UPDATE
		) s`, c.TenantID.String(), pq.Array(ids)).Scan(&before)
	if err != nil {
		return "", fmt.Errorf("record AI change: read the findings: %w", err)
	}
	return before, nil
}
