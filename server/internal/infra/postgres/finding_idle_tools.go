package postgres

// Findings only an idle tool still sees (docs/specs/
// closing-with-several-tools.md): every tool that still runs on the asset no
// longer sees the finding, and the others have had no run there for a long
// time. Nothing closes by itself; a person decides in Ready to close.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// idleToolBranchSQL is true when the finding row alias has no branch, or is on
// the only default branch of its repository and open on no other branch that
// counts: the rule of proposalBranchSQL, so nothing is proposed that Ready to
// close would not list.
func idleToolBranchSQL(alias string) string {
	return `(` + alias + `.branch_id IS NULL OR (` + alias + `.branch_id = ` + defaultBranchIDSQL(alias+".asset_id") + `
		AND ` + oneDefaultBranchSQL(alias+".asset_id") + `
		AND NOT ` + openOnOtherCountingBranchSQL(alias) + `))`
}

// idleToolFindingsSQL selects the findings, up to $3 after id $2 (or, with
// $4, among those ids), whose live tools all had their last run on the asset
// before $1. A tool's last run is the newest of: its report or clean run on
// any finding of the asset, a CI run of the repository that had the tool, and
// a command of the tool for a target of the command that saw the finding,
// whatever came of it.
var idleToolFindingsSQL = `
	WITH cand AS MATERIALIZED (
		SELECT f.id, f.tenant_id, f.asset_id FROM findings f
		WHERE f.id > $2::uuid AND ($4::uuid[] IS NULL OR f.id = ANY($4::uuid[]))
			AND ` + autoCloseableSQL("f") + `
			AND f.source NOT IN ` + coverageProtectedSources + `
			AND NOT ` + secretFindingSQL("f") + `
			AND EXISTS (SELECT 1 FROM finding_source_records sr WHERE sr.tenant_id = f.tenant_id AND sr.finding_id = f.id AND sr.stale_reason = 'not_seen')
			AND EXISTS (SELECT 1 FROM finding_source_records sr WHERE sr.tenant_id = f.tenant_id AND sr.finding_id = f.id AND sr.stale_at IS NULL AND sr.tool NOT LIKE 'edge:%')
			AND NOT EXISTS (SELECT 1 FROM finding_source_records sr WHERE sr.tenant_id = f.tenant_id AND sr.finding_id = f.id
				AND sr.stale_at IS NULL AND sr.tool NOT LIKE 'edge:%' AND sr.last_seen_at >= $1)
			AND EXISTS (` + toolRecordSQL("f", "COALESCE(f.last_seen_tool, f.tool_name, '')") + `)
			AND NOT ` + onUnscannedAssetSQL("f") + `
			AND ` + idleToolBranchSQL("f") + `
			-- Not again while one waits, nor after a person kept it open.
			AND ($4::uuid[] IS NOT NULL OR NOT EXISTS (SELECT 1 FROM finding_closure_proposals p WHERE p.tenant_id = f.tenant_id AND p.finding_id = f.id
				AND (p.state = 'pending' OR (p.state = 'dismissed' AND p.decided_at >= COALESCE(f.last_seen_at, f.created_at)))))
		ORDER BY f.id LIMIT $3
	), live AS MATERIALIZED (
		SELECT c.id, c.tenant_id, c.asset_id, st.tool FROM cand c JOIN findings f ON f.tenant_id = c.tenant_id AND f.id = c.id
		CROSS JOIN LATERAL (` + seeingToolsSQL("f") + `) st
	), asset_runs AS MATERIALIZED (
		SELECT t.tenant_id, t.asset_id, t.tool, GREATEST(
			(SELECT max(GREATEST(ar.last_seen_at, CASE WHEN ar.stale_reason = 'not_seen' THEN ar.stale_at END))
				FROM findings af JOIN finding_source_records ar ON ar.tenant_id = af.tenant_id AND ar.finding_id = af.id
				WHERE af.tenant_id = t.tenant_id AND af.asset_id = t.asset_id AND ` + sameToolSQL("ar.tool") + ` = t.tool),
			(SELECT max(cr.created_at) FROM ci_runs cr WHERE cr.tenant_id = t.tenant_id AND cr.repository_asset_id = t.asset_id
				AND EXISTS (SELECT 1 FROM jsonb_array_elements(cr.tools) ct WHERE ` + sameToolSQL("ct->>'name'") + ` = t.tool))
		) AS last_run
		FROM (SELECT DISTINCT tenant_id, asset_id, tool FROM live) t
	), idle AS (
		SELECT l.id, l.tenant_id, l.tool, GREATEST(a.last_run, (
			SELECT max(nc.created_at) FROM finding_sightings sg
			JOIN commands lc ON lc.tenant_id = sg.tenant_id AND lc.id = sg.last_command_id
			CROSS JOIN LATERAL (SELECT ARRAY(
				SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(lc.payload->'targets') = 'array' THEN lc.payload->'targets' ELSE '[]'::jsonb END)
				UNION SELECT lc.payload->>'target' WHERE lc.payload->>'target' <> '') AS targets) lt
			JOIN commands nc ON nc.tenant_id = lc.tenant_id AND nc.created_at >= $1
				AND ` + sameToolSQL("COALESCE(NULLIF(nc.payload->>'scanner', ''), NULLIF(nc.payload->>'preferred_tool', ''), '')") + ` = l.tool
				AND (nc.payload->'targets' ?| lt.targets OR nc.payload->>'target' = ANY(lt.targets))
			WHERE sg.tenant_id = l.tenant_id AND sg.finding_id = l.id AND ` + sameToolSQL("sg.tool") + ` = l.tool
		)) AS last_run
		FROM live l JOIN asset_runs a ON a.tenant_id = l.tenant_id AND a.asset_id = l.asset_id AND a.tool = l.tool
	)
	SELECT c.id::text, c.tenant_id::text, COALESCE(bool_and(i.last_run < $1), false),
		ARRAY(SELECT DISTINCT ` + sameToolSQL("sr.tool") + ` FROM finding_source_records sr
			WHERE sr.tenant_id = c.tenant_id AND sr.finding_id = c.id AND sr.stale_reason = 'not_seen' ORDER BY 1),
		COALESCE(jsonb_agg(jsonb_build_object('tool', i.tool, 'last_run', i.last_run) ORDER BY i.tool) FILTER (WHERE i.tool IS NOT NULL), '[]')
	FROM cand c LEFT JOIN idle i ON i.id = c.id
	GROUP BY c.id, c.tenant_id
	ORDER BY c.id`

// IdleToolFindingsForPlatform returns, of all organizations, the next open
// findings (at most limit are looked at, after the id after) that a tool no
// longer sees and that are otherwise seen only by tools without a run on the
// asset since before. next is the id to go on from, zero at the end.
func (r *FindingRepository) IdleToolFindingsForPlatform(ctx context.Context, before time.Time, after shared.ID, limit int) (found []vulnerability.IdleToolFinding, next shared.ID, err error) {
	found, last, seen, err := r.idleToolFindings(ctx, before, after, limit, nil)
	if err != nil || seen < limit {
		return found, shared.ID{}, err
	}
	return found, last, nil
}

func (r *FindingRepository) idleToolFindings(ctx context.Context, before time.Time, after shared.ID, limit int, only any) (found []vulnerability.IdleToolFinding, last shared.ID, seen int, err error) {
	rows, err := r.db.QueryContext(ctx, idleToolFindingsSQL, before, after.String(), limit, only)
	if err != nil {
		return nil, last, 0, fmt.Errorf("findings only an idle tool sees: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id, tenant string
			allIdle    bool
			f          vulnerability.IdleToolFinding
			idle       []byte
		)
		if err := rows.Scan(&id, &tenant, &allIdle, pq.Array(&f.Stopped), &idle); err != nil {
			return nil, last, 0, fmt.Errorf("scan a finding only an idle tool sees: %w", err)
		}
		if f.FindingID, err = shared.IDFromString(id); err != nil {
			return nil, last, 0, err
		}
		if f.TenantID, err = shared.IDFromString(tenant); err != nil {
			return nil, last, 0, err
		}
		seen, last = seen+1, f.FindingID
		if !allIdle {
			continue
		}
		if err := json.Unmarshal(idle, &f.Idle); err != nil {
			return nil, last, 0, fmt.Errorf("read the idle tools of a finding: %w", err)
		}
		found = append(found, f)
	}
	return found, last, seen, rows.Err()
}

// idleProposalBatch bounds one statement of the withdrawal.
const idleProposalBatch = 200

// WithdrawIdleToolProposalsForPlatform cancels the pending proposals of
// IdleToolFindingsForPlatform that no longer hold: the idle tool ran on the
// asset again, or another tool sees the finding.
func (r *FindingRepository) WithdrawIdleToolProposalsForPlatform(ctx context.Context, before time.Time) (int, error) {
	withdrawn := 0
	after := shared.ID{}.String()
	for {
		var ids []string
		if err := r.db.QueryRowContext(ctx, `SELECT ARRAY(SELECT finding_id::text FROM finding_closure_proposals
			WHERE state = 'pending' AND evidence->>'reason' = $1 AND finding_id > $2::uuid ORDER BY finding_id LIMIT $3)`,
			vulnerability.ClosureReasonOtherToolsIdle, after, idleProposalBatch).Scan(pq.Array(&ids)); err != nil {
			return withdrawn, fmt.Errorf("pending idle tool proposals: %w", err)
		}
		if len(ids) == 0 {
			return withdrawn, nil
		}
		after = ids[len(ids)-1]
		hold, _, _, err := r.idleToolFindings(ctx, before, shared.ID{}, len(ids), pq.Array(ids))
		if err != nil {
			return withdrawn, err
		}
		keep := make([]string, len(hold))
		for i, f := range hold {
			keep[i] = f.FindingID.String()
		}
		res, err := r.db.ExecContext(ctx, `UPDATE finding_closure_proposals SET state = 'canceled', decided_at = now()
			WHERE state = 'pending' AND evidence->>'reason' = $1 AND finding_id = ANY($2::uuid[]) AND finding_id <> ALL($3::uuid[])`,
			vulnerability.ClosureReasonOtherToolsIdle, pq.Array(ids), pq.Array(keep))
		if err != nil {
			return withdrawn, fmt.Errorf("withdraw idle tool proposals: %w", err)
		}
		n, _ := res.RowsAffected()
		withdrawn += int(n)
		if len(ids) < idleProposalBatch {
			return withdrawn, nil
		}
	}
}
