package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// Program confidentiality across a merge (RFC-065 §15.3). A program-only
// asset of a private program is hidden from everyone but the program's
// members and the organization's owners, and its findings with it. A merge
// moves the merged asset's findings onto the kept asset and keeps the kept
// asset's program_only, so merging two assets whose confidentiality differs
// either shows a private program's findings to people it hides them from,
// or hides ordinary findings. An automatic merge (canonical names,
// repository identity) therefore never merges such a pair: it raises a
// duplicate review (asset.DuplicateReasonProgramScope) and a person
// decides.

// programScopeSQL lists the ids among $2 whose confidentiality differs from
// the asset $3 (both of tenant $1): another program_only, or, when program
// only, another set of linked private programs.
const programScopeSQL = `
WITH ident AS (
	SELECT a.id, a.program_only,
	       CASE WHEN a.program_only THEN COALESCE((
	           SELECT array_agg(DISTINCT pl.program_id ORDER BY pl.program_id)
	           FROM asset_program_links pl
	           JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
	           WHERE pl.tenant_id = a.tenant_id AND pl.asset_id = a.id AND pp.visibility = 'private'), '{}')
	       ELSE '{}' END AS programs
	FROM assets a
	WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[])
)
SELECT m.id::text FROM ident m JOIN ident k ON k.id = $3::uuid
WHERE m.id <> k.id
  AND (m.program_only IS DISTINCT FROM k.program_only OR m.programs IS DISTINCT FROM k.programs)`

// programScopeDiffers returns the ids among mergeIDs whose program
// confidentiality differs from keepID's.
func programScopeDiffers(ctx context.Context, q policyQueryer, tenantID, keepID string, mergeIDs []string) ([]string, error) {
	ids := append([]string{keepID}, mergeIDs...)
	rows, err := q.QueryContext(ctx, programScopeSQL, tenantID, pq.Array(ids), keepID)
	if err != nil {
		return nil, fmt.Errorf("compare program scope: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// raiseProgramScopeReview raises a pending duplicate review proposing to
// merge mergeIDs into keepID (assets of tenantID), for a person to decide;
// a pair already rejected is not raised again.
func raiseProgramScopeReview(ctx context.Context, db *DB, tenantID, keepID string, mergeIDs []string) error {
	rows, err := db.QueryContext(ctx, `SELECT id::text, name, asset_type FROM assets
		WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, tenantID, pq.Array(append([]string{keepID}, mergeIDs...)))
	if err != nil {
		return fmt.Errorf("read assets for review: %w", err)
	}
	defer func() { _ = rows.Close() }()
	names, types := map[string]string{}, map[string]string{}
	for rows.Next() {
		var id, name, typ string
		if err := rows.Scan(&id, &name, &typ); err != nil {
			return err
		}
		names[id], types[id] = name, typ
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, ok := names[keepID]; !ok {
		return nil // deleted meanwhile
	}
	ids := make([]string, 0, len(mergeIDs))
	mergeNames := make([]string, 0, len(mergeIDs))
	for _, id := range mergeIDs {
		if n, ok := names[id]; ok {
			ids = append(ids, id)
			mergeNames = append(mergeNames, n)
		}
	}
	_, err = (&AssetDedupRepository{db: db}).EnqueueIdentityReview(ctx, tenantID, asset.DuplicateReview{
		Reason:         asset.DuplicateReasonProgramScope,
		Evidence:       map[string]any{auditKeyKind: asset.DuplicateReasonProgramScope},
		NormalizedName: names[keepID],
		AssetType:      types[keepID],
		KeepID:         keepID,
		KeepName:       names[keepID],
		MergeIDs:       ids,
		MergeNames:     mergeNames,
	})
	return err
}

// mergedHiddenPrograms returns, for each of the assets about to be merged
// that is hidden from non-members (program-only and linked only to private
// programs), the private programs that hide it. It must run before the merge
// moves the program links to the kept asset; the merge log stores the
// answer (asset_merge_log.merged_hidden_programs) so the merged asset's id
// and name stay hidden from the people the asset was hidden from.
func mergedHiddenPrograms(ctx context.Context, q policyQueryer, tenantID string, mergeIDs []string) (map[string][]string, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT a.id::text, array_agg(pl.program_id::text ORDER BY pl.program_id)
		FROM assets a
		JOIN asset_program_links pl ON pl.tenant_id = a.tenant_id AND pl.asset_id = a.id
		JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
		WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[]) AND a.program_only
		GROUP BY a.id
		HAVING bool_and(pp.visibility = 'private')`, tenantID, pq.Array(mergeIDs))
	if err != nil {
		return nil, fmt.Errorf("read hidden merged assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var id string
		var programs []string
		if err := rows.Scan(&id, pq.Array(&programs)); err != nil {
			return nil, err
		}
		out[id] = programs
	}
	return out, rows.Err()
}

// hiddenProgramsArg is the merged_hidden_programs value of one merged asset
// ('{}' when it was hidden from no one).
func hiddenProgramsArg(hidden map[string][]string, id string) any {
	if p := hidden[id]; len(p) > 0 {
		return pq.Array(p)
	}
	return "{}"
}

// mergeLogHiddenSQL is the condition "the merged asset of merge log row l
// was hidden from user userExpr": every private program that hid it at the
// merge still hides it from them (a deleted program keeps it hidden).
func mergeLogHiddenSQL(l, userExpr string) string {
	return fmt.Sprintf(`(cardinality(%[1]s.merged_hidden_programs) > 0 AND NOT EXISTS (
		SELECT 1 FROM bounty_programs pp
		WHERE pp.tenant_id = %[1]s.tenant_id AND pp.id = ANY(%[1]s.merged_hidden_programs)
		  AND NOT %[2]s))`, l, filterspec.ProgramHiddenSQL("pp", userExpr))
}
