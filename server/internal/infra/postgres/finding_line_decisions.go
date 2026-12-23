package postgres

// Decisions on code findings and the lines they were made on
// (docs/architecture/deduplication.md, "Decisions and results without code").
// Every statement is scoped by tenant_id.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// sastKeyHasSQL is the predicate "alias is a code finding whose identity has
// the field name". Both arguments are code constants.
func sastKeyHasSQL(alias, name string) string {
	return alias + `.identity_key->>'kind' = '` + vulnerability.IdentityKindSAST + `'
		AND ` + alias + `.identity_key->'fields' @> '[{"n":"` + name + `"}]'::jsonb`
}

// lineGroup is the asset, rule and file of a finding.
type lineGroup struct{ asset, rule, path string }

// DecidedSASTKeys returns, for each of the current keys that is a decided code
// finding of the tenant, what that finding is keyed on. Served by the
// (tenant_id, fingerprint) unique index; a second statement counts the other
// findings of the same rule and file, and only when one is keyed on its line.
// A stored identity that lists no fields counts as not keyed on its code.
func (r *FindingRepository) DecidedSASTKeys(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.DecidedSASTKey, error) {
	out := map[string]vulnerability.DecidedSASTKey{}
	if len(fingerprints) == 0 || tenantID.IsZero() {
		return out, nil
	}
	groupOf := map[string]lineGroup{}
	//nolint:gosec // G202: fixed SQL from code constants; values are placeholders
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.fingerprint, f.asset_id::text, COALESCE(f.rule_id, ''), COALESCE(f.file_path, ''), COALESCE(f.branch_id::text, ''),
			COALESCE(`+sastKeyHasSQL("f", "snippet")+`, false)
		FROM findings f
		WHERE f.tenant_id = $1 AND f.fingerprint = ANY($2::text[])
		  AND f.identity_key->>'kind' = '`+vulnerability.IdentityKindSAST+`'
		  AND `+vulnerability.DispositionedStatusSQL("f.status"),
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("read decided code findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			fp string
			g  lineGroup
			k  vulnerability.DecidedSASTKey
		)
		if err := rows.Scan(&fp, &g.asset, &g.rule, &g.path, &k.BranchID, &k.CodeKeyed); err != nil {
			return nil, fmt.Errorf("scan decided code finding: %w", err)
		}
		if k.CodeKeyed {
			k.BranchID = ""
		} else {
			groupOf[fp] = g
		}
		out[fp] = k
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read decided code findings: %w", err)
	}
	if len(groupOf) == 0 {
		return out, nil
	}
	counts, err := r.lineKeyedCounts(ctx, tenantID, groupOf)
	if err != nil {
		return nil, err
	}
	for fp, g := range groupOf {
		out[fp] = vulnerability.DecidedSASTKey{LineSiblings: counts[g], BranchID: out[fp].BranchID}
	}
	return out, nil
}

// lineKeyedCounts counts the unfixed findings keyed on their line per asset,
// rule and file, for the groups named (and possibly others). One pass over the
// findings of those assets and rules, whatever the number of groups.
func (r *FindingRepository) lineKeyedCounts(ctx context.Context, tenantID shared.ID, groupOf map[string]lineGroup) (map[lineGroup]int, error) {
	var assets, rules, paths []string
	seen := map[string]bool{}
	add := func(list *[]string, kind, v string) {
		if !seen[kind+v] {
			seen[kind+v] = true
			*list = append(*list, v)
		}
	}
	for _, g := range groupOf {
		add(&assets, "a", g.asset)
		add(&rules, "r", g.rule)
		add(&paths, "p", g.path)
	}
	//nolint:gosec // G202: fixed SQL from code constants; values are placeholders
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.asset_id::text, s.rule_id, COALESCE(s.file_path, ''), count(*)
		FROM findings s
		WHERE s.tenant_id = $1 AND s.asset_id = ANY($2::uuid[]) AND s.rule_id = ANY($3::text[])
		  AND COALESCE(s.file_path, '') = ANY($4::text[])
		  AND s.fingerprint NOT LIKE 'dup:%' AND NOT `+vulnerability.FixedStatusSQL("s.status")+`
		  AND `+sastKeyHasSQL("s", "line")+`
		GROUP BY 1, 2, 3`,
		tenantID.String(), pq.Array(assets), pq.Array(rules), pq.Array(paths))
	if err != nil {
		return nil, fmt.Errorf("count code findings by line: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[lineGroup]int{}
	for rows.Next() {
		var (
			g lineGroup
			n int
		)
		if err := rows.Scan(&g.asset, &g.rule, &g.path, &n); err != nil {
			return nil, fmt.Errorf("scan code finding count: %w", err)
		}
		out[g] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count code findings by line: %w", err)
	}
	return out, nil
}

// LinkSeparateFindings writes, on the timeline of each new finding and of the
// decided finding it was kept apart from, an entry that names the other one.
func (r *FindingRepository) LinkSeparateFindings(ctx context.Context, tenantID shared.ID, pairs []vulnerability.SeparateFinding) error {
	if len(pairs) == 0 || tenantID.IsZero() {
		return nil
	}
	ids, fps := make([]string, len(pairs)), make([]string, len(pairs))
	for i, p := range pairs {
		ids[i], fps[i] = p.FindingID.String(), p.DecidedFingerprint
	}
	if _, err := r.db.ExecContext(ctx, `
		WITH pairs AS (
			SELECT n.id AS new_id, d.id AS decided_id, d.status AS decided_status,
				COALESCE(n.file_path, '') || ':' || COALESCE(n.start_line, 0) AS new_place,
				COALESCE(d.file_path, '') || ':' || COALESCE(d.start_line, 0) AS decided_place
			FROM unnest($2::uuid[], $3::text[]) AS i(id, fp)
			JOIN findings n ON n.tenant_id = $1 AND n.id = i.id
			JOIN findings d ON d.tenant_id = $1 AND d.fingerprint = i.fp AND d.id <> n.id
		)
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
		SELECT $1, e.finding_id, '`+string(vulnerability.ActivityLinked)+`', 'system', 'system: ingest',
			jsonb_build_object('linked_finding_id', e.other_id, 'reason', 'maybe_same_code', 'decided_status', e.decided_status),
			'auto', e.message
		FROM (
			SELECT new_id AS finding_id, decided_id AS other_id, decided_status,
				'the decided finding at ' || decided_place || '. It may be the same problem; its decision does not cover this one' AS message
			FROM pairs
			UNION ALL
			SELECT decided_id, new_id, decided_status,
				'the new finding at ' || new_place || '. It may be the same problem; this decision does not cover it'
			FROM pairs
		) e`, tenantID.String(), pq.Array(ids), pq.Array(fps)); err != nil {
		return fmt.Errorf("link separate findings: %w", err)
	}
	return nil
}
