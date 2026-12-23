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

// DecidedSASTKeys returns, for each of the current keys that is a decided code
// finding of the tenant, what that finding is keyed on. Served by the
// (tenant_id, fingerprint) unique index.
func (r *FindingRepository) DecidedSASTKeys(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.DecidedSASTKey, error) {
	out := map[string]vulnerability.DecidedSASTKey{}
	if len(fingerprints) == 0 || tenantID.IsZero() {
		return out, nil
	}
	// The siblings are counted once per rule and file, not once per finding.
	//nolint:gosec // G202: fixed SQL from code constants; values are placeholders
	rows, err := r.db.QueryContext(ctx, `
		WITH decided AS MATERIALIZED (
			SELECT f.fingerprint, f.asset_id, f.rule_id, COALESCE(f.file_path, '') AS path,
				`+sastKeyHasSQL("f", "snippet")+` AS code_keyed
			FROM findings f
			WHERE f.tenant_id = $1 AND f.fingerprint = ANY($2::text[])
			  AND f.identity_key->>'kind' = '`+vulnerability.IdentityKindSAST+`'
			  AND `+vulnerability.DispositionedStatusSQL("f.status")+`
		), siblings AS (
			SELECT s.asset_id, s.rule_id, COALESCE(s.file_path, '') AS path, count(*) AS n
			FROM findings s
			WHERE s.tenant_id = $1
			  AND s.asset_id = ANY(ARRAY(SELECT DISTINCT asset_id FROM decided WHERE NOT code_keyed))
			  AND (s.asset_id, s.rule_id, COALESCE(s.file_path, '')) IN
			      (SELECT asset_id, rule_id, path FROM decided WHERE NOT code_keyed)
			  AND s.fingerprint NOT LIKE 'dup:%' AND NOT `+vulnerability.FixedStatusSQL("s.status")+`
			  AND `+sastKeyHasSQL("s", "line")+`
			GROUP BY 1, 2, 3
		)
		SELECT d.fingerprint, d.code_keyed, CASE WHEN d.code_keyed THEN 0 ELSE COALESCE(s.n, 0) END
		FROM decided d
		LEFT JOIN siblings s ON s.asset_id = d.asset_id AND s.rule_id = d.rule_id AND s.path = d.path`,
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("read decided code findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			fp string
			k  vulnerability.DecidedSASTKey
		)
		if err := rows.Scan(&fp, &k.CodeKeyed, &k.LineSiblings); err != nil {
			return nil, fmt.Errorf("scan decided code finding: %w", err)
		}
		out[fp] = k
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read decided code findings: %w", err)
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
