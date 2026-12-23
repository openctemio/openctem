package postgres

// Decisions on code and secret findings and what they were made on
// (docs/architecture/deduplication.md, "Decisions and results without code").
// Every statement is scoped by tenant_id.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// DecidedEvidence returns, for each of the current keys that is a decided code
// or secret finding of the tenant, the hash of the code or the keyed hash of
// the secret that finding is keyed on, "" for one keyed on its line or its
// mask. Served by the (tenant_id, fingerprint) unique index. A stored identity
// that lists no fields counts as keyed on neither.
func (r *FindingRepository) DecidedEvidence(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]string, error) {
	out := map[string]string{}
	if len(fingerprints) == 0 || tenantID.IsZero() {
		return out, nil
	}
	//nolint:gosec // G202: fixed SQL from code constants; values are placeholders
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.fingerprint, COALESCE(jsonb_path_query_first(f.identity_key, '$.fields[*] ? (@.n == "snippet" || @.n == "secret").v') #>> '{}', '')
		FROM findings f
		WHERE f.tenant_id = $1 AND f.fingerprint = ANY($2::text[])
		  AND f.identity_key->>'kind' IN ('`+vulnerability.IdentityKindSAST+`', '`+vulnerability.IdentityKindSecret+`')
		  AND `+vulnerability.DispositionedStatusSQL("f.status"),
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("read decided findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var fp, on string
		if err := rows.Scan(&fp, &on); err != nil {
			return nil, fmt.Errorf("scan decided finding: %w", err)
		}
		out[fp] = on
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read decided findings: %w", err)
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
