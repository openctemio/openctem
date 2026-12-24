package postgres

// Decisions and what they were made on (docs/architecture/deduplication.md,
// "What a decision was made on").
// Every statement is scoped by tenant_id.

import (
	"context"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// StoredEvidence returns, for each of the current keys that is a decided code
// or secret finding, a web finding or a decided finding without an identity
// tuple of the tenant, what that finding was found on. Served by the
// (tenant_id, fingerprint) unique index and the primary key of
// finding_web_locations. A stored identity that lists no fields counts as
// keyed on nothing.
func (r *FindingRepository) StoredEvidence(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.StoredEvidence, error) {
	out := map[string]vulnerability.StoredEvidence{}
	if len(fingerprints) == 0 || tenantID.IsZero() {
		return out, nil
	}
	decided := vulnerability.DispositionedStatusSQL("f.status")
	//nolint:gosec // G202: fixed SQL from code constants; values are placeholders
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.fingerprint, (`+decided+`), f.identity_key IS NOT NULL,
			COALESCE(jsonb_path_query_first(f.identity_key, '$.fields[*] ? (@.n == "snippet" || @.n == "secret" || @.n == "`+vulnerability.IdentityFieldWeakParameter+`").v') #>> '{}', ''),
			COALESCE(jsonb_path_query_first(f.identity_key, '$.fields[*] ? (@.n == "params").v') #>> '{}', ''),
			COALESCE(w.param_location, ''), COALESCE(w.param_name, '')
		FROM findings f
		LEFT JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
		WHERE f.tenant_id = $1 AND f.fingerprint = ANY($2::text[])
		  AND (f.identity_key->>'kind' = '`+vulnerability.IdentityKindDAST+`'
		    OR ((f.identity_key IS NULL OR f.identity_key->>'kind' IN ('`+vulnerability.IdentityKindSAST+`', '`+vulnerability.IdentityKindSecret+`'))
		      AND `+decided+`))`,
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("read stored evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			fp, names, place, name string
			e                      vulnerability.StoredEvidence
		)
		if err := rows.Scan(&fp, &e.Decided, &e.Keyed, &e.On, &names, &place, &name); err != nil {
			return nil, fmt.Errorf("scan stored evidence: %w", err)
		}
		e.Shown = vulnerability.WeakParameter(place, name)
		e.OneName = names != "" && !strings.Contains(names, ",")
		out[fp] = e
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read stored evidence: %w", err)
	}
	return out, nil
}

// LinkSeparateFindings writes, on the timeline of each new finding and of the
// stored finding it was kept apart from, an entry that names the other one. A
// finding that is not decided was stored for another weak parameter.
func (r *FindingRepository) LinkSeparateFindings(ctx context.Context, tenantID shared.ID, pairs []vulnerability.SeparateFinding) error {
	if len(pairs) == 0 || tenantID.IsZero() {
		return nil
	}
	ids, fps := make([]string, len(pairs)), make([]string, len(pairs))
	for i, p := range pairs {
		ids[i], fps[i] = p.FindingID.String(), p.StoredFingerprint
	}
	if _, err := r.db.ExecContext(ctx, `
		WITH pairs AS (
			SELECT n.id AS new_id, d.id AS stored_id, d.status AS stored_status, (`+vulnerability.DispositionedStatusSQL("d.status")+`) AS decided,
				COALESCE(n.file_path, '') || COALESCE(':' || NULLIF(n.start_line, 0), '') AS new_place,
				COALESCE(d.file_path, '') || COALESCE(':' || NULLIF(d.start_line, 0), '') AS stored_place
			FROM unnest($2::uuid[], $3::text[]) AS i(id, fp)
			JOIN findings n ON n.tenant_id = $1 AND n.id = i.id
			JOIN findings d ON d.tenant_id = $1 AND d.fingerprint = i.fp AND d.id <> n.id
		)
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
		SELECT $1, e.finding_id, '`+string(vulnerability.ActivityLinked)+`', 'system', 'system: ingest',
			jsonb_strip_nulls(jsonb_build_object('linked_finding_id', e.other_id, 'reason', 'maybe_same', 'decided_status', e.decided_status)),
			'auto', e.message
		FROM (
			SELECT new_id AS finding_id, stored_id AS other_id, CASE WHEN decided THEN stored_status END AS decided_status,
				CASE WHEN decided THEN 'the decided finding at ' || stored_place || '. It may be the same problem; its decision does not cover this one'
				ELSE 'the finding at ' || stored_place || ', which is about another parameter of this address' END AS message
			FROM pairs
			UNION ALL
			SELECT stored_id, new_id, CASE WHEN decided THEN stored_status END,
				CASE WHEN decided THEN 'the new finding at ' || new_place || '. It may be the same problem; this decision does not cover it'
				ELSE 'the new finding at ' || new_place || ', which is about another parameter of this address' END
			FROM pairs
		) e`, tenantID.String(), pq.Array(ids), pq.Array(fps)); err != nil {
		return fmt.Errorf("link separate findings: %w", err)
	}
	return nil
}
