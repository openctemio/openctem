package postgres

// Who set a finding's classification (findings.detail_origins), and the
// rules that keep a person's values when a source reports the finding again
// (docs/specs/person-values-survive-scan.md). Finding.EnrichFrom applies them
// on the enrichment path; the SQL below is the same rule for the insert that
// meets a stored finding.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const detailOriginsColumn = "detail_origins"

func detailOriginsArg(f *vulnerability.Finding) (any, error) {
	o := f.DetailOrigins()
	if len(o) == 0 {
		return nil, nil //nolint:nilnil // no origins is a NULL column, not an error
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal detail origins: %w", err)
	}
	return string(b), nil
}

func restoreDetailOrigins(f *vulnerability.Finding, raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	var o vulnerability.DetailOrigins
	if err := json.Unmarshal(raw, &o); err != nil {
		return fmt.Errorf("failed to read detail origins of finding %s: %w", f.ID(), err)
	}
	f.RestoreDetailOrigins(o)
	return nil
}

// classificationEditsSQL reads what people changed in the classification of
// the given findings (VulnerabilityService.recordClassification), oldest first.
const classificationEditsSQL = `
	SELECT finding_id::text, COALESCE(actor_id::text, ''), created_at, changes
	FROM finding_activities
	WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[])
	  AND activity_type = 'metadata_updated' AND actor_type = 'user' AND changes->>'field' = 'classification'
	ORDER BY created_at, id`

// adoptClassificationHistory marks the values people set before origins were
// stored: one read for the findings of a batch whose report would change a
// classification without an origin, none when there is no such finding.
func (r *FindingRepository) adoptClassificationHistory(ctx context.Context, tx *sql.Tx, tenantID shared.ID,
	existing []*vulnerability.Finding, newByFP map[string]*vulnerability.Finding,
) error {
	var ids []string
	byID := map[string]*vulnerability.Finding{}
	for _, f := range existing {
		if in, ok := newByFP[f.Fingerprint()]; ok && f.NeedsClassificationHistory(in) {
			ids = append(ids, f.ID().String())
			byID[f.ID().String()] = f
		}
	}
	return adoptClassificationEdits(ctx, tx, tenantID.String(), ids, byID)
}

// adoptClassificationEdits reads the classification edits of the findings ids
// and gives each finding its marks (Finding.AdoptClassificationHistory).
func adoptClassificationEdits(ctx context.Context, tx *sql.Tx, tenantID string, ids []string, byID map[string]*vulnerability.Finding) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, classificationEditsSQL, tenantID, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("read classification history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	edits := map[string][]vulnerability.ClassificationEdit{}
	for rows.Next() {
		var (
			id      string
			changes []byte
			e       vulnerability.ClassificationEdit
		)
		if err := rows.Scan(&id, &e.User, &e.At, &changes); err != nil {
			return fmt.Errorf("read classification history: %w", err)
		}
		if err := json.Unmarshal(changes, &e); err != nil {
			// One entry of an unknown shape must not stop the import.
			slog.WarnContext(ctx, "a classification entry of the timeline is not readable", "finding_id", id, "error", err)
			continue
		}
		edits[id] = append(edits[id], e)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read classification history: %w", err)
	}
	for id, list := range edits {
		byID[id].AdoptClassificationHistory(list)
	}
	return nil
}

// recordScoreReplacements writes one timeline entry for every finding whose
// score a source replaced for the first time, in one statement.
func recordScoreReplacements(ctx context.Context, tx *sql.Tx, tenantID shared.ID,
	replaced map[string]*vulnerability.ScoreReplacement, tools map[string]string, landed map[string]bool,
) error {
	var ids, names, changes []string
	for id, s := range replaced {
		if !landed[id] {
			continue
		}
		b, err := json.Marshal(map[string]any{"field": "score_replaced",
			"old_cvss_score": s.OldScore, "new_cvss_score": s.NewScore,
			"old_cvss_vector": s.OldVector, "new_cvss_vector": s.NewVector})
		if err != nil {
			return fmt.Errorf("record replaced score: %w", err)
		}
		ids, names, changes = append(ids, id), append(names, tools[id]), append(changes, string(b))
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source)
		SELECT $1, i.id, 'metadata_updated', 'scanner', i.name, i.changes::jsonb, 'auto'
		FROM unnest($2::uuid[], $3::text[], $4::text[]) AS i(id, name, changes)`,
		tenantID.String(), pq.Array(ids), pq.Array(names), pq.Array(changes)); err != nil {
		return fmt.Errorf("record replaced scores: %w", err)
	}
	return nil
}

// inheritPersonDetails keeps what a person set on a finding that is merged
// into another (Finding.InheritPersonDetails), and writes into the survivor's
// timeline what it took and what it left on the merged one. Older edits of
// both get their marks first, so it runs before the merged finding's timeline
// moves to the survivor: afterwards nobody can tell whose edit it was.
func inheritPersonDetails(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	byID, err := findingsForMerge(ctx, tx, tenantID, survivorID, loserID)
	if err != nil {
		return err
	}
	survivor, loser := byID[survivorID], byID[loserID]
	if survivor == nil || loser == nil {
		return fmt.Errorf("read merged details: finding %s or %s is gone", survivorID, loserID)
	}
	before, err := detailOriginsArg(survivor)
	if err != nil {
		return err
	}
	if err := adoptClassificationEdits(ctx, tx, tenantID, []string{survivorID, loserID}, byID); err != nil {
		return err
	}
	changes := survivor.InheritPersonDetails(loser)
	origins, err := detailOriginsArg(survivor)
	if err != nil {
		return err
	}
	if origins != before {
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings SET cve_id = $3, vulnerability_id = $4, cvss_score = $5, cvss_vector = $6, cwe_ids = $7, owasp_ids = $8,
				detail_origins = $9::jsonb
			WHERE tenant_id = $1 AND id = $2`,
			tenantID, survivorID, nullString(survivor.CVEID()), nullID(survivor.VulnerabilityID()), nullFloat64(survivor.CVSSScore()),
			nullString(survivor.CVSSVector()), pq.Array(survivor.CWEIDs()), pq.Array(survivor.OWASPIDs()), origins); err != nil {
			return fmt.Errorf("keep merged details: %w", err)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	changes["field"], changes["merged_from"] = "merged_details", loserID
	doc, err := json.Marshal(changes)
	if err != nil {
		return fmt.Errorf("record merged details: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes, source)
		VALUES ($1, $2, 'metadata_updated', 'system', $3::jsonb, 'auto')`, tenantID, survivorID, string(doc)); err != nil {
		return fmt.Errorf("record merged details: %w", err)
	}
	return nil
}

// findingsForMerge reads and locks the two findings of a merge.
func findingsForMerge(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) (map[string]*vulnerability.Finding, error) {
	r := &FindingRepository{} // reads through tx only
	rows, err := tx.QueryContext(ctx, r.selectQueryForEnrichment()+`
		WHERE tenant_id = $1 AND id = ANY($2::uuid[]) ORDER BY `+findingLockOrderSQL+` FOR UPDATE`, tenantID, pq.Array([]string{survivorID, loserID}))
	if err != nil {
		return nil, fmt.Errorf("read merged details: %w", err)
	}
	defer func() { _ = rows.Close() }()
	byID := map[string]*vulnerability.Finding{}
	for rows.Next() {
		f, err := r.scanFindingFromRows(rows)
		if err != nil {
			return nil, fmt.Errorf("read merged details: %w", err)
		}
		byID[f.ID().String()] = f
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read merged details: %w", err)
	}
	return byID, nil
}

// enteredByPersonSQL is Finding.EnteredByPerson for the stored row.
const enteredByPersonSQL = `(findings.source IN ` + vulnerability.PersonOwnedSourcesSQL + ` OR COALESCE(findings.ingest_channel::text, '') = 'manual')`

// classifiedByPersonSQL: a person edited the classification at some time.
// It stands for a missing origin on the insert path, where the stored value
// is then kept: the next enrichment decides from the entry itself.
// The joined empty text keeps the index of all activity types out of the plan: it
// would be read for every row, and it grows with the installation. The
// finding's own entries are few.
const classifiedByPersonSQL = `EXISTS (SELECT 1 FROM finding_activities fa
						WHERE fa.tenant_id = findings.tenant_id AND fa.finding_id = findings.id
						  AND fa.activity_type || '' = 'metadata_updated' AND fa.actor_type = 'user' AND fa.changes->>'field' = 'classification')`

// personDecidedSQL is Finding.personDecided for the stored row; present is
// the SQL condition that the detail has a value.
func personDecidedSQL(detail, present string) string {
	origin := `findings.detail_origins->'` + detail + `'`
	return `(CASE WHEN ` + origin + ` IS NOT NULL THEN ` + origin + `->>'by' = '` + vulnerability.OriginPerson + `'
						ELSE (` + present + ` AND ` + enteredByPersonSQL + `) OR e.edited END)`
}

// The changes an incoming row would make to the stored classification.
const (
	fillsCVESQL   = `COALESCE(findings.cve_id, '') = '' AND COALESCE(EXCLUDED.cve_id, '') <> ''`
	higherCVSSSQL = `EXCLUDED.cvss_score IS NOT NULL AND (findings.cvss_score IS NULL OR EXCLUDED.cvss_score > findings.cvss_score)`
)

func newEntriesSQL(col string) string {
	return `NOT COALESCE(EXCLUDED.` + col + `, '{}'::text[]) <@ COALESCE(findings.` + col + `, '{}'::text[])`
}

// reportedListSQL merges a list column: the stored entries in their order,
// then the incoming ones a person did not remove.
func reportedListSQL(col, detail string) string {
	origin := `findings.detail_origins->'` + detail + `'`
	return `CASE WHEN NOT (` + newEntriesSQL(col) + `) OR (` + origin + ` IS NULL AND c.edited) THEN findings.` + col + `
				ELSE COALESCE((SELECT array_agg(m.v ORDER BY m.ord) FROM (
					SELECT u.v, min(u.ord) AS ord
					FROM unnest(COALESCE(findings.` + col + `, '{}'::text[]) || COALESCE(EXCLUDED.` + col + `, '{}'::text[]))
						WITH ORDINALITY AS u(v, ord)
					WHERE u.ord <= COALESCE(cardinality(findings.` + col + `), 0)
					   OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(` + origin + `->'removed') AS gone(v)
							WHERE lower(gone.v) = lower(u.v))
					GROUP BY u.v
					ORDER BY min(u.ord)
					LIMIT 500
				) m), '{}'::text[]) END`
}

// classificationConflictSQL is Finding.enrichClassification for the insert
// that meets a stored finding, with the columns computed for its CVE. All of
// them are one assignment, so that a row reads its timeline at most once
// (e.edited), and only when the report would change its classification:
//
//   - c.keeps_cve: the stored row keeps its CVE, or its lack of one, against
//     the incoming row, so what was computed for the incoming CVE does not
//     belong to it.
//   - c.score_rises: the incoming score replaces the stored one.
//
// The incoming priority class was computed from the reported severity: a
// finding with a severity override keeps its own (the finding-priority worker
// recomputes it from the effective one).
func classificationConflictSQL() string {
	bound := func(col string) string {
		return `CASE WHEN c.keeps_cve THEN findings.` + col + ` ELSE EXCLUDED.` + col + ` END`
	}
	class := func(col string) string {
		return `CASE WHEN c.keeps_cve OR findings.priority_class_override OR findings.severity_overridden_at IS NOT NULL
					THEN findings.` + col + ` ELSE EXCLUDED.` + col + ` END`
	}
	return `(vulnerability_id, epss_score, epss_percentile, is_in_kev, kev_due_date, priority_class, priority_class_reason,
				` + findingExploitFeedColumnsSQL + `, cvss_score, cvss_vector, cve_id, cwe_ids, owasp_ids) = (SELECT
				CASE WHEN c.keeps_cve THEN findings.vulnerability_id ELSE COALESCE(EXCLUDED.vulnerability_id, findings.vulnerability_id) END,
				` + bound("epss_score") + `,
				` + bound("epss_percentile") + `,
				` + bound("is_in_kev") + `,
				` + bound("kev_due_date") + `,
				` + class("priority_class") + `,
				` + class("priority_class_reason") + `,
				` + findingExploitFeedConflictValues("c.keeps_cve") + `,
				CASE WHEN c.score_rises THEN EXCLUDED.cvss_score ELSE findings.cvss_score END,
				CASE WHEN c.score_rises THEN EXCLUDED.cvss_vector ELSE findings.cvss_vector END,
				CASE WHEN COALESCE(findings.cve_id, '') <> '' OR c.keeps_cve THEN findings.cve_id ELSE EXCLUDED.cve_id END,
				` + reportedListSQL("cwe_ids", vulnerability.DetailCWE) + `,
				` + reportedListSQL("owasp_ids", vulnerability.DetailOWASP) + `
				FROM (SELECT e.edited,
						(findings.cve_id IS DISTINCT FROM EXCLUDED.cve_id AND (COALESCE(findings.cve_id, '') <> ''
							OR ` + personDecidedSQL(vulnerability.DetailCVE, "false") + `)) AS keeps_cve,
						(` + higherCVSSSQL + `
							AND NOT ` + personDecidedSQL(vulnerability.DetailCVSS, "findings.cvss_score IS NOT NULL") + `) AS score_rises
					FROM (SELECT CASE WHEN (` + fillsCVESQL + `) OR (` + higherCVSSSQL + `)
							OR ` + newEntriesSQL("cwe_ids") + ` OR ` + newEntriesSQL("owasp_ids") + `
						THEN ` + classifiedByPersonSQL + ` ELSE false END AS edited OFFSET 0) e
					OFFSET 0) c)`
}

// adviceConflictSQL is Finding.enrichAdvice for the insert that meets a stored
// finding: advice about the place wins over a rule's text, the first
// reporting tool refreshes its own, and the rest of the object stays.
const adviceConflictSQL = `CASE
				WHEN COALESCE(EXCLUDED.remediation->>'recommendation', '') = '' THEN COALESCE(findings.remediation, EXCLUDED.remediation)
				WHEN findings.remediation IS NULL THEN EXCLUDED.remediation
				WHEN CASE
					WHEN COALESCE(findings.remediation->>'recommendation', '') = '' THEN true
					WHEN COALESCE(findings.remediation->>'from_rule', 'false') <> COALESCE(EXCLUDED.remediation->>'from_rule', 'false')
						THEN COALESCE(findings.remediation->>'from_rule', 'false') = 'true'
					ELSE ` + primaryToolSQL + ` END
				THEN (findings.remediation - 'from_rule') || jsonb_build_object('recommendation', EXCLUDED.remediation->'recommendation')
					|| CASE WHEN EXCLUDED.remediation->>'from_rule' = 'true' THEN '{"from_rule": true}'::jsonb ELSE '{}'::jsonb END
				ELSE findings.remediation END`
