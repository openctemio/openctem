package postgres

// A scan that no longer reports a finding proves it fixed only when it ran
// the rules that found it. The run and the last sighting each carry the tool
// block their report declared (version and content releases); when those say
// that other rules ran, the finding stays open, marked no longer reported
// (observation_state) with the reason on its timeline.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ruleContentSQL lists the rule content of a tool block (jsonb: version,
// content[] of name, version, sha256), one text per release. The
// vulnerability databases are not rules: they change every day.
func ruleContentSQL(tool string) string {
	return `ARRAY(SELECT (c->>'name') || ' ' || COALESCE(NULLIF(c->>'sha256', ''), c->>'version', '')
		FROM jsonb_array_elements(CASE WHEN jsonb_typeof(` + tool + `->'content') = 'array' THEN ` + tool + `->'content' ELSE '[]'::jsonb END) c
		WHERE COALESCE(c->>'name', '') NOT IN ('', 'trivy-db', 'trivy-java-db'))`
}

// rulesChangedSQL is true when the run's tool block cur does not show that
// it ran the rules of prev, the tool block of the last sighting: a content
// release of prev is not among cur's, or only one of the two names its
// content. When neither does, the tool version stands in for it, so a runner
// that sends neither closes findings as before. No tool block on one side
// (NULL) says nothing: false.
//
// Dependency findings are not found by rules but by an advisory database,
// so they are never held.
func rulesChangedSQL(source, prev, cur string) string {
	p, c := ruleContentSQL(prev), ruleContentSQL(cur)
	return `(` + source + ` NOT IN ('sca', 'sca_tool', 'container')
		AND ` + prev + ` IS NOT NULL AND ` + cur + ` IS NOT NULL
		AND CASE WHEN ` + p + ` = '{}' AND ` + c + ` = '{}'
			THEN COALESCE(` + prev + `->>'version', '') <> COALESCE(` + cur + `->>'version', '')
			ELSE ` + p + ` = '{}' OR NOT ` + p + ` <@ ` + c + ` END)`
}

// ciRunToolSQL is the tool block of tool $3 on the CI run row alias.
func ciRunToolSQL(alias string) string {
	return `(SELECT tl FROM jsonb_array_elements(` + alias + `.tools) tl WHERE tl->>'name' = ` + ciToolNameSQL("$3::text") + ` LIMIT 1)`
}

// ciLastSightingToolSQL is the tool block of the last push run, other than
// run $4, that reported the fingerprint. A pull request never decides which
// rules found a finding of a branch.
func ciLastSightingToolSQL(fingerprint string) string {
	// OFFSET 0: read the few runs of the fingerprint first. Without it the
	// planner may walk every run of the organization by date instead.
	return `(SELECT ` + ciRunToolSQL("seen") + ` FROM (
			SELECT cr.tools, cr.created_at
			FROM ci_run_findings lf
			JOIN ci_runs cr ON cr.id = lf.run_id AND cr.tenant_id = lf.tenant_id
			WHERE lf.tenant_id = $1 AND lf.fingerprint = ` + fingerprint + ` AND cr.id <> $4
				AND NOT cr.fork AND cr.pull_request = ''
			OFFSET 0) seen
		ORDER BY seen.created_at DESC
		LIMIT 1)`
}

// ciCurrentToolSQL is the tool block of run $4.
var ciCurrentToolSQL = `(SELECT ` + ciRunToolSQL("cr") + ` FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $4)`

// reportToolSQL is the tool block of the tenant's sensor report whose id is
// the text expression reportID.
func reportToolSQL(reportID string) string {
	return `(SELECT rr.header->'tool' FROM ingest_reports rr WHERE rr.tenant_id = $1 AND rr.report_id::text = ` + reportID + ` LIMIT 1)`
}

// sweptOccurrences reads the rows of a branch sweep (finding id, whether it
// was kept because the rules changed), marks the kept findings of the branch
// and returns the ones whose occurrence was marked fixed.
func (r *FindingRepository) sweptOccurrences(ctx context.Context, tenantID, branchID shared.ID, rows *WrittenRows) ([]shared.ID, error) {
	defer func() { _ = rows.Close() }()
	var fixed, kept []shared.ID
	for rows.Next() {
		var (
			s    string
			hold bool
		)
		if err := rows.Scan(&s, &hold); err != nil {
			return nil, fmt.Errorf("scan swept branch occurrence: %w", err)
		}
		id, err := shared.IDFromString(s)
		switch {
		case err != nil:
		case hold:
			kept = append(kept, id)
		default:
			fixed = append(fixed, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return fixed, r.markRulesChanged(ctx, tenantID, branchID, kept)
}

// markRulesChanged marks the findings no longer reported, once each, with the
// reason: the branch's own findings, and on a protected branch also those of
// another branch that no other counting branch has open. The status never
// moves here: a person decides.
func (r *FindingRepository) markRulesChanged(ctx context.Context, tenantID, branchID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	const (
		reason = "rules_changed"
		actor  = "system: branch scan"
		why    = "The scanner's rules changed and no longer report this. It stays open: the scan does not show that it is fixed"
	)
	// The status does not change, so the status trigger writes no timeline
	// entry: write it here, for the findings that just went stale only.
	_, err := r.db.queryIDsWithTransition(ctx, findingTransition{
		Source: reason, Reason: reason, ActorType: "scanner", ActorName: actor, Message: why,
	}, `
		WITH upd AS (
			UPDATE findings f
			SET observation_state = 'stale', updated_at = NOW()
			WHERE f.tenant_id = $1
				AND f.id = ANY($2::uuid[])
				AND (f.branch_id = $3 OR (
					EXISTS (SELECT 1 FROM repository_branches sb WHERE sb.id = $3 AND sb.repository_id = f.asset_id AND (sb.is_default OR sb.is_protected))
					AND NOT EXISTS (SELECT 1 FROM finding_branch_occurrences oo
						JOIN repository_branches ob ON ob.id = oo.branch_id
						WHERE oo.finding_id = f.id AND oo.tenant_id = f.tenant_id AND oo.branch_id <> $3
							AND oo.status = 'open' AND (ob.is_default OR ob.is_protected))))
				AND f.status IN `+staleFromSQL+`
				AND f.observation_state = 'present'
				AND f.source NOT IN `+coverageProtectedSources+`
			RETURNING f.id, f.tenant_id
		), act AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT u.tenant_id, u.id, 'metadata_updated', 'scanner', $4,
			       jsonb_build_object('observation_state', 'stale', 'reason', $5::text), $5::text, $6
			FROM upd u
		)
		SELECT id::text FROM upd`, tenantID.String(), pq.Array(idStrs), branchID.String(), actor, reason, why)
	if err != nil {
		return fmt.Errorf("mark findings whose rules changed: %w", err)
	}
	return nil
}
