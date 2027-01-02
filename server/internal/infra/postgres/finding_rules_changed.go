package postgres

// A scan that no longer reports a finding proves it fixed only when it ran
// the rules that found it. The run and the last sighting each carry the tool
// block their report declared (version and content releases); when those say
// that other rules ran, or that is no longer known, the finding stays open,
// marked no longer reported
// (observation_state) with the reason on its timeline.

import (
	"context"
	"fmt"
	"slices"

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

// Why a finding a scan no longer reports stays open (also the timeline reason).
const (
	keptRulesChanged = "rules_changed" // other rules ran than at its last sighting
	keptRulesUnknown = "rules_unknown" // which rules ran at the last sighting or now is not known
)

// repositoryRulesUnknown is what ruleContentSQL makes of a "repository-rules"
// entry without a digest: the scan ran rules read from the scanned repository
// and could not say which.
const repositoryRulesUnknown = `ARRAY['repository-rules ']`

// rulesKeptSQL is why the run, with tool block cur, does not prove a finding
// of the last sighting's tool block prev fixed, or an empty text when it does:
//
//   - prev or cur ran repository rules it could not name: rules_unknown, also
//     when both say so, as the two may be different rules;
//   - prev is NULL (the row of the last sighting is gone, retention removes
//     them): the rules that found it are not known, rules_unknown;
//   - a content release of prev is not among cur's, or only one of the two
//     names its content: rules_changed. When neither does, the tool version
//     stands in for it.
//
// A row without a tool block is '{}', not NULL: a sensor or runner that never
// sent one closes findings as before, and so does a run that itself left no
// row or block (unless the other side says its rules are not known). Dependency findings are not found by rules but by an advisory
// database, so they are never held.
func rulesKeptSQL(source, prev, cur string) string {
	p, c := ruleContentSQL(prev), ruleContentSQL(cur)
	return `CASE WHEN ` + source + ` IN ('sca', 'sca_tool', 'container') THEN ''
		WHEN ` + repositoryRulesUnknown + ` && (` + p + ` || ` + c + `) THEN '` + keptRulesUnknown + `'
		WHEN COALESCE(` + cur + `, '{}') = '{}' OR ` + prev + ` = '{}' THEN ''
		WHEN ` + prev + ` IS NULL THEN '` + keptRulesUnknown + `'
		WHEN CASE WHEN ` + p + ` = '{}' AND ` + c + ` = '{}'
			THEN COALESCE(` + prev + `->>'version', '') <> COALESCE(` + cur + `->>'version', '')
			ELSE ` + p + ` = '{}' OR NOT ` + p + ` <@ ` + c + ` END THEN '` + keptRulesChanged + `'
		ELSE '' END`
}

// ciRunToolSQL is the tool block of tool $3 on the CI run row alias, '{}' when
// the run has none.
func ciRunToolSQL(alias string) string {
	return `COALESCE((SELECT tl FROM jsonb_array_elements(` + alias + `.tools) tl WHERE tl->>'name' = ` + ciToolNameSQL("$3::text") + ` LIMIT 1), '{}')`
}

// ciPushRunsSQL selects the push runs of run $4's repository other than $4. A
// pull request never decides which rules found a finding of a branch.
const ciPushRunsSQL = `cr.tenant_id = $1 AND cr.id <> $4 AND NOT cr.fork AND cr.pull_request = ''
				AND cr.repository_asset_id = (SELECT repository_asset_id FROM ci_runs WHERE tenant_id = $1 AND id = $4)`

// ciRecentRunsCTE is the newest push runs, read once: they nearly always hold
// the last sighting. The order (time, then id for a tie) is that of
// ciLastSightingToolSQL, so both always name the same run.
var ciRecentRunsCTE = `recent AS MATERIALIZED (
			SELECT cr.id, cr.created_at, cr.branch, ` + ciRunToolSQL("cr") + ` AS tool FROM ci_runs cr
			WHERE ` + ciPushRunsSQL + `
			ORDER BY cr.created_at DESC, cr.id DESC LIMIT 20
		)`

// ciRecentSightingSQL is a column of the last run of ciRecentRunsCTE (alias
// recent) that reported the fingerprint, NULL when none of them did. where is
// a further condition on recent.
func ciRecentSightingSQL(fingerprint, column, where string) string {
	return `(SELECT ` + column + ` FROM recent
		WHERE EXISTS (SELECT 1 FROM ci_run_findings lf WHERE lf.run_id = recent.id AND lf.tenant_id = $1 AND lf.fingerprint = ` + fingerprint + ` OFFSET 0)` + where + `
		ORDER BY recent.created_at DESC, recent.id DESC LIMIT 1)`
}

// ciRecentSightingToolSQL is the tool block of that run.
func ciRecentSightingToolSQL(fingerprint string) string {
	return ciRecentSightingSQL(fingerprint, "recent.tool", "")
}

// ciLastSightingSQL is a column of the last push run (alias seen: id, tools,
// created_at) that reported the fingerprint, NULL when no such run is kept.
// where is a further condition on cr. OFFSET 0: read the runs of the
// fingerprint first; without it the planner may walk every run of the
// organization by date instead.
func ciLastSightingSQL(fingerprint, column, where string) string {
	return `(SELECT ` + column + ` FROM (
			SELECT cr.id, cr.tools, cr.created_at
			FROM ci_run_findings lf
			JOIN ci_runs cr ON cr.id = lf.run_id
			WHERE lf.tenant_id = $1 AND lf.fingerprint = ` + fingerprint + ` AND ` + ciPushRunsSQL + where + `
			OFFSET 0) seen
		ORDER BY seen.created_at DESC, seen.id DESC
		LIMIT 1)`
}

// ciLastSightingToolSQL is the tool block of that run.
func ciLastSightingToolSQL(fingerprint string) string {
	return ciLastSightingSQL(fingerprint, ciRunToolSQL("seen"), "")
}

// ciCurrentToolSQL is the tool block of run $4.
var ciCurrentToolSQL = `(SELECT ` + ciRunToolSQL("cr") + ` FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $4)`

// reportToolSQL is the tool block of the tenant's sensor report whose id is
// the text expression reportID: '{}' when it carried none, NULL without a row.
func reportToolSQL(reportID string) string {
	return `(SELECT CASE WHEN jsonb_typeof(rr.header->'tool') = 'object' THEN rr.header->'tool' ELSE '{}' END FROM ingest_reports rr WHERE rr.tenant_id = $1 AND rr.report_id::text = ` + reportID + ` LIMIT 1)`
}

// sweptOccurrences reads the rows of a branch sweep (finding id, why it was
// kept or an empty text), marks the kept findings and returns the ones whose
// occurrence was marked fixed.
func (r *FindingRepository) sweptOccurrences(ctx context.Context, tenantID, branchID shared.ID, rows *WrittenRows) ([]shared.ID, error) {
	defer func() { _ = rows.Close() }()
	swept := map[string][]shared.ID{}
	for rows.Next() {
		var s, why string
		if err := rows.Scan(&s, &why); err != nil {
			return nil, fmt.Errorf("scan swept branch occurrence: %w", err)
		}
		if id, err := shared.IDFromString(s); err == nil {
			swept[why] = append(swept[why], id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	var err error
	if swept[""], err = r.reopenKeptOccurrences(ctx, tenantID, branchID, swept[""]); err != nil {
		return nil, err
	}
	for _, why := range []string{keptRulesChanged, keptRulesUnknown, keptFewerScans} {
		if err := r.markRulesKept(ctx, tenantID, branchID, swept[why], why); err != nil {
			return swept[""], err
		}
	}
	if err := r.NoteNotRechecked(ctx, tenantID, map[string][]shared.ID{
		keptChecksChanged: swept[keptChecksChanged], keptChecksUnknown: swept[keptChecksUnknown],
	}); err != nil {
		return swept[""], err
	}
	return swept[""], nil
}

// reopenKeptOccurrences returns fixed without the findings a person started to
// keep open while the sweep ran, whose occurrence on the branch it opens
// again: the sweep read them before the decision was there.
func (r *FindingRepository) reopenKeptOccurrences(ctx context.Context, tenantID, branchID shared.ID, fixed []shared.ID) ([]shared.ID, error) {
	if len(fixed) == 0 {
		return fixed, nil
	}
	rows, err := r.db.WriteRows(ctx, `
		UPDATE finding_branch_occurrences o
		SET status = 'open', resolved_at = NULL, resolved_reason = NULL, updated_at = NOW()
		FROM findings f
		WHERE o.tenant_id = $1 AND o.branch_id = $2 AND o.finding_id = ANY($3::uuid[]) AND o.status = 'auto_fixed'
			AND f.tenant_id = $1 AND f.id = o.finding_id AND `+keptOpenSQL("f")+`
		RETURNING o.finding_id::text`, tenantID.String(), branchID.String(), pq.Array(proposalIDStrings(fixed)))
	if err != nil {
		return nil, fmt.Errorf("reopen kept branch occurrences: %w", err)
	}
	defer func() { _ = rows.Close() }()
	kept, err := scanIDs(rows.Rows)
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("reopen kept branch occurrences: %w", err)
	}
	return slices.DeleteFunc(fixed, func(id shared.ID) bool { return slices.Contains(kept, id) }), nil
}

// markRulesKept marks the findings no longer reported, once each, with the
// reason: the branch's own findings, and on a protected branch also those of
// another branch that no other counting branch has open. The status never
// moves here: a person decides.
func (r *FindingRepository) markRulesKept(ctx context.Context, tenantID, branchID shared.ID, ids []shared.ID, reason string) error {
	if len(ids) == 0 {
		return nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	const actor = "system: branch scan"
	why := "The scanner's rules changed and no longer report this. It stays open: the scan does not show that it is fixed"
	again := ""
	switch reason {
	case keptRulesUnknown:
		why = "The scan no longer reports this, and it is not known whether it ran the rules that found it. It stays open: the scan does not show that it is fixed"
	case keptFewerScans:
		why = "Fewer scans of this kind ran than when it was last reported. It stays open."
		// Not a line for every time the job comes and goes.
		again = `
			WHERE NOT EXISTS (SELECT 1 FROM finding_activities fa WHERE fa.tenant_id = u.tenant_id AND fa.finding_id = u.id
				AND fa.changes->>'reason' = $5::text AND fa.created_at > NOW() - interval '30 days')`
	}
	// The status does not change, so the status trigger writes no timeline
	// entry: write it here, for the findings that just went stale only.
	_, err := r.db.queryIDsWithTransition(ctx, findingTransition{
		Source: reason, Reason: reason, ActorType: fileCloseActorType, ActorName: actor, Message: why,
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
			FROM upd u`+again+`
		)
		SELECT id::text FROM upd`, tenantID.String(), pq.Array(idStrs), branchID.String(), actor, reason, why)
	if err != nil {
		return fmt.Errorf("mark findings whose rules changed: %w", err)
	}
	return nil
}
