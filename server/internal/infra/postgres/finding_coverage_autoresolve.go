package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// Coverage-scoped auto-resolve of non-repository findings: the queries behind
// ingest.Service.EvaluateCommandCoverage.

// secretFindingSQL is true for a leaked-secret finding (by type or source) of
// the table alias. A secret is never closed by a scan that stops seeing it:
// removing it from the branch does not revoke it, and history keeps it.
func secretFindingSQL(alias string) string {
	return "(" + alias + ".finding_type = 'secret' OR " + alias + ".source = 'secret')"
}

// markSecretsNotObserved marks open, present secret findings stale
// (observation_state; the status stays) with a timeline entry. branch is true
// for default-branch (repository) findings. Tenant-scoped; the UPDATE
// re-checks status, type and branch, so a finding someone triaged since the
// candidates were read is left alone.
func (r *FindingRepository) markSecretsNotObserved(ctx context.Context, tenantID shared.ID, ids []shared.ID, message, actor string, branch bool) ([]shared.ID, error) {
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	where := "f.branch_id IS NULL"
	if branch {
		where = "f.branch_id IS NOT NULL"
	}
	// The status does not change, so the status trigger writes no timeline
	// entry: write it here, for the findings that just went stale only.
	out, err := r.db.queryIDsWithTransition(ctx, findingTransition{
		Source: "secret_not_observed", Reason: "secret_not_observed", ActorType: "scanner", ActorName: actor,
		Message: message,
	}, `
		WITH upd AS (
			UPDATE findings f
			SET observation_state = 'stale', updated_at = NOW()
			WHERE f.tenant_id = $1
				AND f.id = ANY($2::uuid[])
				AND `+where+`
				AND f.status IN `+staleFromSQL+`
				AND f.observation_state = 'present'
				AND f.source NOT IN `+coverageProtectedSources+`
				AND `+secretFindingSQL("f")+`
			RETURNING f.id, f.tenant_id
		), act AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT u.tenant_id, u.id, 'metadata_updated', 'scanner', $3,
			       jsonb_build_object('observation_state', 'stale', 'reason', 'secret_not_observed'),
			       'secret_not_observed', $4
			FROM upd u
		)
		SELECT id::text FROM upd`, tenantID.String(), pq.Array(idStrs), actor, message)
	if err != nil {
		return nil, fmt.Errorf("mark secret findings not observed: %w", err)
	}
	return out, nil
}

// coverageProtectedSources are never closed by a scan.
const coverageProtectedSources = vulnerability.PersonOwnedSourcesSQL

// CommandCoverage loads a command's state, the scan profile of the scan that
// queued it, and every v2 report filed under it.
func (r *FindingRepository) CommandCoverage(ctx context.Context, tenantID, commandID shared.ID) (*ingestreport.CommandCoverage, error) {
	c := &ingestreport.CommandCoverage{}
	var (
		result    []byte
		completed sql.NullTime
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT c.type, COALESCE(c.status, ''), c.result, COALESCE(s.profile_id::text, ''), c.completed_at
		FROM commands c
		LEFT JOIN scans s ON s.tenant_id = c.tenant_id AND s.id::text = c.payload->>'scan_id'
		WHERE c.tenant_id = $1 AND c.id = $2`, tenantID.String(), commandID.String(),
	).Scan(&c.CommandType, &c.CommandStatus, &result, &c.ProfileID, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load command coverage: %w", err)
	}
	c.Result = result
	if completed.Valid {
		c.CompletedAt = completed.Time
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT report_id::text, sensor_id, state, tool_name, header, segment_outcomes, touched_asset_ids,
			COALESCE(integrity, ''), failed_at IS NOT NULL
		FROM ingest_reports
		WHERE tenant_id = $1 AND command_id = $2
		ORDER BY received_at`, tenantID.String(), commandID.String())
	if err != nil {
		return nil, fmt.Errorf("load command reports: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			rep              ingestreport.CoverageReport
			sensorID, state  string
			header, outcomes []byte
			touched          []string
		)
		if err := rows.Scan(&rep.ReportID, &sensorID, &state, &rep.ToolName, &header, &outcomes, pq.Array(&touched), &rep.Integrity, &rep.RanAgain); err != nil {
			return nil, fmt.Errorf("scan command report: %w", err)
		}
		if rep.SensorID, err = shared.IDFromString(sensorID); err != nil {
			return nil, fmt.Errorf("command report sensor id: %w", err)
		}
		rep.State = protov2.ReportState(state)
		rep.Header = header
		if len(outcomes) > 0 {
			if err := json.Unmarshal(outcomes, &rep.SegmentOutcomes); err != nil {
				return nil, fmt.Errorf("command report segment outcomes: %w", err)
			}
		}
		for _, a := range touched {
			id, err := shared.IDFromString(a)
			if err != nil {
				return nil, fmt.Errorf("command report touched asset: %w", err)
			}
			rep.TouchedAssetIDs = append(rep.TouchedAssetIDs, id)
		}
		c.Reports = append(c.Reports, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate command reports: %w", err)
	}
	return c, nil
}

// CoverageStaleFindings returns the open, non-repository findings of the
// query's tool on its assets that the run did not report and that were last
// seen by a v2 run of the same scan profile that ran the same checks
// (sameChecksSQL) at the same place (splitByPlace), plus how many open findings of
// that tool those assets have (for the blinding guard). A finding whose last
// sighting cannot be tied to a run (v1 ingest, an import) is never a
// candidate: proof of coverage needs like-for-like runs.
//
// A leaked secret is never a candidate (its absence does not revoke it);
// MarkCoverageSecretsNotObserved marks it instead.
func (r *FindingRepository) CoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, int, error) {
	stale, _, open, err := r.coverageStale(ctx, tenantID, q, false)
	return stale, open, err
}

// CoverageKeptFindings returns, by reason, the findings the run did not report
// that stay open because it did not repeat the check that found them.
func (r *FindingRepository) CoverageKeptFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) (map[string][]shared.ID, error) {
	_, kept, _, err := r.coverageStale(ctx, tenantID, q, false)
	return kept, err
}

// MarkCoverageSecretsNotObserved marks the open secret findings a covered scan
// of the query no longer reported as stale (observation_state; the status
// stays) with a timeline entry. It never resolves.
func (r *FindingRepository) MarkCoverageSecretsNotObserved(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, error) {
	ids, _, _, err := r.coverageStale(ctx, tenantID, q, true)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	if ids, err = r.withoutWhatOtherToolsSee(ctx, tenantID, q.ToolName, ids); err != nil {
		return nil, err
	}
	return r.markSecretsNotObserved(ctx, tenantID, ids, "A covered scan no longer reported it; a secret stays exposed until it is rotated", "system: covered scan", false)
}

// onUnscannedAssetSQL is "the finding (alias f) is on an asset that is out of
// scope", hidden or not. Nothing scans such an asset, so a run that did not
// report the finding proves nothing about it, even when the run mentions the
// asset (a scan of its parent domain, an exclusion added while it ran).
func onUnscannedAssetSQL(f string) string {
	return `EXISTS (SELECT 1 FROM assets ua WHERE ua.id = ` + f + `.asset_id AND ua.tenant_id = ` + f + `.tenant_id
				AND ua.out_of_scope_kind IS NOT NULL)`
}

func (r *FindingRepository) coverageStale(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, secrets bool) ([]shared.ID, map[string][]shared.ID, int, error) {
	if len(q.AssetIDs) == 0 || q.ToolName == "" {
		return nil, nil, 0, nil
	}
	assets := make([]string, len(q.AssetIDs))
	for i, a := range q.AssetIDs {
		assets[i] = a.String()
	}
	seen := q.SeenScanIDs
	if seen == nil {
		seen = []string{}
	}
	receipt, err := r.commandAbsenceReceipt(ctx, tenantID, q)
	if err != nil {
		return nil, nil, 0, err
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH open_findings AS (
			SELECT f.id, f.tenant_id, `+ownReportSQL("f")+` AS scan_id, f.source, f.asset_id, f.file_path, f.network_port, f.rule_id, f.template_path
			FROM findings f
			WHERE f.tenant_id = $1
				AND f.asset_id = ANY($2)
				AND `+toolSeesSQL("f", "f.tool_name = $3", "$3::text")+`
				AND f.branch_id IS NULL
				AND `+autoCloseableSQL("f")+`
				AND f.source NOT IN `+coverageProtectedSources+`
				AND `+secretFindingSQL("f")+` = $6
				AND NOT ($8 AND f.severity IN `+vulnerability.InformationalSeveritiesSQL+`)
				AND NOT `+onUnscannedAssetSQL("f")+`
		), candidates AS (
		SELECT o.*, COUNT(*) OVER () AS open_total,
			-- Not reported by this run (an action row on its receipt).
			(NOT (COALESCE(o.scan_id, '') = ANY($4)) AND NOT `+receiptSeenSQL("o", "$7")+`) AS missed
		FROM open_findings o
		), jobs AS MATERIALIZED (
			-- Judged once per last sighting, not once per finding.
			SELECT d.scan_id, d.source, d.alike, CASE
				-- Purged after 30 days, or never a job's report (an import).
				WHEN NOT d.alike AND NOT EXISTS (SELECT 1 FROM ingest_reports ir WHERE ir.tenant_id = $1 AND ir.report_id::text = d.scan_id) THEN '`+keptChecksUnknown+`'
				-- Another scan profile.
				WHEN NOT d.alike AND EXISTS (SELECT 1 FROM ingest_reports ir WHERE ir.tenant_id = $1 AND ir.report_id::text = d.scan_id AND ir.tool_name = $3) THEN '`+keptChecksChanged+`'
				WHEN NOT d.alike THEN ''
				ELSE COALESCE(NULLIF(`+sameChecksSQL("d.scan_id", "$9")+`, ''), (
				-- Rules other than a template release (TemplateDriftedFindings
				-- judges that one).
				SELECT min(k.kept) FROM (
					SELECT CASE WHEN x.prev->'content' @> '[{"name":"nuclei-templates"}]' OR x.cur->'content' @> '[{"name":"nuclei-templates"}]'
						THEN '' ELSE `+rulesKeptSQL("d.source", "x.prev", "x.cur")+` END AS kept
					FROM unnest($4::text[]) cur(report_id)
					CROSS JOIN LATERAL (SELECT `+reportToolSQL("d.scan_id")+` AS prev, `+reportToolSQL("cur.report_id")+` AS cur) x) k), '') END AS why
			FROM (SELECT x.scan_id, x.source, EXISTS (
					SELECT 1
					FROM ingest_reports ir
					LEFT JOIN commands pc ON pc.id = ir.command_id AND pc.tenant_id = ir.tenant_id
					LEFT JOIN scans ps ON ps.tenant_id = ir.tenant_id AND ps.id::text = pc.payload->>'scan_id'
					WHERE ir.tenant_id = $1
						AND ir.report_id::text = x.scan_id
						-- The tool's own last sighting (ownReportSQL).
						AND ir.tool_name = $3
						AND COALESCE(ps.profile_id::text, '') = $5
				) AS alike
				FROM (SELECT DISTINCT scan_id::text AS scan_id, source::text AS source FROM candidates WHERE missed) x) d
		)
		SELECT c.id::text, c.open_total, COALESCE(j.alike, false), COALESCE(j.why, ''), COALESCE(c.scan_id, ''),
			COALESCE(c.file_path, ''), COALESCE(c.network_port, 0), COALESCE(a.name, ''), COALESCE(c.rule_id, ''), COALESCE(c.template_path, '')
		FROM candidates c
		LEFT JOIN jobs j ON c.missed AND j.scan_id IS NOT DISTINCT FROM c.scan_id AND j.source = c.source
		LEFT JOIN assets a ON j.alike AND a.id = c.asset_id AND a.tenant_id = c.tenant_id`,
		tenantID.String(), pq.Array(assets), q.ToolName, pq.Array(seen), q.ProfileID, secrets, receipt.String(), q.KeepInformational, q.CommandID.String())
	if err != nil {
		return nil, nil, 0, fmt.Errorf("coverage stale findings: %w", err)
	}
	defer rows.Close()
	var (
		judged []coverageCandidate
		open   int
	)
	kept := map[string][]shared.ID{}
	for rows.Next() {
		var (
			idStr, why string
			isStale    bool
			c          coverageCandidate
		)
		if err := rows.Scan(&idStr, &open, &isStale, &why, &c.scan, &c.place.Location, &c.place.Port, &c.place.Asset, &c.rule, &c.template); err != nil {
			return nil, nil, 0, fmt.Errorf("scan coverage candidate: %w", err)
		}
		if !isStale && why == "" {
			continue
		}
		if c.id, err = shared.IDFromString(idStr); err != nil {
			continue
		}
		if why != "" {
			kept[why] = append(kept[why], c.id)
			continue
		}
		judged = append(judged, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, fmt.Errorf("iterate coverage candidates: %w", err)
	}
	if judged, err = r.splitByAnswer(ctx, tenantID, q, judged, kept); err != nil {
		return nil, nil, 0, err
	}
	stale, elsewhere, err := r.splitByPlace(ctx, tenantID, q, judged)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(elsewhere) > 0 {
		kept[keptPlaceNotSeen] = elsewhere
	}
	return stale, kept, open, nil
}

// coverageCandidateAssetsLimit bounds CoverageCandidateAssets: a run covers
// at most a few thousand targets; the blinding guard holds anything larger.
const coverageCandidateAssetsLimit = 5000

// CoverageCandidateAssets returns the assets of the tenant that hold open,
// non-repository findings of tool whose last sighting by it came from a command
// aimed at one of targets (the same target string). A later run of the same
// tool that covered that target, and reported nothing there, makes them
// candidates for closing; CoverageStaleFindings then applies every other
// condition (same profile, not reported by this run, open, not protected).
func (r *FindingRepository) CoverageCandidateAssets(ctx context.Context, tenantID shared.ID, tool string, targets []string) ([]shared.ID, error) {
	if tool == "" || len(targets) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT f.asset_id::text
		FROM findings f
		JOIN ingest_reports ir ON ir.tenant_id = f.tenant_id AND ir.report_id::text = f.scan_id
		JOIN commands pc ON pc.tenant_id = ir.tenant_id AND pc.id = ir.command_id
		WHERE f.tenant_id = $1
			AND f.tool_name = $2
			AND f.asset_id IS NOT NULL
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND ir.tool_name = $2
			AND (pc.payload->'targets' ?| $3::text[] OR pc.payload->>'target' = ANY($3::text[]))
		UNION
		-- Findings another tool reported first or last.
		SELECT f.asset_id::text
		FROM finding_sightings s
		JOIN commands pc ON pc.tenant_id = s.tenant_id AND pc.id = s.last_command_id
		JOIN findings f ON f.tenant_id = s.tenant_id AND f.id = s.finding_id
		WHERE s.tenant_id = $1
			AND s.tool = $2
			AND f.asset_id IS NOT NULL
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND (pc.payload->'targets' ?| $3::text[] OR pc.payload->>'target' = ANY($3::text[]))
		LIMIT `+fmt.Sprint(coverageCandidateAssetsLimit),
		tenantID.String(), tool, pq.Array(targets))
	if err != nil {
		return nil, fmt.Errorf("coverage candidate assets: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan coverage candidate asset: %w", err)
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// ResolveCoverageStale closes the given findings as verified by a scan. It
// re-checks status and branch in the UPDATE itself, so a finding someone
// triaged since the candidates were read is left alone.
func (r *FindingRepository) ResolveCoverageStale(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	// A re-fingerprint run is re-keying this tenant (RFC-043 D11): a finding
	// whose old key this scan did not produce must not be closed as fixed.
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	resolved, err := r.db.queryIDsWithTransition(ctx, findingTransition{ActivityType: "auto_resolved", Source: "auto", Reason: "not_found_in_full_scan", ActorType: "scanner",
		ActorName: "system: covered scan", Message: "A full, successful scan that covered it no longer reported it"}, `
		UPDATE findings f
		SET status = 'resolved',
			resolution = 'auto_fixed',
			closure_reason = 'fixed', verification = 'covered_scan',
			resolved_at = NOW(),
			updated_at = NOW()
		WHERE f.tenant_id = $1
			AND f.id = ANY($2)
			AND f.branch_id IS NULL
			AND `+autoCloseableSQL("f")+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND NOT `+secretFindingSQL("f")+`
			AND NOT `+onUnscannedAssetSQL("f")+`
			AND NOT `+severalToolsSeeSQL("f")+`
		RETURNING f.id::text`, tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("resolve coverage-stale findings: %w", err)
	}
	return resolved, nil
}

// ResolveSourceMitigated resolves the open findings a source said are
// mitigated (docs/rfcs/RFC-047-tenable-sc-sensor-connector.md §7.6), or with
// dryRun only returns the ones it would resolve. A finding qualifies only
// when it is the tenant's, on the stated asset, under the stated key, open,
// not from a human source, last seen by the same tool, and last seen no later
// than the mitigation. With only not nil, the resolve is limited to those
// ids (the ones the organization's closing mode lets close). Returns the ids
// resolved (or that would be).
func (r *FindingRepository) ResolveSourceMitigated(ctx context.Context, tenantID shared.ID, tool string,
	items []vulnerability.SourceMitigation, dryRun bool, only []shared.ID) ([]shared.ID, error) {
	if len(items) == 0 || tool == "" {
		return nil, nil
	}
	fps := make([]string, len(items))
	assets := make([]string, len(items))
	ats := make([]time.Time, len(items))
	for i, it := range items {
		fps[i] = it.Fingerprint
		assets[i] = it.AssetID.String()
		ats[i] = it.MitigatedAt.UTC()
	}
	const ownTool2 = "COALESCE(f.last_seen_tool, f.tool_name) = $2"
	match := `
		WITH m AS (
			SELECT * FROM unnest($3::text[], $4::uuid[], $5::timestamptz[]) AS m(fingerprint, asset_id, mitigated_at)
		)
		SELECT f.id
		FROM findings f
		JOIN m ON m.fingerprint = f.fingerprint AND m.asset_id = f.asset_id
		WHERE f.tenant_id = $1
			AND ` + autoCloseableSQL("f") + `
			AND f.source NOT IN ` + coverageProtectedSources + `
			AND ` + toolSeesSQL("f", ownTool2, "$2::text") + `
			AND ` + ownLastSeenSQL("f", ownTool2, "$2::text") + ` <= m.mitigated_at`
	query := `SELECT id::text FROM (` + match + `) x`
	args := []any{tenantID.String(), tool, pq.Array(fps), pq.Array(assets), pq.Array(ats)}
	if !dryRun {
		limit := ``
		if only != nil {
			onlyStrs := make([]string, len(only))
			for i, id := range only {
				onlyStrs[i] = id.String()
			}
			args = append(args, pq.Array(onlyStrs))
			limit = `
			AND f.id = ANY($6::uuid[])`
		}
		query = `
		UPDATE findings f
		SET status = 'resolved',
			resolution = 'auto_fixed',
			closure_reason = 'fixed', verification = 'source_reported',
			resolved_at = NOW(),
			updated_at = NOW()
		WHERE f.tenant_id = $1 AND f.id IN (` + match + `)
			AND NOT ` + severalToolsSeeSQL("f") + `
			AND ` + autoCloseableSQL("f") + limit + `
		RETURNING f.id::text`
	}
	out, err := r.db.queryIDsWithTransition(ctx, findingTransition{ActivityType: "auto_resolved", Source: "auto", Reason: "source_mitigated", ActorType: "integration",
		ActorName: "system: source reported mitigated", Message: "Its source reported it mitigated", Changes: map[string]any{"scanner": tool}}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("resolve source-mitigated findings: %w", err)
	}
	return out, nil
}

// CoverageUntouched counts the open findings of a covered scope that the run
// neither reported nor closed (for its receipt): the query's tool, on its
// assets, not seen by any of its reports. repo selects the default-branch
// findings of a repository scan instead of the non-repository ones. Run
// after the decision acted, so the findings it closed are not counted.
func (r *FindingRepository) CoverageUntouched(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, repo bool) (int, error) {
	if len(q.AssetIDs) == 0 || q.ToolName == "" {
		return 0, nil
	}
	assets := make([]string, len(q.AssetIDs))
	for i, a := range q.AssetIDs {
		assets[i] = a.String()
	}
	seen := q.SeenScanIDs
	if seen == nil {
		seen = []string{}
	}
	scope := `AND f.branch_id IS NULL AND f.tool_name = $3`
	join := ``
	if repo {
		join = `JOIN repository_branches rb ON rb.id = f.branch_id AND rb.is_default = true`
		scope = `AND COALESCE(f.last_seen_tool, f.tool_name) = $3`
	}
	// Untouched is counted against the receipt like the candidates; an
	// incomplete receipt closed nothing, so the scan_id test alone counts.
	receipt, err := r.commandAbsenceReceipt(ctx, tenantID, q)
	notSeen := ``
	args := []any{tenantID.String(), pq.Array(assets), q.ToolName, pq.Array(seen)}
	switch {
	case err == nil:
		notSeen = `AND NOT ` + receiptSeenSQL("f", "$5")
		args = append(args, receipt.String())
	case !errors.Is(err, ingestreport.ErrReceiptIncomplete):
		return 0, err
	}
	var n int
	err = r.db.QueryRowContext(ctx, `
		SELECT count(*)
		FROM findings f `+join+`
		WHERE f.tenant_id = $1
			AND f.asset_id = ANY($2) `+scope+`
			AND f.status IN `+stillOpenSQL+`
			AND f.source NOT IN `+coverageProtectedSources+`
			AND NOT (COALESCE(f.scan_id, '') = ANY($4)) `+notSeen,
		args...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("coverage untouched findings: %w", err)
	}
	return n, nil
}
