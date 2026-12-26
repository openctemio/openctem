package postgres

// A run that did not report a finding proves it fixed only when it ran the
// check that found it. The platform does not know which checks a tool ran, but
// it stores what each job was told to run: two jobs told the same ran the
// same. Anything else, and anything unknown, keeps the finding open.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/contract/addrscope"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Why a finding a run did not report stays open (also the timeline reason).
const (
	keptChecksChanged = "checks_changed"    // the job was told to run something else
	keptChecksUnknown = "checks_unknown"    // one of the two jobs does not say
	keptPlaceNotSeen  = "place_not_covered" // the run did not look where it was found
)

// Of the run's context a job carries, only its intensity and its depth are
// compared (jobChecksSQL). The sensor does not read the context at all (its
// job has no such member) and the platform reads the depth when it delivers
// the word lists, so nothing in it reaches a tool by another way:
//   - scan_id, asset_group_id, scanner_name, targets_per_job, actor and
//     rollover members: ids and bookkeeping;
//   - targets, target_types, selectors, cidr_mode, skipped, uncovered and
//     resolved targets, and every *_target_count: which targets, judged by
//     RunPlaces from the job's own list;
//   - scan_zone_id, zone_split, zone_routing, sensor_routing, routing_tags:
//     where it runs;
//   - step_params, scanner_config, rule_sources: already written into the
//     job's config, custom_templates and rule_sources, which are compared;
//   - dispatch_warnings, window_waits, filtering_result, scope_snapshot: notes
//     for people;
//   - whatever a caller of the API put there.
// A login or a session is not in the context: it is a setting (config) or a
// member of the job itself, and those are compared.

// jobNotCheckKeys are the members of a job that do not say what it checks:
// ids, targets (judged by RunPlaces), limits, and what only the platform
// reads. Every other member is compared, one added later included, so a
// member missing here keeps findings open and never closes one.
var jobNotCheckKeys = strings.Fields(`
	run_id scan_id scan_run_id scan_run_step_id step_id step_key asset_id asset_group_id
	target targets targets_per_job host_keys exclusions source
	budget deadline timeout_seconds outcome_revision report_progress
	scanner scanner_name preferred_tool required_capabilities required_features preferred_region
	context scanner_config
`)

// pacingKeys are the tool settings that say how fast a tool works, not what
// it checks (group Performance of the tool descriptors). Settings that bound
// what a tool reads (response_read_kb, max_target_bytes) are not here.
var pacingKeys = strings.Fields(`
	rate_limit rate concurrency threads bulk_size timeout timeout_ms retries
	max_host_errors scan_strategy response_save_kb jobs parallel max_memory_mb
	target targets
`)

// waitKeys are the pacing settings that decide whether a slow answer is still
// seen. A run may wait longer or try more often than the earlier one, never
// less (waitsSQL).
var waitKeys = strings.Fields(`timeout timeout_ms retries`)

func sqlKeyList(v []string) string { return `ARRAY['` + strings.Join(v, `','`) + `']` }

// jobChecksSQL is what the command row alias c was told to check (jsonb), NULL
// when its payload does not say.
func jobChecksSQL(c string) string {
	p := c + `.payload`
	cfg := `COALESCE(NULLIF(` + p + `->'config', 'null'), NULLIF(` + p + `->'scanner_config', 'null'), '{}')`
	return `CASE WHEN jsonb_typeof(` + p + `) = 'object' AND COALESCE(` + p + `->>'scanner', ` + p + `->>'scanner_name', ` + p + `->>'preferred_tool', '') <> ''
			AND jsonb_typeof(` + cfg + `) = 'object'
		THEN jsonb_strip_nulls((` + p + ` - ` + sqlKeyList(jobNotCheckKeys) + `) || jsonb_build_object(
			'config', ` + cfg + ` - ` + sqlKeyList(pacingKeys) + `,
			-- An older sensor may read the settings by this name.
			'scanner_config', CASE WHEN jsonb_typeof(` + p + `->'scanner_config') = 'object'
				THEN (` + p + `->'scanner_config') - ` + sqlKeyList(pacingKeys) + ` ELSE COALESCE(NULLIF(` + p + `->'scanner_config', 'null'), '{}') END,
			'rule_sources', COALESCE(` + p + `->>'rule_sources', 'both'),
			-- What a run may do, and the word lists of the tools that read one.
			'intensity', ` + p + `#>'{context,intensity}',
			'depth', COALESCE(` + p + `#>>'{context,depth}', 'standard'),
			'web_scope', CASE WHEN jsonb_typeof(` + p + `->'web_scope') = 'object' THEN (` + p + `->'web_scope') - 'hosts' ELSE ` + p + `->'web_scope' END,
			-- The organization's own templates, by content.
			'custom_templates', (SELECT jsonb_agg(d.v ORDER BY d.v) FROM (
				SELECT COALESCE(ct.e->>'template_type', '') || ' ' || COALESCE(NULLIF(ct.e->>'content_hash', ''), md5(ct.e::text)) AS v
				FROM jsonb_array_elements(CASE WHEN jsonb_typeof(` + p + `->'custom_templates') = 'array' THEN ` + p + `->'custom_templates' ELSE '[]' END) ct(e)) d)))
		END`
}

// jobAppliedSQL is the settings the sensor says it applied for command row c
// (the organization's and the sensor's own layers included), without pacing;
// NULL when it did not say.
func jobAppliedSQL(c string) string {
	e := c + `.result#>'{metadata,effective_settings}'`
	return `CASE WHEN jsonb_typeof(` + e + `) = 'object' THEN
			(SELECT COALESCE(jsonb_object_agg(s.k, s.v->'value'), '{}') FROM jsonb_each(` + e + `) s(k, v) WHERE s.k <> ALL(` + sqlKeyList(pacingKeys) + `)) END`
}

// jobWaitsSQL is what command row c says about waitKeys (jsonb): what the
// sensor applied where it said so, else what the job was told. told leaves out
// the sensor's word, for a job that has not completed yet.
func jobWaitsSQL(c string, told bool) string {
	p := c + `.payload`
	v := `COALESCE(NULLIF(` + p + `->'config'->w.k, 'null'), ` + p + `->'scanner_config'->w.k)`
	if !told {
		v = `COALESCE(NULLIF(` + c + `.result#>ARRAY['metadata', 'effective_settings', w.k, 'value'], 'null'), ` + v + `)`
	}
	return `(SELECT jsonb_strip_nulls(jsonb_object_agg(w.k, ` + v + `)) FROM unnest(` + sqlKeyList(waitKeys) + `) w(k))`
}

// waitsSQL is why the later run was not as patient as the earlier one, NULL
// when it was. A setting neither job names is the default of both; one that
// only one of them names cannot be compared.
func waitsSQL(earlier, later string) string {
	num := func(v string) string {
		return `CASE WHEN ` + v + ` ~ '^[0-9]{1,9}(\.[0-9]{1,6})?$' THEN ` + v + `::numeric END`
	}
	return `(SELECT min(CASE WHEN ` + num("w.b") + ` < ` + num("w.a") + ` THEN '` + keptChecksChanged + `'
			WHEN ` + num("w.b") + ` >= ` + num("w.a") + ` THEN NULL ELSE '` + keptChecksUnknown + `' END)
		FROM (SELECT ` + earlier + `->>k AS a, ` + later + `->>k AS b FROM unnest(` + sqlKeyList(waitKeys) + `) k) w
		WHERE w.a IS DISTINCT FROM w.b)`
}

// sameChecksSQL is why the run of command run (a text expression) does not
// show that it repeated the checks of the job behind the report prevReport (a
// text expression, the report's id), or an empty text when it does. $1 is the
// tenant. What the sensor applied is known only once the job completed: a
// branch sweep runs when the report is committed, often before that, and then
// compares what the two jobs were told.
func sameChecksSQL(prevReport, run string) string {
	return `(SELECT CASE
			WHEN pj.checks IS NULL OR rj.checks IS NULL OR (rj.done AND (pj.applied IS NULL) <> (rj.applied IS NULL)) THEN '` + keptChecksUnknown + `'
			WHEN pj.checks <> rj.checks OR pj.applied <> rj.applied THEN '` + keptChecksChanged + `'
			ELSE COALESCE(CASE WHEN rj.done THEN ` + waitsSQL("pj.waits", "rj.waits") + ` ELSE ` + waitsSQL("pj.told", "rj.told") + ` END, '') END
		FROM (SELECT 1) one
		LEFT JOIN LATERAL (
			SELECT ` + jobChecksSQL("jc") + ` AS checks, ` + jobAppliedSQL("jc") + ` AS applied, ` + jobWaitsSQL("jc", false) + ` AS waits, ` + jobWaitsSQL("jc", true) + ` AS told
			FROM ingest_reports jr JOIN commands jc ON jc.tenant_id = jr.tenant_id AND jc.id = jr.command_id
			WHERE jr.tenant_id = $1 AND jr.report_id::text = ` + prevReport + `
			ORDER BY jr.received_at DESC LIMIT 1) pj ON true
		LEFT JOIN LATERAL (
			SELECT ` + jobChecksSQL("jc") + ` AS checks, ` + jobAppliedSQL("jc") + ` AS applied, ` + jobWaitsSQL("jc", false) + ` AS waits, ` + jobWaitsSQL("jc", true) + ` AS told, jc.status = 'completed' AS done
			FROM commands jc WHERE jc.tenant_id = $1 AND jc.id::text = ` + run + `) rj ON true)`
}

// coverageCandidate is a finding a run did not report, with where it was seen.
type coverageCandidate struct {
	id    shared.ID
	scan  string
	place ingestreport.FindingPlace
}

// splitByPlace returns the candidates whose place the run looked at again
// (ingestreport.RunPlaces) and the others.
func (r *FindingRepository) splitByPlace(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, in []coverageCandidate) (same, other []shared.ID, err error) {
	if len(in) == 0 {
		return nil, nil, nil
	}
	earlier, zones := map[string][]string{}, map[string]string{}
	for _, c := range in {
		earlier[c.scan] = nil
	}
	scans := make([]string, 0, len(earlier))
	for s := range earlier {
		scans = append(scans, s)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (jr.report_id) jr.report_id::text, jc.payload->'targets', jc.payload->>'target', `+jobZonesSQL("jc")+`
		FROM ingest_reports jr JOIN commands jc ON jc.tenant_id = jr.tenant_id AND jc.id = jr.command_id
		WHERE jr.tenant_id = $1 AND jr.report_id::text = ANY($2)
		ORDER BY jr.report_id, jr.received_at DESC`, tenantID.String(), pq.Array(scans))
	if err != nil {
		return nil, nil, fmt.Errorf("targets of the last sightings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			scan   string
			raw    []byte
			target *string
			zone   string
			list   []string
		)
		if err := rows.Scan(&scan, &raw, &target, &zone); err != nil {
			return nil, nil, fmt.Errorf("scan targets of a last sighting: %w", err)
		}
		zones[scan] = zone
		// An unreadable list leaves the job without targets: not covered.
		if len(raw) > 0 && json.Unmarshal(raw, &list) != nil {
			continue
		}
		if len(list) == 0 && target != nil {
			list = []string{*target}
		}
		earlier[scan] = list
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	excluded, zone, err := r.commandPlace(ctx, tenantID, q.CommandID)
	if err != nil {
		return nil, nil, err
	}
	var moved []coverageCandidate
	for _, c := range in {
		if zones[c.scan] != zone {
			moved = append(moved, c)
		}
	}
	apart, err := r.internalPlaces(ctx, tenantID, moved)
	if err != nil {
		return nil, nil, err
	}
	places := ingestreport.NewRunPlaces(earlier, q.CoveredTargets, excluded)
	for _, c := range in {
		if !apart[c.id] && places.Covered(c.place, c.scan) {
			same = append(same, c.id)
		} else {
			other = append(other, c.id)
		}
	}
	return same, other, nil
}

// jobZonesSQL is the scan zones command row c ran in (the organization's and
// the installation's), empty for none. The ids stay when a zone is deleted.
func jobZonesSQL(c string) string {
	return `COALESCE(` + c + `.scan_zone_id::text, '') || COALESCE('/' || ` + c + `.instance_scan_zone_id::text, '')`
}

// commandPlace is where the command looked: the addresses it was told to
// leave out, and its scan zones (jobZonesSQL).
func (r *FindingRepository) commandPlace(ctx context.Context, tenantID, commandID shared.ID) (excluded []string, zone string, err error) {
	err = r.db.QueryRowContext(ctx, `
		SELECT ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(c.payload->'exclusions') = 'array' THEN c.payload->'exclusions' ELSE '[]' END)),
			`+jobZonesSQL("c")+`
		FROM commands c WHERE c.tenant_id = $1 AND c.id = $2`, tenantID.String(), commandID.String()).Scan(pq.Array(&excluded), &zone)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", fmt.Errorf("where the run looked: %w", err)
	}
	return excluded, zone, nil
}

// internalPlaces returns the candidates at an internal address: seen from
// another scan zone it is another machine. A name is internal when any
// address known for it is, or when none is known.
func (r *FindingRepository) internalPlaces(ctx context.Context, tenantID shared.ID, in []coverageCandidate) (map[shared.ID]bool, error) {
	out := map[shared.ID]bool{}
	var names []string
	for _, c := range in {
		a, err := netip.ParseAddr(c.place.Host())
		if err != nil {
			names = append(names, c.id.String())
		}
		out[c.id] = addrscope.IsInternal(a)
	}
	if len(names) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, ARRAY(
			SELECT x.name FROM asset_relationships e JOIN assets x ON x.tenant_id = e.tenant_id AND x.id = e.target_asset_id
			WHERE e.tenant_id = a.tenant_id AND e.source_asset_id = a.id AND e.relationship_type = 'resolves_to'
			UNION SELECT jsonb_path_query(a.properties, '$.dns_records[*] ? (@.type == "A" || @.type == "AAAA").value') #>> '{}'
			UNION SELECT jsonb_path_query(a.properties, '$.ip_addresses[*]') #>> '{}'
			UNION SELECT a.name WHERE a.asset_type = 'ip_address')
		FROM findings f JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(names))
	if err != nil {
		return nil, fmt.Errorf("addresses of the names: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id    string
			addrs []sql.NullString
		)
		if err := rows.Scan(&id, pq.Array(&addrs)); err != nil {
			return nil, fmt.Errorf("scan addresses of a name: %w", err)
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read a finding id: %w", err)
		}
		internal := len(addrs) == 0
		for _, s := range addrs {
			// An unreadable address counts as internal.
			a, _ := netip.ParseAddr(s.String)
			internal = internal || addrscope.IsInternal(a)
		}
		out[fid] = internal
	}
	return out, rows.Err()
}

// NoteNotRechecked writes on the timeline of the findings a run kept open why
// it did, at most once in 30 days for each reason: narrow scans may run many
// times a day. Nothing else changes: the finding was
// not looked at, so it is not "no longer seen" either.
func (r *FindingRepository) NoteNotRechecked(ctx context.Context, tenantID shared.ID, kept map[string][]shared.ID) error {
	for _, why := range []string{keptChecksChanged, keptChecksUnknown, keptPlaceNotSeen, keptRulesChanged, keptRulesUnknown} {
		if len(kept[why]) == 0 {
			continue
		}
		msg := "A scan covered this asset but was set to run other checks. The finding stays open: it was not checked again"
		switch why {
		case keptRulesChanged:
			msg = "A scan covered this asset with another version of the tool or its rules. The finding stays open: the scan does not show that it is fixed"
		case keptChecksUnknown, keptRulesUnknown:
			msg = "A scan covered this asset, but it is not known whether it ran the same check. The finding stays open"
		case keptPlaceNotSeen:
			msg = "A scan covered this asset but not the address or port of this finding. The finding stays open: it was not checked again"
		}
		ids := make([]string, len(kept[why]))
		for i, id := range kept[why] {
			ids[i] = id.String()
		}
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT f.tenant_id, f.id, 'metadata_updated', 'scanner', 'system: covered scan',
				jsonb_build_object('reason', $3::text), $3::text, $4
			FROM findings f
			WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])
				AND f.status IN `+stillOpenSQL+`
				AND NOT EXISTS (SELECT 1 FROM finding_activities a
					WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.source = $3::text
						AND a.created_at > NOW() - INTERVAL '30 days')`,
			tenantID.String(), pq.Array(ids), why, msg); err != nil {
			return fmt.Errorf("note findings that were not checked again: %w", err)
		}
	}
	return nil
}
