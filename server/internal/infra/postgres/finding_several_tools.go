package postgres

// Closing a finding several tools report (docs/specs/
// closing-with-several-tools.md). Absence is a fact of one tool: a run that
// no longer reports a finding marks its own tool's source records not seen,
// and the finding closes when no other tool still sees it.
//
// A tool sees a finding while one of its source records is not marked. The
// tool that saw the finding last also counts when it has no record at all (a
// record write is best effort, and the platform's matcher writes none): what
// is not known is never read as fixed. Records of an external sync
// ("edge:...") never count: they are copies of what the other side's tools
// said.

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
)

// earlierToolRecordSQL writes, for the findings of rec_in that have no record
// at all, the record of the tool that saw them before the one of the text
// expression tool, which is about to write its own: from its last sighting,
// else from the tool the finding names. Without it the earlier tool would be
// forgotten and the new one could close the finding alone. The record carries
// no values: the finding row may already hold those of the new tool. A tool
// that last saw the finding before it was closed as fixed gets none.
func earlierToolRecordSQL(tool string) string {
	another := func(expr string) string {
		return ciToolNameSQL(expr) + ` NOT IN ('', '` + unknownTool + `') AND ` + expr + ` NOT LIKE 'edge:%'
				AND ` + sameToolSQL(expr) + ` <> ` + sameToolSQL(tool+"::text")
	}
	return `
	INSERT INTO finding_source_records (tenant_id, finding_id, channel, sensor_id, sender, tool, tool_version,
		first_seen_at, last_seen_at, backfilled)
	SELECT f.tenant_id, f.id, e.channel, e.sensor_id, e.sender, e.tool, e.tool_version, e.first_seen_at, e.last_seen_at, true
	FROM rec_in JOIN findings f ON f.tenant_id = $1 AND f.id = rec_in.finding_id
	CROSS JOIN LATERAL (
		SELECT * FROM (
			(SELECT 1 AS pick, x.channel, x.sensor_id, x.sender, x.tool, x.tool_version, x.first_seen_at, x.last_seen_at
			FROM finding_sightings x
			WHERE x.tenant_id = f.tenant_id AND x.finding_id = f.id AND ` + another("x.tool") + `
			ORDER BY x.last_seen_at DESC LIMIT 1)
			UNION ALL
			SELECT 2, '` + string(ingestreceipt.ChannelUnknown) + `', NULL, '', f.tool_name, f.tool_version, f.created_at, f.created_at
			WHERE ` + another("f.tool_name") + `
		) p ORDER BY p.pick LIMIT 1
	) e
	WHERE ` + ciToolNameSQL(tool+"::text") + ` <> '' AND ` + tool + `::text NOT LIKE 'edge:%'
		AND f.source NOT IN ` + coverageProtectedSources + `
		AND f.status NOT IN ` + regressionReopenFromSQL + `
		AND NOT EXISTS (SELECT 1 FROM finding_activities x
			WHERE x.tenant_id = f.tenant_id AND x.finding_id = f.id AND x.created_at >= e.last_seen_at
				AND x.changes->>'new_status' = 'resolved' AND x.changes->>'closure_reason' = 'fixed')
		AND NOT EXISTS (SELECT 1 FROM finding_source_records x
			WHERE x.tenant_id = f.tenant_id AND x.finding_id = f.id AND x.tool NOT LIKE 'edge:%')
	ORDER BY f.id
	ON CONFLICT DO NOTHING`
}

// sameToolSQL is the form in which two tool names are compared: the form a
// CI run stores (ciToolNameSQL), and a name the platform replaced as its
// replacement.
func sameToolSQL(expr string) string {
	name := ciToolNameSQL(expr)
	retired := tooldom.RetiredNames()
	olds := make([]string, 0, len(retired))
	for old := range retired {
		olds = append(olds, old)
	}
	sort.Strings(olds)
	var b strings.Builder
	b.WriteString(`(CASE ` + name)
	for _, old := range olds {
		b.WriteString(` WHEN ` + pq.QuoteLiteral(old) + ` THEN ` + pq.QuoteLiteral(retired[old]))
	}
	return b.String() + ` ELSE ` + name + ` END)`
}

// toolRecordSQL selects the source records of the finding row alias that
// belong to the tool of the text expression tool.
func toolRecordSQL(alias, tool string) string {
	return `SELECT 1 FROM finding_source_records tr
			WHERE tr.tenant_id = ` + alias + `.tenant_id AND tr.finding_id = ` + alias + `.id
				AND ` + sameToolSQL("tr.tool") + ` = ` + sameToolSQL(tool)
}

// toolSeesSQL is true when the tool still sees the finding row alias: a
// record of it is not marked, or own holds (the finding row itself names the
// tool) and it has no record. It is also true when own holds and no tool sees
// the finding: one that is open with every record marked (someone reopened it)
// can still be closed by the tool that saw it last.
func toolSeesSQL(alias, own, tool string) string {
	live := toolRecordSQL(alias, tool)
	return `(EXISTS (` + live + ` AND tr.stale_at IS NULL) OR ((` + own + `) AND (NOT EXISTS (` + live + `)
			OR NOT EXISTS (SELECT 1 FROM (` + seeingToolsSQL(alias) + `) st))))`
}

// seeingToolsSQL selects the names of the tools that still see the finding
// row alias (column tool).
func seeingToolsSQL(alias string) string {
	last := `COALESCE(` + alias + `.last_seen_tool, ` + alias + `.tool_name, '')`
	return `SELECT ` + sameToolSQL("lr.tool") + ` AS tool FROM finding_source_records lr
			WHERE lr.tenant_id = ` + alias + `.tenant_id AND lr.finding_id = ` + alias + `.id AND lr.stale_at IS NULL
				AND lr.tool NOT LIKE 'edge:%' AND ` + ciToolNameSQL("lr.tool") + ` <> ''
			UNION
			SELECT ` + sameToolSQL(last) + ` WHERE ` + ciToolNameSQL(last) + ` <> '' AND ` + last + ` NOT LIKE 'edge:%'
				AND NOT EXISTS (` + toolRecordSQL(alias, last) + `)`
}

// otherToolSeesSQL is true when a tool other than the one of the text
// expression tool still sees the finding row alias.
func otherToolSeesSQL(alias, tool string) string {
	return `EXISTS (SELECT 1 FROM (` + seeingToolsSQL(alias) + `) st WHERE st.tool <> ` + sameToolSQL(tool) + `)`
}

// severalToolsSeeSQL is true when more than one tool still sees the finding
// row alias. The closing statements check it again: a tool may have reported
// the finding after the run was judged.
func severalToolsSeeSQL(alias string) string {
	return `((SELECT count(*) FROM (` + seeingToolsSQL(alias) + `) st) > 1)`
}

// ownReportSQL is the id of the last report in which the tool $3 saw the
// finding row alias: the finding's own last report when that tool saw it
// last, else the last one of the tool's sightings.
func ownReportSQL(alias string) string {
	return `CASE WHEN COALESCE(` + alias + `.last_seen_tool, ` + alias + `.tool_name) = $3 THEN ` + alias + `.scan_id
				ELSE (SELECT owr.report_id::text FROM finding_sightings ows
					JOIN ingest_reports owr ON owr.tenant_id = ows.tenant_id AND owr.command_id = ows.last_command_id AND owr.tool_name = $3
					WHERE ows.tenant_id = ` + alias + `.tenant_id AND ows.finding_id = ` + alias + `.id AND ows.tool = $3
					ORDER BY ows.last_seen_at DESC, owr.received_at DESC LIMIT 1) END`
}

// ownLastSeenSQL is when the tool of the text expression tool last saw the
// finding row alias; own is true when that tool saw it last.
func ownLastSeenSQL(alias, own, tool string) string {
	return `CASE WHEN ` + own + ` THEN COALESCE(` + alias + `.last_seen_at, ` + alias + `.created_at)
				ELSE COALESCE((SELECT max(owl.last_seen_at) FROM finding_source_records owl
					WHERE owl.tenant_id = ` + alias + `.tenant_id AND owl.finding_id = ` + alias + `.id
						AND ` + sameToolSQL("owl.tool") + ` = ` + sameToolSQL(tool) + `), ` + alias + `.last_seen_at, ` + alias + `.created_at) END`
}

// KeepWhatOtherToolsSee returns, of the findings a run of tool proved it no
// longer sees, those another tool still sees: they stay open. With mark the
// tool's own records of them become not seen, and the timeline says so.
func (r *FindingRepository) KeepWhatOtherToolsSee(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID, mark bool) ([]shared.ID, error) {
	if len(ids) == 0 || tool == "" {
		return nil, nil
	}
	rows, err := r.db.WriteRows(ctx, `
		WITH kept AS MATERIALIZED (
			SELECT f.id FROM findings f
			WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND `+otherToolSeesSQL("f", "$3::text")+`
		), marked AS (`+markToolStoppedSQL+` AND $4 AND r.finding_id IN (SELECT id FROM kept)
			RETURNING r.finding_id
		), noted AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT $1, f.id, 'metadata_updated', 'scanner', 'system: covered scan',
				jsonb_build_object('reason', 'another_tool_sees', 'tool', `+sameToolSQL("$3::text")+`, 'seen_by', o.tools), 'another_tool_sees',
				`+sameToolSQL("$3::text")+` || ' no longer reports it. Still reported by ' || array_to_string(o.tools, ', ') || '. The finding stays open'
			FROM findings f
			CROSS JOIN LATERAL (SELECT array_agg(st.tool ORDER BY st.tool) AS tools FROM (`+seeingToolsSQL("f")+`) st
				WHERE st.tool <> `+sameToolSQL("$3::text")+`) o
			WHERE f.tenant_id = $1 AND f.id IN (SELECT finding_id FROM marked)
		)
		SELECT id::text FROM kept`, tenantID.String(), pq.Array(importScopeIDs(ids)), tool, mark)
	if err != nil {
		return nil, fmt.Errorf("keep findings other tools see: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var kept []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan a finding another tool sees: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		kept = append(kept, id)
	}
	return kept, rows.Err()
}

// markToolStoppedSQL marks the records of tool $3 of the findings $2.
//
//nolint:gosec // G202: sameToolSQL is fixed SQL over a literal column name or placeholder
var markToolStoppedSQL = `UPDATE finding_source_records r
			SET stale_at = now(), stale_reason = 'not_seen', updated_at = now()
			WHERE r.tenant_id = $1 AND r.finding_id = ANY($2::uuid[]) AND r.stale_at IS NULL
				AND ` + sameToolSQL("r.tool") + ` = ` + sameToolSQL("$3::text")

// MarkToolStopped marks the tool's records of the findings its run closed,
// so that a finding another tool reports again is not held open by this one.
func (r *FindingRepository) MarkToolStopped(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID) error {
	if len(ids) == 0 || tool == "" {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, markToolStoppedSQL, tenantID.String(), pq.Array(importScopeIDs(ids)), tool); err != nil {
		return fmt.Errorf("mark a tool's records not seen: %w", err)
	}
	return nil
}

// otherToolsSeeing returns, of one finding, the tools other than the one that
// reported it first that still see it. A retest re-runs the first tool's own
// check, so it speaks for that tool only.
func otherToolsSeeing(ctx context.Context, tx *sql.Tx, tenantID, findingID shared.ID) ([]string, error) {
	var tools []string
	err := tx.QueryRowContext(ctx, `
		SELECT ARRAY(SELECT st.tool FROM (`+seeingToolsSQL("f")+`) st
			WHERE st.tool <> `+sameToolSQL("COALESCE(f.tool_name, '')")+` ORDER BY st.tool LIMIT 10)
		FROM findings f WHERE f.tenant_id = $1 AND f.id = $2`,
		tenantID.String(), findingID.String()).Scan(pq.Array(&tools))
	if err != nil {
		return nil, fmt.Errorf("other tools that see the finding: %w", err)
	}
	return tools, nil
}

// withoutWhatOtherToolsSee marks the tool's records of the findings another
// tool still sees and returns the others.
func (r *FindingRepository) withoutWhatOtherToolsSee(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID) ([]shared.ID, error) {
	kept, err := r.KeepWhatOtherToolsSee(ctx, tenantID, tool, ids, true)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(ids), func(id shared.ID) bool { return slices.Contains(kept, id) }), nil
}
