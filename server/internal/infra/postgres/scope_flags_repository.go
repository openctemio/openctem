package postgres

// The out-of-scope flag (RFC-054 §23): assets.out_of_scope_kind says an
// asset is out of scope and why. Which reasons hide is decided by the SQL
// function out_of_scope_hides alone; findings.asset_out_of_scope and
// exposure_events.asset_out_of_scope copy its answer, so a list or a count
// leaves hidden work out with one boolean. This file is the only writer of
// both, next to the triggers that copy the answer onto new and moved rows.
//
// The match is the inventory scope filter's (assetlist.ScopeExcludedSQL):
// an exclusion marks exactly the assets the inventory shows as excluded.
// The flag hides; it never authorizes a scan (the gate matches the
// exclusions itself) and never changes what a member may read.
//
// Every statement is pinned to one tenant, moves a bounded batch and locks
// it with SKIP LOCKED, so nothing waits on a person's edit and a large
// change finishes over several short transactions.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// scopeFlagExclusionsSQL is the tenant's ($1) exclusions that put whole
// assets out of scope, each pattern parsed once: every kind, temporary ones
// included, in effect now. Path, finding type and scanner exclusions only
// shape scans.
var scopeFlagExclusionsSQL = `SELECT se.id, se.kind, se.exclusion_type, ` + assetlist.ScopeEntryNormSQL("se") + `
	FROM scope_exclusions se
	WHERE se.tenant_id = $1 AND se.status = 'active' AND se.approved_at IS NOT NULL
	  AND (se.expires_at IS NULL OR se.expires_at > now())
	  AND se.exclusion_type NOT IN ('finding_type', 'scanner', 'path')`

// scopeSeenAgainAfter is how long after an asset was archived or retired a
// sighting counts as "seen again": the last scans of the day a machine is
// taken away still report it.
const scopeSeenAgainAfter = "interval '1 day'"

// scopeInUseSQL is whether something shows that the asset (its id and its
// last_seen) has been in use since since: a scan or an imported file
// reported a finding on it, a connected scanner saw a finding itself, a web,
// certificate or port scan or a coverage check got an answer, or a CI run
// scanned it.
//
// last_seen alone is no such evidence: passive sources, code host lists and
// inventories move it for years after a machine is gone. It only holds an
// imported file to its scan date, because the file's source record may carry
// the time of the import. For the same reason a connected scanner counts by
// when it saw the finding (va_finding_keys), never by its record, and the
// connector channel, whose records carry the time of the sync, not at all.
func scopeInUseSQL(tenant, asset, lastSeen, since string) string {
	connected := stage.ToolsOf(stage.NetworkVAConnector)
	list := func(tools []string) string { return `('` + strings.Join(tools, "', '") + `')` }
	return `(EXISTS (SELECT 1 FROM findings f
			JOIN finding_source_records sr ON sr.tenant_id = f.tenant_id AND sr.finding_id = f.id
			WHERE f.tenant_id = ` + tenant + ` AND f.asset_id = ` + asset + ` AND sr.last_seen_at > ` + since + `
			  AND sr.channel IN ('scan', 'task', 'sensor', 'upload', 'ci')
			  AND (sr.channel <> 'upload' OR ` + lastSeen + ` > ` + since + `)
			  AND lower(sr.tool) NOT IN ` + list(append(stage.LookupTools(), connected...)) + `)
		OR EXISTS (SELECT 1 FROM findings f
			JOIN va_finding_keys vk ON vk.tenant_id = f.tenant_id AND vk.fingerprint = f.fingerprint AND vk.tool_name IN ` + list(connected) + `
			WHERE f.tenant_id = ` + tenant + ` AND f.asset_id = ` + asset + ` AND vk.source_last_seen > ` + since + `)
		OR EXISTS (SELECT 1 FROM asset_attribute_freshness fr
			WHERE fr.tenant_id = ` + tenant + ` AND fr.asset_id = ` + asset + ` AND fr.class IN ('http', 'tls', 'ports') AND fr.observed_at > ` + since + `)
		OR EXISTS (SELECT 1 FROM asset_liveness lv
			WHERE lv.tenant_id = ` + tenant + ` AND lv.asset_id = ` + asset + ` AND lv.last_alive_at > ` + since + `)
		OR EXISTS (SELECT 1 FROM ci_runs cr
			WHERE cr.tenant_id = ` + tenant + ` AND cr.repository_asset_id = ` + asset + ` AND cr.created_at > ` + since + `))`
}

// scopeKindBaseSQL is an out-of-scope kind without "seen again": what the
// person decided.
func scopeKindBaseSQL(col string) string { return `replace(` + col + `, '_seen', '')` }

// scopeFlagWantSQL is, for every live asset of the tenant ($1), its kind now
// (old) and the kind it should have (want), with the exclusions and the
// decision that say so. Of several reasons one that hides wins, whichever
// those are (out_of_scope_hides says), then the most final one. With hiding
// switched off ($3 false) only a reason that does not hide counts.
//
// An archived or retired asset that was in use (scopeInUseSQL) more than a day
// after it was hidden for that reason is archived_seen or retired_seen
// instead, which does not hide, until a person answers (hidden_kept_at); it
// stays so when the evidence itself is cleaned up. An address
// the platform archived itself as a provider's shared one is not a person's
// decision and has its own way back (ReviveProviderAddress).
//
// Matching every asset against every exclusion is assets x exclusions
// pattern matches. Here a name exclusion joins on equality instead: an asset
// is compared by its host and each parent domain of it, so the cost follows
// the assets, not the product. Address exclusions compare only the assets
// that are addresses, and the rare other kinds (URLs, repositories) use the
// shared match. TestScopeFlagMatchesInventory holds it to the inventory's
// answer.
var scopeFlagWantSQL = `
	host AS MATERIALIZED (
		SELECT h.*, CASE WHEN pg_input_is_valid(h.host, 'inet') THEN h.host::inet END AS ip
		FROM (SELECT a.id, a.name, a.status, a.out_of_scope_kind,
			a.last_seen, a.hidden_kept_at, COALESCE(a.hidden_since, a.out_of_scope_since) + ` + scopeSeenAgainAfter + ` AS gone_by, ` + assetlist.HostSQL("a") + ` AS host
		      FROM assets a WHERE a.tenant_id = $1 AND a.deleted_at IS NULL OFFSET 0) h),
	other AS MATERIALIZED (SELECT * FROM excl
		WHERE exclusion_type NOT IN ('domain', 'subdomain', 'email_domain', 'ip_address', 'cidr', 'ip_range')),
	hit AS (
		SELECT p.asset_id, se.id, se.kind
		FROM (SELECT h.id AS asset_id, i = 1 AS whole, array_to_string(l.parts[i:], '.') AS suffix
		      FROM host h CROSS JOIN LATERAL (SELECT string_to_array(h.host, '.') AS parts) l
		      CROSS JOIN LATERAL generate_series(1, cardinality(l.parts)) i) p
		JOIN excl se ON se.root = p.suffix AND (p.whole OR se.wild)
		 AND se.exclusion_type IN ('domain', 'subdomain', 'email_domain')
		UNION ALL
		SELECT h.id, se.id, se.kind FROM host h
		JOIN excl se ON se.exclusion_type IN ('ip_address', 'cidr', 'ip_range')
		 AND (h.ip <<= se.net OR (h.ip >= se.lo AND h.ip <= se.lo_hi))
		WHERE h.ip IS NOT NULL
		UNION ALL
		SELECT h.id, se.id, se.kind FROM host h
		JOIN other se ON ` + assetlist.ScopeNormMatchSQL("se", "se.exclusion_type", "h.host", "h.ip", "lower(h.name)") + `),
	cause AS (
		SELECT asset_id, array_agg(DISTINCT kind) AS kinds, array_agg(id::text || ':' || kind ORDER BY id) AS causes
		FROM hit GROUP BY asset_id),
	hides AS (
		SELECT h.id, d.kind,
			h.hidden_kept_at IS NULL AND COALESCE(d.kind = ` + scopeKindBaseSQL("h.out_of_scope_kind") + `, false)
			AND (h.out_of_scope_kind = d.kind || '_seen' OR ` + scopeInUseSQL("$1", "h.id", "h.last_seen", "h.gone_by") + `) AND NOT (d.kind = 'archived' AND EXISTS (
				SELECT 1 FROM provider_address_move_items mi
				WHERE mi.tenant_id = $1 AND mi.asset_id = h.id AND mi.action = 'archive' AND mi.outcome = 'applied')) AS seen
		FROM host h LEFT JOIN cause c ON c.asset_id = h.id
		CROSS JOIN LATERAL (SELECT CASE WHEN 'retired' = ANY(c.kinds) THEN 'retired' ELSE 'archived' END AS kind) d
		WHERE h.status = 'archived' OR 'retired' = ANY(c.kinds)),
	want AS (
		SELECT h.id, h.name, h.out_of_scope_kind AS old, c.causes, rej.asset_id IS NOT NULL AS not_ours,
			CASE WHEN c.asset_id IS NOT NULL OR rej.asset_id IS NOT NULL OR h.status = 'archived' THEN (
				SELECT r.kind FROM (VALUES
					(1, 'not_ours', rej.asset_id IS NOT NULL OR 'not_ours' = ANY(c.kinds)),
					(2, hd.kind, NOT hd.seen),
					(3, hd.kind || '_seen', hd.seen),
					(4, 'do_not_scan', 'do_not_scan' = ANY(c.kinds))) r(rank, kind, holds)
				WHERE r.holds AND ($3::boolean OR NOT out_of_scope_hides(r.kind))
				ORDER BY out_of_scope_hides(r.kind) DESC, r.rank LIMIT 1) END AS want
		FROM host h
		LEFT JOIN cause c ON c.asset_id = h.id
		LEFT JOIN hides hd ON hd.id = h.id
		LEFT JOIN (SELECT DISTINCT asset_id FROM asset_attributions WHERE tenant_id = $1 AND state = 'rejected') rej
		  ON rej.asset_id = h.id)`

// scopeFlagMove is one asset that went out of scope, came back, or is out of
// scope for another reason than before.
type scopeFlagMove struct {
	assetID   shared.ID
	name      string
	from, to  string // a scope.OutOfScopeKind, or "" for in scope
	hides     bool   // the reason it has now hides it
	causes    []string
	notOurs   bool
	open      int // open findings the move hides or shows
	openCrit  int // of them, critical tier (critical, P0 or KEV)
	sinceText sql.NullString
}

// SyncAssetFlags brings the out-of-scope flag of up to limit assets of the
// tenant in line with its exclusions, decisions and archived assets, writes
// one audit row per asset that moved (with its cause and how many open
// findings it has) in the same transaction, and returns how many moved.
//
// hide false is the installation's switch being off: every reason that hides
// is cleared.
func (r *ScopeEffectsRepository) SyncAssetFlags(ctx context.Context, tenantID shared.ID, limit int, hide bool) (scope.FlagMoves, error) {
	var res scope.FlagMoves
	if limit <= 0 {
		return res, nil
	}
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// The planner overestimates the parent domains of a name by far and
		// would compile this query to machine code: 3 s of compiling for
		// 0.3 s of work.
		if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
			return err
		}
		if err := scopeFlagOnly(ctx, tx); err != nil {
			return err
		}
		//nolint:gosec // G202: fixed SQL with numbered placeholders
		rows, err := tx.QueryContext(ctx, `
			WITH excl AS MATERIALIZED (`+scopeFlagExclusionsSQL+`),`+scopeFlagWantSQL+`,
			w AS MATERIALIZED (SELECT * FROM want d
				WHERE d.want IS DISTINCT FROM d.old ORDER BY d.id LIMIT $2),
			cand AS (
				SELECT w.*, a.out_of_scope_since AS since FROM w
				JOIN assets a ON a.id = w.id AND a.tenant_id = $1
				WHERE a.out_of_scope_kind IS NOT DISTINCT FROM w.old
				FOR NO KEY UPDATE OF a SKIP LOCKED)
			UPDATE assets a SET out_of_scope_kind = cand.want,
				out_of_scope_since = CASE WHEN cand.want IS NULL THEN NULL ELSE COALESCE(a.out_of_scope_since, now()) END,
				hidden_since = CASE WHEN `+scopeKindBaseSQL("cand.want")+` NOT IN ('archived', 'retired') OR cand.want IS NULL THEN NULL
					WHEN `+scopeKindBaseSQL("cand.want")+` = `+scopeKindBaseSQL("cand.old")+` THEN COALESCE(a.hidden_since, a.out_of_scope_since)
					ELSE now() END,
				hidden_kept_at = CASE WHEN `+scopeKindBaseSQL("cand.want")+` = `+scopeKindBaseSQL("cand.old")+` THEN a.hidden_kept_at END
			FROM cand
			WHERE a.id = cand.id AND a.tenant_id = $1
			RETURNING a.id::text, cand.name, COALESCE(cand.old, ''), COALESCE(cand.want, ''), out_of_scope_hides(cand.want),
				COALESCE(cand.causes, '{}'), cand.not_ours, cand.since::text`, tenantID.String(), limit, hide)
		if err != nil {
			return err
		}
		moves, err := scanScopeFlagMoves(rows)
		if err != nil {
			return err
		}
		if err := countScopeFlagFindings(ctx, tx, tenantID, moves); err != nil {
			return err
		}
		for _, m := range moves {
			switch {
			case m.from == "":
				res.Out++
			case m.to == "":
				res.Back++
			default:
				res.Changed++
			}
		}
		return auditScopeFlagMoves(ctx, tx, tenantID, moves)
	})
	if err != nil {
		return scope.FlagMoves{}, fmt.Errorf("sync out-of-scope assets: %w", err)
	}
	return res, nil
}

// KeepHidden records a person's answer that these assets of the tenant stay
// archived or retired although they were seen again, and returns the ones it
// applied to: an asset that is not in that state is left out. The next pass
// hides them.
func (r *ScopeEffectsRepository) KeepHidden(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]shared.ID, error) {
	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		ids = append(ids, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		UPDATE assets SET hidden_kept_at = now()
		WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND deleted_at IS NULL
		  AND out_of_scope_kind IN ('archived_seen', 'retired_seen')
		RETURNING id::text`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("keep assets hidden: %w", err)
	}
	return scanIDs(rows)
}

func scanScopeFlagMoves(rows *sql.Rows) ([]*scopeFlagMove, error) {
	defer rows.Close()
	var out []*scopeFlagMove
	for rows.Next() {
		var (
			m  scopeFlagMove
			id string
		)
		if err := rows.Scan(&id, &m.name, &m.from, &m.to, &m.hides, pq.Array(&m.causes), &m.notOurs, &m.sinceText); err != nil {
			return nil, err
		}
		aid, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		m.assetID = aid
		out = append(out, &m)
	}
	return out, rows.Err()
}

// countScopeFlagFindings fills each move's open finding counts, for its
// audit row.
func countScopeFlagFindings(ctx context.Context, tx *sql.Tx, tenantID shared.ID, moves []*scopeFlagMove) error {
	if len(moves) == 0 {
		return nil
	}
	byID := make(map[string]*scopeFlagMove, len(moves))
	ids := make([]string, 0, len(moves))
	for _, m := range moves {
		byID[m.assetID.String()] = m
		ids = append(ids, m.assetID.String())
	}
	//nolint:gosec // G202: the lens is fixed SQL
	rows, err := tx.QueryContext(ctx, `
		SELECT f.asset_id::text, count(*),
			count(*) FILTER (WHERE f.severity = 'critical' OR f.priority_class = 'P0' OR f.is_in_kev)
		FROM findings f
		WHERE f.tenant_id = $1 AND f.asset_id = ANY($2::uuid[]) AND `+vulnerability.FindingLensSQLOn(vulnerability.FindingLensOpen, "f.status")+`
		GROUP BY f.asset_id`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var open, crit int
		if err := rows.Scan(&id, &open, &crit); err != nil {
			return err
		}
		if m := byID[id]; m != nil {
			m.open, m.openCrit = open, crit
		}
	}
	return rows.Err()
}

// auditScopeFlagMoves writes one audit row per moved asset. Hiding an asset
// with an open critical-tier finding is high: an insider could use it to
// keep that finding out of sight.
func auditScopeFlagMoves(ctx context.Context, tx *sql.Tx, tenantID shared.ID, moves []*scopeFlagMove) error {
	if len(moves) == 0 {
		return nil
	}
	n := len(moves)
	ids, names, actions := make([]string, n), make([]string, n), make([]string, n)
	levels, messages, metas := make([]string, n), make([]string, n), make([]string, n)
	for i, m := range moves {
		action, level, msg := audit.ActionAssetOutOfScope, audit.SeverityMedium, "Asset is out of scope ("+m.to+")"
		switch {
		case m.to == "":
			action, msg = audit.ActionAssetBackInScope, "Asset is back in scope"
		case m.to == string(scope.OutOfScopeArchivedSeen):
			msg = "Archived asset was seen again; its findings are back in view"
		case m.to == string(scope.OutOfScopeRetiredSeen):
			msg = "Retired asset was seen again; its findings are back in view"
		case !m.hides:
			msg += "; its findings stay in view"
		case m.openCrit > 0:
			level = audit.SeverityHigh
		}
		meta := map[string]any{
			auditKeyActor: scopeEffectsActor, auditKeyActorKind: string(vulnerability.ActorTypeSystem),
			auditKeySource: scopeEffectsSource, "from": m.from, "to": m.to, "hidden": m.hides,
			"exclusions": scopeCauses(m.causes), "not_ours_decision": m.notOurs,
			"open_findings": m.open, "critical_findings": m.openCrit,
		}
		if m.to == "" && m.sinceText.Valid {
			meta["out_of_scope_since"] = m.sinceText.String
		}
		raw, err := json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("marshal audit metadata: %w", err)
		}
		ids[i], names[i], actions[i] = m.assetID.String(), m.name, string(action)
		levels[i], messages[i], metas[i] = string(level), msg, string(raw)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (id, tenant_id, action, resource_type, resource_id, resource_name, result, severity, message, metadata, logged_at)
		SELECT gen_random_uuid(), $1, m.action, 'asset', m.id, m.name, 'success', m.level, m.message, m.meta::jsonb, now()
		FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[]) AS m(id, name, action, level, message, meta)`,
		tenantID.String(), pq.Array(ids), pq.Array(names), pq.Array(actions), pq.Array(levels), pq.Array(messages),
		pq.Array(metas)); err != nil {
		return fmt.Errorf("record out-of-scope audit: %w", err)
	}
	return nil
}

// SyncFlagCopies brings the findings and exposures of the tenant in line with
// their asset's flag, batch rows per transaction and at most maxBatches
// transactions per table and direction, and returns how many rows moved and
// whether it stopped with more to do. It repairs any difference, so a row
// written while its asset was moving is put right by the next pass.
func (r *ScopeEffectsRepository) SyncFlagCopies(ctx context.Context, tenantID shared.ID, batch, maxBatches int) (int, bool, error) {
	total, more := 0, false
	for _, table := range []string{"findings", "exposure_events"} { //nolint:goconst // the table to copy to; readFindings names a kind of read
		for _, q := range []string{scopeFlagSetSQL(table), scopeFlagClearSQL(table)} {
			n, left, err := r.moveFlagCopies(ctx, tenantID, batch, maxBatches, q)
			total += n
			more = more || left
			if err != nil {
				return total, true, fmt.Errorf("sync out-of-scope %s: %w", table, err)
			}
		}
	}
	return total, more, nil
}

// moveFlagCopies runs query batch after batch. Each batch starts at the asset
// the one before ended with: started from the first asset every time, a large
// change reads the rows it already moved again and again (2.5 minutes instead
// of 1 for 100,000 findings).
func (r *ScopeEffectsRepository) moveFlagCopies(ctx context.Context, tenantID shared.ID, batch, maxBatches int, query string) (int, bool, error) {
	total, from := 0, shared.ID{}.String()
	for range maxBatches {
		var (
			n    int
			last sql.NullString
		)
		err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
			if err := scopeFlagOnly(ctx, tx); err != nil {
				return err
			}
			// The flag is not an edit of the finding: a person who has it
			// open can still save.
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.findings_keep_row_version', 'on', true)`); err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, query, tenantID.String(), batch, from).Scan(&n, &last)
		})
		if err != nil {
			return total, true, err
		}
		total += n
		if n < batch {
			return total, false, nil
		}
		from = last.String
	}
	return total, true, nil
}

// scopeFlagOnly says that the transaction's updates of the out-of-scope flag
// change nothing else, so the rows keep their updated_at (migration
// asset_out_of_scope_flag). Such a transaction must not edit the rows otherwise.
func scopeFlagOnly(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT set_config('app.out_of_scope_flag_only', 'on', true)`)
	return err
}

// scopeFlagSetSQL flags rows of table whose asset is hidden, by asset
// from $3 on. table is one of the two constants of SyncFlagCopies.
func scopeFlagSetSQL(table string) string {
	return `WITH cand AS (
			SELECT x.id FROM assets a
			JOIN ` + table + ` x ON x.asset_id = a.id AND x.tenant_id = a.tenant_id
			WHERE a.tenant_id = $1 AND out_of_scope_hides(a.out_of_scope_kind) AND a.id >= $3 AND NOT x.asset_out_of_scope
			ORDER BY a.id LIMIT $2
			FOR NO KEY UPDATE OF x SKIP LOCKED),
		moved AS (
			UPDATE ` + table + ` x SET asset_out_of_scope = true FROM cand
			WHERE x.id = cand.id AND x.tenant_id = $1 RETURNING x.asset_id)
		SELECT count(*), max(asset_id::text) FROM moved`
}

// scopeFlagClearSQL clears flagged rows whose asset is not hidden, by asset from
// $3 on. The asset is read by its key, one lookup per flagged row: as an anti
// join on the out-of-scope assets the planner, which expects almost none,
// walks that whole list for every row (14 s instead of 40 ms at 20,000 rows).
func scopeFlagClearSQL(table string) string {
	return `WITH cand AS (
			SELECT x.id FROM ` + table + ` x
			WHERE x.tenant_id = $1 AND x.asset_out_of_scope AND x.asset_id >= $3
			  AND COALESCE((SELECT NOT out_of_scope_hides(a.out_of_scope_kind) FROM assets a
			                WHERE a.id = x.asset_id AND a.tenant_id = $1), true)
			ORDER BY x.asset_id LIMIT $2
			FOR NO KEY UPDATE OF x SKIP LOCKED),
		moved AS (
			UPDATE ` + table + ` x SET asset_out_of_scope = false FROM cand
			WHERE x.id = cand.id AND x.tenant_id = $1 RETURNING x.asset_id)
		SELECT count(*), max(asset_id::text) FROM moved`
}

// MarkScopeChange records that the tenant asked for an out-of-scope change
// now, so its pages can say it is still being applied.
func (r *ScopeEffectsRepository) MarkScopeChange(ctx context.Context, tenantID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO scope_effect_state (tenant_id, requested_at) VALUES ($1, clock_timestamp())
		ON CONFLICT (tenant_id) DO UPDATE SET requested_at = EXCLUDED.requested_at`, tenantID.String()); err != nil {
		return fmt.Errorf("mark scope change: %w", err)
	}
	return nil
}

// ScopePassStart is the database's time at the start of a pass: every change
// saved before it is seen by the pass.
func (r *ScopeEffectsRepository) ScopePassStart(ctx context.Context) (time.Time, error) {
	var at time.Time
	if err := r.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return at, fmt.Errorf("read pass start: %w", err)
	}
	return at, nil
}

// FinishScopePass records how the pass that started at started ended: failed,
// finished with nothing left to do, or stopped with work left. Every pass is
// recorded, also a scheduled one that nobody asked for and one that found
// nothing to do: otherwise the state reads as if nothing ever ran. A pass that
// left work counts as a change still being applied, so the first passes after
// an upgrade show as such.
func (r *ScopeEffectsRepository) FinishScopePass(ctx context.Context, tenantID shared.ID, started time.Time, done, failed bool) error {
	var err error
	switch {
	case failed:
		_, err = r.db.ExecContext(ctx, `
			INSERT INTO scope_effect_state (tenant_id, failed_at) VALUES ($1, clock_timestamp())
			ON CONFLICT (tenant_id) DO UPDATE SET failed_at = EXCLUDED.failed_at`, tenantID.String())
	case done:
		_, err = r.db.ExecContext(ctx, `
			INSERT INTO scope_effect_state AS s (tenant_id, applied_at) VALUES ($1, $2)
			ON CONFLICT (tenant_id) DO UPDATE SET applied_at = EXCLUDED.applied_at, failed_at = NULL
			WHERE s.applied_at IS NULL OR s.applied_at < EXCLUDED.applied_at`, tenantID.String(), started)
	default:
		_, err = r.db.ExecContext(ctx, `
			INSERT INTO scope_effect_state AS s (tenant_id, requested_at) VALUES ($1, $2)
			ON CONFLICT (tenant_id) DO UPDATE SET requested_at = GREATEST(s.requested_at, EXCLUDED.requested_at)`, tenantID.String(), started)
	}
	if err != nil {
		return fmt.Errorf("record scope pass: %w", err)
	}
	return nil
}

// ScopeEffectState says whether the tenant's last out-of-scope change is still
// being applied, and whether the last pass failed. Until a first pass has
// finished, whatever could put an asset out of scope counts as such a change:
// after an upgrade the lists are not right yet, and nothing may say they are.
func (r *ScopeEffectsRepository) ScopeEffectState(ctx context.Context, tenantID shared.ID) (scope.EffectState, error) {
	var st scope.EffectState
	err := r.db.QueryRowContext(ctx, `
		SELECT CASE WHEN s.applied_at IS NULL THEN s.requested_at IS NOT NULL OR `+scopeEffectsPossibleSQL("t.id")+`
			ELSE COALESCE(s.requested_at > s.applied_at, false) END, s.failed_at IS NOT NULL
		FROM (SELECT $1::uuid AS id) t LEFT JOIN scope_effect_state s ON s.tenant_id = t.id`, tenantID.String()).Scan(&st.Applying, &st.Failing)
	if err != nil {
		return st, fmt.Errorf("read scope effect state: %w", err)
	}
	return st, nil
}
