package postgres

// Receipts of uploads and sensor runs, the per-finding action log and the
// daily ingest fact (docs/rfcs/RFC-122-ingest-receipts.md). Every statement
// is scoped by tenant_id.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// IngestReceiptRepository stores receipts.
type IngestReceiptRepository struct {
	db *DB
}

// NewIngestReceiptRepository creates the repository.
func NewIngestReceiptRepository(db *DB) *IngestReceiptRepository {
	return &IngestReceiptRepository{db: db}
}

var _ ingestreceipt.Repository = (*IngestReceiptRepository)(nil)

// maxToolName is the width of tool_name and dash_ingest_day.tool.
const maxToolName = 100

// unknownTool is the fact key of an ingest that named no tool.
const unknownTool = ingestreceipt.UnknownTool

// Record applies a delta in one transaction: the receipt (created on first
// use, its row locked by the upsert so concurrent batches of one run
// serialize), the action rows up to the cap, the counts the rows added, and
// the day's dash_ingest_day row.
func (r *IngestReceiptRepository) Record(ctx context.Context, d *ingestreceipt.Delta) (shared.ID, error) {
	if d == nil || d.TenantID.IsZero() {
		return shared.ID{}, fmt.Errorf("%w: receipt delta needs a tenant", shared.ErrValidation)
	}
	at := d.At
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	tool := clipTool(d.Tool)
	var id shared.ID
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		kind, ref, err := resolveReceiptSource(ctx, tx, d.TenantID, d.Source)
		if err != nil {
			return err
		}
		var rid, receiptTool string
		var recorded int
		err = tx.QueryRowContext(ctx, `
			INSERT INTO ingest_receipts (id, tenant_id, source_kind, source_ref, tool_name, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), 'completed', $6, $6)
			ON CONFLICT (tenant_id, source_kind, source_ref) DO UPDATE
				SET updated_at = GREATEST(ingest_receipts.updated_at, EXCLUDED.updated_at),
					tool_name = COALESCE(ingest_receipts.tool_name, EXCLUDED.tool_name)
			RETURNING id::text, actions_recorded, COALESCE(tool_name, '')`,
			shared.NewID().String(), d.TenantID.String(), string(kind), ref, tool, at).Scan(&rid, &recorded, &receiptTool)
		if err != nil {
			return fmt.Errorf("upsert receipt: %w", err)
		}
		if id, err = shared.IDFromString(rid); err != nil {
			return fmt.Errorf("receipt id: %w", err)
		}

		// A finding an earlier delta of this receipt already acted on is a
		// repeat (another report of the same run): merged, not counted again.
		merged, err := countAlreadyOnReceipt(ctx, tx, d, id)
		if err != nil {
			return err
		}
		outcomes, err := outcomesJSON(d.Outcomes, merged)
		if err != nil {
			return err
		}
		applied, err := insertReceiptActions(ctx, tx, d, id, at, recorded)
		if err != nil {
			return err
		}
		if err := recordSightings(ctx, tx, d, kind, ref, id, at); err != nil {
			return err
		}
		errs, err := json.Marshal(clipErrors(d.Errors))
		if err != nil {
			return fmt.Errorf("receipt errors: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE ingest_receipts SET
				reports = reports + $3,
				findings_received = findings_received + $4,
				assets_created = assets_created + $5,
				assets_updated = assets_updated + $6,
				findings_created = findings_created + $7,
				findings_updated = findings_updated + $8,
				findings_reopened = findings_reopened + $9,
				findings_closed = findings_closed + $10,
				skipped = skipped + $11,
				findings_failed = findings_failed + $12,
				findings_suppressed = findings_suppressed + $13,
				actions_recorded = actions_recorded + $14,
				actions_truncated = actions_truncated OR $15,
				errors = `+mergeErrorsHead+`$16`+mergeErrorsTail+`,
				updated_at = GREATEST(updated_at, $17),
				outcomes = `+addOutcomesSQL("outcomes", "$18")+`,
				released_from_quarantine = released_from_quarantine OR $19,
				addresses_on_name = addresses_on_name + $20
			WHERE tenant_id = $1 AND id = $2`,
			d.TenantID.String(), id.String(), d.Reports, d.Received, d.AssetsCreated, d.AssetsUpdated,
			applied.created, applied.still, applied.reopened, applied.closed, d.Skipped, d.Failed, d.Suppressed,
			applied.rows, applied.truncated, string(errs), at, outcomes, d.Released, d.AddressesOnName)
		if err != nil {
			return fmt.Errorf("update receipt counts: %w", err)
		}
		rowTool := tool
		if rowTool == "" {
			rowTool = receiptTool
		}
		if err := upsertReceiptTool(ctx, tx, d.TenantID, id, rowTool, d.Instance, receiptToolCounts{
			reports: d.Reports, received: d.Received, created: applied.created, still: applied.still,
			reopened: applied.reopened, closed: applied.closed, skipped: d.Skipped, failed: d.Failed,
			suppressed: d.Suppressed, assetsCreated: d.AssetsCreated, assetsUpdated: d.AssetsUpdated,
			outcomes: outcomes, released: releasedReports(d),
		}, at); err != nil {
			return err
		}
		if err := recordCoverageDecision(ctx, tx, d, id, at); err != nil {
			return err
		}
		if err := releaseQuarantined(ctx, tx, d, id, kind); err != nil {
			return err
		}
		if kind == ingestreceipt.SourceScanRun {
			if err := syncRunFindings(ctx, tx, d.TenantID, ref); err != nil {
				return err
			}
		}
		return upsertIngestFact(ctx, tx, d, kind, tool, at, applied)
	})
	if err != nil {
		return shared.ID{}, err
	}
	return id, nil
}

// releaseQuarantined moves the findings of a released report out of the
// receipt's quarantined outcome and out of received. The receipt counted them
// as received (quarantined) when the report was held; the release counts the
// same findings again as received with their real outcomes, so without this
// a window holding the hold and the release counts the report twice. It never
// takes more than the receipt holds as quarantined (a release landing on a
// receipt that did not record the hold changes nothing), keeps the rows of
// the receipt summing to its counts, and takes the same amount off the day's
// fact that recorded the hold.
func releaseQuarantined(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID, kind ingestreceipt.SourceKind) error {
	if !d.Released || d.ReleasedFindings <= 0 {
		return nil
	}
	held, err := heldQuarantine(ctx, tx, d.TenantID, receiptID)
	if err != nil {
		return err
	}

	var day time.Time
	if err := tx.QueryRowContext(ctx, `SELECT (created_at AT TIME ZONE 'UTC')::date FROM ingest_receipts WHERE tenant_id = $1 AND id = $2`,
		d.TenantID.String(), receiptID.String()).Scan(&day); err != nil {
		return fmt.Errorf("read receipt day: %w", err)
	}
	want, total := d.ReleasedFindings, 0
	for _, h := range held {
		if want == 0 {
			break
		}
		take := min(want, h.held)
		want -= take
		total += take
		if _, err := tx.ExecContext(ctx, `
			UPDATE ingest_receipt_tools SET received = received - $5,
				outcomes = CASE WHEN $6 = 0 THEN outcomes - 'quarantined'
					ELSE jsonb_set(outcomes, '{quarantined}', to_jsonb($6::int)) END
			WHERE tenant_id = $1 AND receipt_id = $2 AND tool = $3 AND instance_kind = $4 AND instance_id = $7`,
			d.TenantID.String(), receiptID.String(), h.tool, h.kind, take, h.held-take, h.id); err != nil {
			return fmt.Errorf("release held row: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE dash_ingest_day SET received = GREATEST(received - $5, 0)
			WHERE tenant_id = $1 AND day = $2 AND source_kind = $3 AND tool = $4`,
			d.TenantID.String(), day, kind.FactKind(), h.tool, take); err != nil {
			return fmt.Errorf("release held fact: %w", err)
		}
	}
	if total == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ingest_receipts SET findings_received = findings_received - $3,
			outcomes = CASE WHEN COALESCE((outcomes->>'quarantined')::int, 0) <= $3 THEN outcomes - 'quarantined'
				ELSE jsonb_set(outcomes, '{quarantined}', to_jsonb((outcomes->>'quarantined')::int - $3)) END
		WHERE tenant_id = $1 AND id = $2`, d.TenantID.String(), receiptID.String(), total); err != nil {
		return fmt.Errorf("release held receipt: %w", err)
	}
	return nil
}

// heldRow is a sender row of a receipt that still holds quarantined findings.
type heldRow struct {
	tool, kind, id string
	held           int
}

// heldQuarantine locks and returns the receipt's sender rows that hold
// quarantined findings.
func heldQuarantine(ctx context.Context, tx *sql.Tx, tenantID, receiptID shared.ID) ([]heldRow, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT tool, instance_kind, instance_id, (outcomes->>'quarantined')::int
		FROM ingest_receipt_tools
		WHERE tenant_id = $1 AND receipt_id = $2 AND COALESCE((outcomes->>'quarantined')::int, 0) > 0
		ORDER BY last_at, tool, instance_kind, instance_id FOR UPDATE`, tenantID.String(), receiptID.String())
	if err != nil {
		return nil, fmt.Errorf("read held rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var held []heldRow
	for rows.Next() {
		var h heldRow
		if err := rows.Scan(&h.tool, &h.kind, &h.id, &h.held); err != nil {
			return nil, fmt.Errorf("scan held row: %w", err)
		}
		held = append(held, h)
	}
	return held, rows.Err()
}

// maxInstanceID and maxInstanceName are the widths of
// ingest_receipt_tools.instance_id and instance_name.
const (
	maxInstanceID   = 128
	maxInstanceName = 255
)

// receiptToolCounts are what one delta adds to its tool's row.
type receiptToolCounts struct {
	reports, received, created, still, reopened, closed int
	skipped, failed, suppressed                         int
	assetsCreated, assetsUpdated                        int
	// outcomes is the delta's outcome map as JSON ("{}" when none).
	outcomes string
	// released is the reports applied from the results quarantine.
	released int
}

// releasedReports is the number of reports a delta applied from the
// quarantine (its reports when it is marked released).
func releasedReports(d *ingestreceipt.Delta) int {
	if d.Released {
		return max(d.Reports, 1)
	}
	return 0
}

func (c receiptToolCounts) empty() bool {
	return c == receiptToolCounts{} || c == receiptToolCounts{outcomes: emptyOutcomes}
}

// outcomesOrEmpty is o, or the empty map when o is unset.
func outcomesOrEmpty(o string) string {
	if o == "" {
		return emptyOutcomes
	}
	return o
}

// emptyOutcomes is the JSON of no outcomes.
const emptyOutcomes = "{}"

// outcomesJSON is a delta's outcome map with the repeats the repository
// found added to OutcomeMerged, as JSON. Unknown codes are refused, so a
// receipt only ever holds the fixed vocabulary.
func outcomesJSON(in map[string]int, merged int) (string, error) {
	out := make(map[string]int, len(in)+1)
	for k, v := range in {
		if !ingestreceipt.IsOutcome(k) {
			return "", fmt.Errorf("%w: unknown receipt outcome %q", shared.ErrValidation, k)
		}
		if v > 0 {
			out[k] = v
		}
	}
	if merged > 0 {
		out[ingestreceipt.OutcomeMerged] += merged
	}
	if len(out) == 0 {
		return emptyOutcomes, nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("receipt outcomes: %w", err)
	}
	return string(b), nil
}

// addOutcomesSQL adds the outcome map in the parameter to the jsonb column,
// code by code.
func addOutcomesSQL(col, param string) string {
	return `(SELECT COALESCE(jsonb_object_agg(k, n), '{}'::jsonb) FROM (
		SELECT k, SUM(n)::int AS n FROM (
			SELECT key AS k, value::int AS n FROM jsonb_each_text(` + col + `)
			UNION ALL SELECT key, value::int FROM jsonb_each_text(` + param + `::jsonb)
		) parts GROUP BY k) sums)`
}

// countAlreadyOnReceipt counts the findings the delta names (created,
// reopened, still detected) that an earlier delta of the receipt already
// recorded: the same finding seen again by another report of the run.
func countAlreadyOnReceipt(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID) (int, error) {
	ids := uniqueIDs(append(append([]shared.ID{}, d.Created...), d.Reopened...))
	fps := nonEmptyUnique(d.StillDetected)
	if len(ids) == 0 && len(fps) == 0 {
		return 0, nil
	}
	var n int
	err := tx.QueryRowContext(ctx, `
		SELECT count(DISTINCT f.id) FROM findings f
		JOIN finding_ingest_actions a ON a.receipt_id = $2 AND a.finding_id = f.id
		WHERE f.tenant_id = $1 AND (f.id = ANY($3::uuid[]) OR f.fingerprint = ANY($4::text[]))`,
		d.TenantID.String(), receiptID.String(), idArray(ids), pq.Array(fps)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count repeats on receipt: %w", err)
	}
	return n, nil
}

// upsertReceiptTool adds a delta's counts to the row of its tool and sender
// on the receipt, so the rows of a receipt always sum to its counts. A delta
// that names no sender (a coverage decision) adds to the row of the sender
// that last reported this tool on the receipt, or to a row without a sender.
func upsertReceiptTool(ctx context.Context, tx *sql.Tx, tenantID, receiptID shared.ID, tool string,
	inst ingestreceipt.Instance, c receiptToolCounts, at time.Time) error {
	if c.empty() {
		return nil
	}
	if tool == "" {
		tool = unknownTool
	}
	kind, iid, name := inst.Kind, clipRunes(inst.ID, maxInstanceID), clipRunes(inst.Name, maxInstanceName)
	if !ingestreceipt.IsInstanceKind(kind) || iid == "" {
		kind = ""
	}
	if kind == "" {
		iid, name = "", ""
		err := tx.QueryRowContext(ctx, `
			SELECT instance_kind, instance_id FROM ingest_receipt_tools
			WHERE tenant_id = $1 AND receipt_id = $2 AND tool = $3
			ORDER BY last_at DESC, instance_kind, instance_id LIMIT 1`,
			tenantID.String(), receiptID.String(), tool).Scan(&kind, &iid)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("receipt tool sender: %w", err)
		}
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO ingest_receipt_tools (tenant_id, receipt_id, tool, instance_kind, instance_id, instance_name,
			reports, received, created, still_detected, reopened, closed, skipped, failed, suppressed,
			assets_created, assets_updated, first_at, last_at, outcomes, released_reports)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $18, $19::jsonb, $20)
		ON CONFLICT (receipt_id, tool, instance_kind, instance_id) DO UPDATE SET
			instance_name = COALESCE(NULLIF(EXCLUDED.instance_name, ''), ingest_receipt_tools.instance_name),
			reports = ingest_receipt_tools.reports + EXCLUDED.reports,
			received = ingest_receipt_tools.received + EXCLUDED.received,
			created = ingest_receipt_tools.created + EXCLUDED.created,
			still_detected = ingest_receipt_tools.still_detected + EXCLUDED.still_detected,
			reopened = ingest_receipt_tools.reopened + EXCLUDED.reopened,
			closed = ingest_receipt_tools.closed + EXCLUDED.closed,
			skipped = ingest_receipt_tools.skipped + EXCLUDED.skipped,
			failed = ingest_receipt_tools.failed + EXCLUDED.failed,
			suppressed = ingest_receipt_tools.suppressed + EXCLUDED.suppressed,
			assets_created = ingest_receipt_tools.assets_created + EXCLUDED.assets_created,
			assets_updated = ingest_receipt_tools.assets_updated + EXCLUDED.assets_updated,
			released_reports = ingest_receipt_tools.released_reports + EXCLUDED.released_reports,
			last_at = GREATEST(ingest_receipt_tools.last_at, EXCLUDED.last_at),
			outcomes = `+addOutcomesSQL("ingest_receipt_tools.outcomes", "EXCLUDED.outcomes")+``,
		tenantID.String(), receiptID.String(), tool, kind, iid, name,
		c.reports, c.received, c.created, c.still, c.reopened, c.closed, c.skipped, c.failed, c.suppressed,
		c.assetsCreated, c.assetsUpdated, at, outcomesOrEmpty(c.outcomes), c.released)
	if err != nil {
		return fmt.Errorf("upsert receipt tool: %w", err)
	}
	return nil
}

// clipRunes shortens s to at most n runes.
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// runSightedSQL is the findings a run's receipt says it reported: created,
// still detected and reopened (each finding once, whatever the number of
// commands). The sensor's own count (command result findings_count) is 0 for
// tools that report through ingest, so the receipt is the run's count.
const runSightedSQL = `(SELECT findings_created + findings_updated + findings_reopened
	FROM ingest_receipts WHERE tenant_id = scan_runs.tenant_id AND source_kind = 'scan_run' AND source_ref = scan_runs.id::text)`

// syncRunFindings raises the run's total_findings to what its receipt holds,
// as each report lands, so a running run shows its findings live. It never
// lowers the figure.
func syncRunFindings(ctx context.Context, tx *sql.Tx, tenantID shared.ID, runID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE scan_runs SET total_findings = GREATEST(total_findings, COALESCE(`+runSightedSQL+`, 0))
		WHERE tenant_id = $1 AND id = $2::uuid`, tenantID.String(), runID); err != nil {
		return fmt.Errorf("sync run findings: %w", err)
	}
	return nil
}

// recordCoverageDecision stores a command's coverage decision on the
// receipt (replacing an earlier evaluation of the same command) and sets the
// receipt's coverage and untouched count from all its decisions.
func recordCoverageDecision(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID, at time.Time) error {
	if d.Coverage != ingestreceipt.CoverageFull || d.Source.CommandID == nil {
		return nil
	}
	untouched := 0
	if d.Untouched != nil {
		untouched = max(*d.Untouched, 0)
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO ingest_receipt_coverage (tenant_id, receipt_id, command_id, note, untouched, decided_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (receipt_id, command_id) DO UPDATE
			SET note = EXCLUDED.note, untouched = EXCLUDED.untouched, decided_at = EXCLUDED.decided_at`,
		d.TenantID.String(), receiptID.String(), d.Source.CommandID.String(), d.CoverageNote, untouched, at)
	if err != nil {
		return fmt.Errorf("record coverage decision: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE ingest_receipts r SET
			coverage = 'full',
			coverage_note = $3,
			findings_untouched = (SELECT COALESCE(SUM(c.untouched), 0) FROM ingest_receipt_coverage c
				WHERE c.tenant_id = r.tenant_id AND c.receipt_id = r.id)
		WHERE r.tenant_id = $1 AND r.id = $2`, d.TenantID.String(), receiptID.String(), d.CoverageNote)
	if err != nil {
		return fmt.Errorf("update receipt coverage: %w", err)
	}
	return nil
}

// resolveReceiptSource returns the receipt key of a source: a command in a
// scan run counts toward the run's receipt.
func resolveReceiptSource(ctx context.Context, tx rowQuerier, tenantID shared.ID, s ingestreceipt.Source) (ingestreceipt.SourceKind, string, error) {
	if s.CommandID == nil {
		if !s.Kind.IsValid() || s.Ref == "" || len(s.Ref) > 128 {
			return "", "", fmt.Errorf("%w: invalid receipt source", shared.ErrValidation)
		}
		return s.Kind, s.Ref, nil
	}
	var run sql.NullString
	err := tx.QueryRowContext(ctx, `
		SELECT st.scan_run_id::text
		FROM commands c
		LEFT JOIN scan_run_steps st ON st.id = c.scan_run_step_id
		WHERE c.tenant_id = $1 AND c.id = $2`, tenantID.String(), s.CommandID.String()).Scan(&run)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("%w: command of the receipt", shared.ErrNotFound)
	}
	if err != nil {
		return "", "", fmt.Errorf("resolve receipt command: %w", err)
	}
	if run.Valid && run.String != "" {
		return ingestreceipt.SourceScanRun, run.String, nil
	}
	return ingestreceipt.SourceCommand, s.CommandID.String(), nil
}

// appliedActions are the counts the action rows of one delta added.
type appliedActions struct {
	created, reopened, closed, still int
	decided, items                   int
	rows                             int
	truncated                        bool
}

// insertReceiptActions writes the delta's action rows, the first action of
// a finding in a receipt winning (ON CONFLICT DO NOTHING, in the order of
// ingestreceipt.AllActions), at most MaxActionsPerReceipt rows per receipt.
// A count is the rows a list added; past the cap the rest of the list is
// counted from its length and the receipt is marked truncated.
func insertReceiptActions(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID, at time.Time, recorded int) (appliedActions, error) {
	var out appliedActions
	remaining := ingestreceipt.MaxActionsPerReceipt - recorded
	insert := func(action ingestreceipt.Action, candidates int, match string, arg any) (int, error) {
		if candidates == 0 {
			return 0, nil
		}
		limit := min(candidates, max(remaining, 0))
		n := 0
		if limit > 0 {
			err := tx.QueryRowContext(ctx, `
				WITH ins AS (
					INSERT INTO finding_ingest_actions (tenant_id, receipt_id, finding_id, action, created_at)
					SELECT f.tenant_id, $2, f.id, $3, $4
					FROM findings f
					WHERE f.tenant_id = $1 AND `+match+`
					LIMIT $6
					ON CONFLICT (receipt_id, finding_id) DO NOTHING
					RETURNING 1
				)
				SELECT count(*) FROM ins`,
				d.TenantID.String(), receiptID.String(), string(action), at, arg, limit).Scan(&n)
			if err != nil {
				return 0, fmt.Errorf("record %s actions: %w", action, err)
			}
		}
		remaining -= n
		out.rows += n
		if candidates > limit {
			out.truncated = true
			return n + candidates - limit, nil
		}
		return n, nil
	}
	var err error
	// Policy-decided new findings first: their row (with the policy) wins
	// over the created row the same finding also has.
	if out.decided, err = insertDecided(ctx, tx, d, receiptID, at, &remaining, &out); err != nil {
		return out, err
	}
	if out.created, err = insert(ingestreceipt.ActionCreated, len(uniqueIDs(d.Created)), "f.id = ANY($5::uuid[])", idArray(d.Created)); err != nil {
		return out, err
	}
	if out.reopened, err = insert(ingestreceipt.ActionReopened, len(uniqueIDs(d.Reopened)), "f.id = ANY($5::uuid[])", idArray(d.Reopened)); err != nil {
		return out, err
	}
	if out.closed, err = insert(ingestreceipt.ActionClosed, len(uniqueIDs(d.Closed)), "f.id = ANY($5::uuid[])", idArray(d.Closed)); err != nil {
		return out, err
	}
	fps := nonEmptyUnique(d.StillDetected)
	if out.still, err = insert(ingestreceipt.ActionStillDetected, len(fps), "f.fingerprint = ANY($5::text[])", pq.Array(fps)); err != nil {
		return out, err
	}
	if out.items, err = insertItems(ctx, tx, d, receiptID, at, &remaining, &out); err != nil {
		return out, err
	}
	return out, nil
}

// insertDecided writes the action rows of new findings a policy decided,
// with the policy kind, rule and version, within the receipt's row cap.
func insertDecided(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID, at time.Time,
	remaining *int, out *appliedActions) (int, error) {
	if len(d.Decided) == 0 {
		return 0, nil
	}
	rows := d.Decided
	if len(rows) > max(*remaining, 0) {
		rows, out.truncated = rows[:max(*remaining, 0)], true
	}
	n := 0
	if len(rows) > 0 {
		ids := make([]string, len(rows))
		actions := make([]string, len(rows))
		policies := make([]string, len(rows))
		policyIDs := make([]sql.NullString, len(rows))
		versions := make([]int64, len(rows))
		for i, a := range rows {
			ids[i], actions[i], policies[i], versions[i] = a.FindingID.String(), string(a.Action), a.Policy, a.PolicyVersion
			if a.PolicyID != nil {
				policyIDs[i] = sql.NullString{String: a.PolicyID.String(), Valid: true}
			}
		}
		err := tx.QueryRowContext(ctx, `
			WITH v AS (
				SELECT * FROM unnest($3::uuid[], $4::text[], $5::text[], $6::uuid[], $7::bigint[])
					AS t(finding_id, action, policy, policy_id, policy_version)
			), ins AS (
				INSERT INTO finding_ingest_actions (tenant_id, receipt_id, finding_id, action, created_at, policy, policy_id, policy_version)
				SELECT f.tenant_id, $2, f.id, v.action, $8, NULLIF(v.policy, ''), v.policy_id, NULLIF(v.policy_version, 0)
				FROM v JOIN findings f ON f.tenant_id = $1 AND f.id = v.finding_id
				ON CONFLICT (receipt_id, finding_id) DO NOTHING
				RETURNING 1
			)
			SELECT count(*) FROM ins`,
			d.TenantID.String(), receiptID.String(), pq.Array(ids), pq.Array(actions), pq.Array(policies),
			pq.Array(policyIDs), pq.Array(versions), at).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("record decided actions: %w", err)
		}
	}
	*remaining -= n
	out.rows += n
	return n + len(d.Decided) - len(rows), nil
}

// maxItemTitle bounds the title kept for an item.
const maxItemTitle = 200

// insertItems writes the items the delta did not turn into findings
// (filtered, out of scope, rejected, quarantined), within the row cap.
// Only an identity key, the asset, tool, a cut title and the severity are
// kept: no evidence.
func insertItems(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, receiptID shared.ID, at time.Time,
	remaining *int, out *appliedActions) (int, error) {
	if len(d.Items) == 0 {
		return 0, nil
	}
	rows := d.Items
	if len(rows) > max(*remaining, 0) {
		rows, out.truncated = rows[:max(*remaining, 0)], true
	}
	n := 0
	if len(rows) > 0 {
		var (
			keys, disps, reasons, tools, titles, sevs, policies = make([]string, len(rows)), make([]string, len(rows)),
				make([]string, len(rows)), make([]string, len(rows)), make([]string, len(rows)), make([]string, len(rows)), make([]string, len(rows))
			assets, policyIDs = make([]sql.NullString, len(rows)), make([]sql.NullString, len(rows))
			versions          = make([]int64, len(rows))
		)
		for i, it := range rows {
			if !it.Disposition.IsValid() || it.Key == "" {
				return 0, fmt.Errorf("%w: receipt item needs a key and a disposition", shared.ErrValidation)
			}
			keys[i], disps[i], reasons[i] = it.Key, string(it.Disposition), clip(it.ReasonCode, 32)
			tools[i], titles[i], sevs[i], policies[i] = clip(it.Tool, 100), clip(it.Title, maxItemTitle), clip(it.Severity, 16), clip(it.Policy, 32)
			versions[i] = it.PolicyVersion
			if it.AssetID != nil {
				assets[i] = sql.NullString{String: it.AssetID.String(), Valid: true}
			}
			if it.PolicyID != nil {
				policyIDs[i] = sql.NullString{String: it.PolicyID.String(), Valid: true}
			}
		}
		err := tx.QueryRowContext(ctx, `
			WITH ins AS (
				INSERT INTO ingest_receipt_items (tenant_id, receipt_id, item_key, disposition, reason_code, asset_id,
					tool_name, title, severity, policy, policy_id, policy_version, created_at)
				SELECT $1, $2, v.k, v.d, v.r, v.a, NULLIF(v.t, ''), NULLIF(v.ti, ''), NULLIF(v.s, ''), NULLIF(v.p, ''), v.pid,
					NULLIF(v.ver, 0), $13
				FROM unnest($3::text[], $4::text[], $5::text[], $6::uuid[], $7::text[], $8::text[], $9::text[], $10::text[],
					$11::uuid[], $12::bigint[]) AS v(k, d, r, a, t, ti, s, p, pid, ver)
				ON CONFLICT (receipt_id, item_key) DO NOTHING
				RETURNING 1
			)
			SELECT count(*) FROM ins`,
			d.TenantID.String(), receiptID.String(), pq.Array(keys), pq.Array(disps), pq.Array(reasons), pq.Array(assets),
			pq.Array(tools), pq.Array(titles), pq.Array(sevs), pq.Array(policies), pq.Array(policyIDs), pq.Array(versions), at).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("record receipt items: %w", err)
		}
	}
	*remaining -= n
	out.rows += n
	return n + len(d.Items) - len(rows), nil
}

// upsertIngestFact adds the delta to the day's dash_ingest_day row.
func upsertIngestFact(ctx context.Context, tx *sql.Tx, d *ingestreceipt.Delta, kind ingestreceipt.SourceKind, tool string, at time.Time, a appliedActions) error {
	if d.Reports == 0 && d.Received == 0 && a.created == 0 && a.still == 0 && a.reopened == 0 &&
		a.closed == 0 && d.Skipped == 0 && d.Failed == 0 && d.Suppressed == 0 {
		return nil
	}
	if tool == "" {
		tool = unknownTool
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO dash_ingest_day (tenant_id, day, source_kind, tool, reports, received, created,
			still_detected, reopened, closed, skipped, failed, suppressed)
		VALUES ($1, ($2::timestamptz AT TIME ZONE 'UTC')::date, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (tenant_id, day, source_kind, tool) DO UPDATE SET
			reports = dash_ingest_day.reports + EXCLUDED.reports,
			received = dash_ingest_day.received + EXCLUDED.received,
			created = dash_ingest_day.created + EXCLUDED.created,
			still_detected = dash_ingest_day.still_detected + EXCLUDED.still_detected,
			reopened = dash_ingest_day.reopened + EXCLUDED.reopened,
			closed = dash_ingest_day.closed + EXCLUDED.closed,
			skipped = dash_ingest_day.skipped + EXCLUDED.skipped,
			failed = dash_ingest_day.failed + EXCLUDED.failed,
			suppressed = dash_ingest_day.suppressed + EXCLUDED.suppressed`,
		d.TenantID.String(), at, kind.FactKind(), tool, d.Reports, d.Received, a.created, a.still,
		a.reopened, a.closed, d.Skipped, d.Failed, d.Suppressed)
	if err != nil {
		return fmt.Errorf("upsert ingest fact: %w", err)
	}
	return nil
}

// mergeErrorsHead and mergeErrorsTail wrap a JSON array parameter appended to
// errors, keeping the first MaxErrors (100) entries; each query puts its
// parameter number between them (string constants only).
const mergeErrorsHead = `(SELECT COALESCE(jsonb_agg(e.value ORDER BY e.ord), '[]'::jsonb)
		FROM (SELECT value, ord FROM jsonb_array_elements(errors || `
const mergeErrorsTail = `::jsonb) WITH ORDINALITY AS x(value, ord)
			ORDER BY ord LIMIT 100) e)`

// CreateUpload records the start of an upload: its receipt exists before
// anything is written, so every finding and asset it writes names an
// existing producer.
func (r *IngestReceiptRepository) CreateUpload(ctx context.Context, u *ingestreceipt.Upload) error {
	if u == nil || u.TenantID.IsZero() || u.ID.IsZero() {
		return fmt.Errorf("%w: upload receipt needs a tenant and an id", shared.ErrValidation)
	}
	var actor any
	if u.ActorUserID != nil {
		actor = u.ActorUserID.String()
	}
	status := u.Status
	if status == "" {
		status = ingestreceipt.StatusProcessing
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO ingest_receipts (id, tenant_id, actor_user_id, source_kind, source_ref, format, filename_sha256, status)
		VALUES ($1, $2, $3, 'upload', $6, NULLIF($4, ''), NULLIF($5, ''), $7)`,
		u.ID.String(), u.TenantID.String(), actor, u.Format, u.FilenameSHA256, u.ID.String(), status)
	if err != nil {
		return fmt.Errorf("create upload receipt: %w", err)
	}
	return nil
}

// MarkUploadProcessing moves a queued upload receipt to processing (the
// ingest worker picked it up).
func (r *IngestReceiptRepository) MarkUploadProcessing(ctx context.Context, tenantID, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE ingest_receipts SET status = 'processing', updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND source_kind = 'upload' AND status = 'queued'`,
		tenantID.String(), id.String()); err != nil {
		return fmt.Errorf("mark upload receipt processing: %w", err)
	}
	return nil
}

// FinishUpload stores what an upload adds when it is done (the file-level
// counts; the findings counts were recorded by its ingests).
func (r *IngestReceiptRepository) FinishUpload(ctx context.Context, tenantID, id shared.ID, res *ingestreceipt.UploadResult) error {
	if res == nil {
		return fmt.Errorf("%w: upload result", shared.ErrValidation)
	}
	errs, err := json.Marshal(clipErrors(res.Errors))
	if err != nil {
		return fmt.Errorf("receipt errors: %w", err)
	}
	var untouched any
	if res.Untouched != nil {
		untouched = *res.Untouched
	}
	var closing any
	if res.Closing != nil {
		b, err := json.Marshal(res.Closing)
		if err != nil {
			return fmt.Errorf("receipt closing: %w", err)
		}
		closing = string(b)
	}
	status := res.Status
	if status == "" {
		status = ingestreceipt.StatusCompleted
	}
	out, err := r.db.ExecContext(ctx, `
		UPDATE ingest_receipts SET
			status = $3,
			format = COALESCE(NULLIF($4, ''), format),
			skipped = skipped + $5,
			findings_received = findings_received + $5,
			components = components + $6,
			statements = statements + $7,
			vex_stored = vex_stored + $8,
			vex_closed = vex_closed + $9,
			coverage = CASE WHEN $10 = 'full' THEN 'full' ELSE coverage END,
			coverage_note = COALESCE(NULLIF($11, ''), coverage_note),
			findings_untouched = CASE WHEN $12::integer IS NULL THEN findings_untouched ELSE $12::integer END,
			errors = `+mergeErrorsHead+`$13`+mergeErrorsTail+`,
			closing = COALESCE($14::jsonb, closing),
			finished_at = now(),
			updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND source_kind = 'upload'`,
		tenantID.String(), id.String(), status, res.Format, res.Skipped, res.Components, res.Statements,
		res.VEXStored, res.VEXRequested, res.Coverage, res.CoverageNote, untouched, string(errs), closing)
	if err != nil {
		return fmt.Errorf("finish upload receipt: %w", err)
	}
	if n, _ := out.RowsAffected(); n == 0 {
		return shared.ErrNotFound
	}
	if res.Skipped == 0 {
		return nil
	}
	// The file-level skipped count joins the upload's tool row, so the tool
	// rows still sum to the receipt. What the parser skipped was received
	// (it was in the upload) and not imported: it counts on both sides, so
	// the receipt reconciles.
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO ingest_receipt_tools (tenant_id, receipt_id, tool, instance_kind, instance_id, received, skipped, first_at, last_at)
		SELECT tenant_id, id, `+receiptToolSQL+`, '`+ingestreceipt.InstanceImport+`', '`+ingestreceipt.InstanceImport+`', $3, $3, now(), now()
		FROM ingest_receipts WHERE tenant_id = $1 AND id = $2 AND source_kind = 'upload'
		ON CONFLICT (receipt_id, tool, instance_kind, instance_id) DO UPDATE SET
			received = ingest_receipt_tools.received + EXCLUDED.received,
			skipped = ingest_receipt_tools.skipped + EXCLUDED.skipped,
			last_at = GREATEST(ingest_receipt_tools.last_at, EXCLUDED.last_at)`,
		tenantID.String(), id.String(), res.Skipped)
	if err != nil {
		return fmt.Errorf("finish upload receipt tool: %w", err)
	}
	return nil
}

// Get returns a receipt of the tenant; another tenant's is ErrNotFound.
func (r *IngestReceiptRepository) Get(ctx context.Context, tenantID, id shared.ID) (*ingestreceipt.Receipt, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+receiptColumns+` FROM ingest_receipts WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String())
	rec, err := scanReceipt(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	return rec, err
}

// receiptColumns reads a scan run's receipt as processing while the run is
// still going: the sensor-fed receipt row itself is created as completed.
const receiptColumns = `id::text, tenant_id::text, source_kind, source_ref, actor_user_id::text,
	COALESCE(tool_name, ''), COALESCE(format, ''), COALESCE(filename_sha256, ''), coverage, COALESCE(coverage_note, ''),
	CASE WHEN source_kind = 'scan_run' AND EXISTS (SELECT 1 FROM scan_runs sr
		WHERE sr.tenant_id = ingest_receipts.tenant_id AND sr.id::text = ingest_receipts.source_ref
		AND sr.status IN ('pending', 'running')) THEN 'processing' ELSE status END,
	reports, findings_received, assets_created, assets_updated, components, statements, vex_stored, vex_closed,
	findings_created, findings_updated, findings_reopened, findings_closed, findings_untouched,
	skipped, findings_failed, findings_suppressed, actions_recorded, actions_truncated, errors,
	created_at, updated_at, finished_at, outcomes, released_from_quarantine, closing, addresses_on_name`

type receiptScanner interface{ Scan(...any) error }

func scanReceipt(s receiptScanner) (*ingestreceipt.Receipt, error) {
	var (
		rec              ingestreceipt.Receipt
		id, tenant, kind string
		actor            sql.NullString
		untouched        sql.NullInt64
		errs             []byte
		finished         sql.NullTime
		outcomes         []byte
		closing          []byte
	)
	err := s.Scan(&id, &tenant, &kind, &rec.SourceRef, &actor, &rec.ToolName, &rec.Format, &rec.FilenameSHA256, &rec.Coverage,
		&rec.CoverageNote, &rec.Status, &rec.Reports, &rec.Received, &rec.AssetsCreated, &rec.AssetsUpdated,
		&rec.Components, &rec.Statements, &rec.VEXStored, &rec.VEXRequested,
		&rec.Counts.Created, &rec.Counts.StillDetected, &rec.Counts.Reopened, &rec.Counts.Closed, &untouched,
		&rec.Counts.Skipped, &rec.Counts.Failed, &rec.Counts.Suppressed, &rec.ActionsRecorded, &rec.ActionsTruncated,
		&errs, &rec.CreatedAt, &rec.UpdatedAt, &finished, &outcomes, &rec.ReleasedFromQuarantine, &closing,
		&rec.AddressesOnName)
	if err != nil {
		return nil, err
	}
	rec.ID, _ = shared.IDFromString(id)
	rec.TenantID, _ = shared.IDFromString(tenant)
	rec.SourceKind = ingestreceipt.SourceKind(kind)
	if actor.Valid {
		if a, err := shared.IDFromString(actor.String); err == nil {
			rec.ActorUserID = &a
		}
	}
	if untouched.Valid {
		v := int(untouched.Int64)
		rec.Counts.Untouched = &v
	}
	if finished.Valid {
		t := finished.Time
		rec.FinishedAt = &t
	}
	// Stored detail this release cannot read (an older or foreign shape) is
	// shown as an "unreadable" entry instead of failing the whole list of
	// imports with a 500. The stored value is not changed.
	if len(errs) > 0 {
		rec.Errors = decodeReceiptErrors(errs)
	}
	if len(outcomes) > 0 {
		if err := json.Unmarshal(outcomes, &rec.Outcomes); err != nil {
			rec.Outcomes = nil
			rec.Errors = append(rec.Errors, ingestreceipt.ErrorEntry{Index: -1, Code: receiptDetailUnreadable})
		}
	}
	if len(closing) > 0 {
		c := ingestreceipt.NewClosing()
		if err := json.Unmarshal(closing, c); err != nil {
			c = nil
			rec.Errors = append(rec.Errors, ingestreceipt.ErrorEntry{Index: -1, Code: receiptDetailUnreadable})
		}
		rec.Closing = c
	}
	return &rec, nil
}

// PurgeActionsForPlatform deletes up to limit action rows older than before (all
// tenants: a platform retention job). Returns the rows deleted.
func (r *IngestReceiptRepository) PurgeActionsForPlatform(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM finding_ingest_actions
		WHERE ctid IN (SELECT ctid FROM finding_ingest_actions WHERE created_at < $1 LIMIT $2)`, before, limit)
	if err != nil {
		return 0, fmt.Errorf("purge receipt actions: %w", err)
	}
	n, _ := res.RowsAffected()
	// The items a receipt did not turn into findings follow the same rule.
	res, err = r.db.ExecContext(ctx, `
		DELETE FROM ingest_receipt_items
		WHERE ctid IN (SELECT ctid FROM ingest_receipt_items WHERE created_at < $1 LIMIT $2)`, before, limit)
	if err != nil {
		return n, fmt.Errorf("purge receipt items: %w", err)
	}
	m, _ := res.RowsAffected()
	return n + m, nil
}

// PurgeRunReceiptsForPlatform deletes up to limit receipts of runs (never uploads: an
// upload receipt is the producer record of what it wrote) last updated
// before before. Their action rows go with them.
func (r *IngestReceiptRepository) PurgeRunReceiptsForPlatform(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM ingest_receipts
		WHERE id IN (SELECT id FROM ingest_receipts WHERE source_kind <> 'upload' AND updated_at < $1 LIMIT $2)`, before, limit)
	if err != nil {
		return 0, fmt.Errorf("purge run receipts: %w", err)
	}
	return res.RowsAffected()
}

// PurgeFactsForPlatform deletes up to limit dash_ingest_day rows of days before before.
func (r *IngestReceiptRepository) PurgeFactsForPlatform(ctx context.Context, before time.Time, limit int) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM dash_ingest_day
		WHERE ctid IN (SELECT ctid FROM dash_ingest_day WHERE day < ($1::timestamptz AT TIME ZONE 'UTC')::date LIMIT $2)`, before, limit)
	if err != nil {
		return 0, fmt.Errorf("purge ingest facts: %w", err)
	}
	return res.RowsAffected()
}

func clipTool(t string) string {
	if len(t) > maxToolName {
		return t[:maxToolName]
	}
	return t
}

func clipErrors(errs []ingestreceipt.ErrorEntry) []ingestreceipt.ErrorEntry {
	if errs == nil {
		return []ingestreceipt.ErrorEntry{}
	}
	if len(errs) > ingestreceipt.MaxErrors {
		return errs[:ingestreceipt.MaxErrors]
	}
	return errs
}

func uniqueIDs(ids []shared.ID) []shared.ID {
	seen := make(map[shared.ID]struct{}, len(ids))
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if id.IsZero() {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func idArray(ids []shared.ID) any {
	u := uniqueIDs(ids)
	s := make([]string, len(u))
	for i, id := range u {
		s[i] = id.String()
	}
	return pq.Array(s)
}

// nonEmptyUnique is the distinct non-empty strings of in, in order.
func nonEmptyUnique(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range uniqueStrings(in) {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// receiptDetailUnreadable is the error code shown for stored receipt detail
// that does not decode.
const receiptDetailUnreadable = "receipt_detail_unreadable"

// decodeReceiptErrors decodes the stored error list one entry at a time: an
// entry that does not decode reads as an unreadable entry at its position.
func decodeReceiptErrors(raw []byte) []ingestreceipt.ErrorEntry {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return []ingestreceipt.ErrorEntry{{Index: -1, Code: receiptDetailUnreadable}}
	}
	out := make([]ingestreceipt.ErrorEntry, 0, len(items))
	for i, it := range items {
		var e ingestreceipt.ErrorEntry
		if err := json.Unmarshal(it, &e); err != nil {
			e = ingestreceipt.ErrorEntry{Index: i, Code: receiptDetailUnreadable}
		}
		out = append(out, e)
	}
	return out
}
