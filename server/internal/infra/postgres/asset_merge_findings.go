package postgres

// Findings in an asset merge (RFC-043 §9, §14).
//
// A finding's fingerprint embeds its asset id, so a finding moved to the kept
// asset must be re-keyed. When the re-keyed fingerprint is already taken — the
// kept asset (or another merged asset) has the same finding — the two are one
// finding. The earliest-created one survives; the other becomes a tombstone
// (status duplicate, duplicate_of = survivor) after its state and every row
// that references it have been carried over. No finding is ever deleted: a
// delete would cascade comments, activities, approvals, evidence, retests and
// more (see findingMergeRefs).
//
// All of it runs inside the merge transaction, before the findings are moved.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// findingMergeRefs are the columns that reference findings.id. A loser's rows
// move to the survivor; rows whose unique key the survivor already has are
// dropped (the survivor's copy wins). TestFindingMergeCoversEveryFindingReference
// compares this list with the schema, so a new table cannot be forgotten.
var findingMergeRefs = []mergeRef{
	{table: "finding_comments", column: "finding_id", tenantCol: "tenant_id"},
	{table: "finding_activities", column: "finding_id", tenantCol: "tenant_id"},
	// At most one pending request per finding (ux_finding_status_approvals_pending):
	// settleLoserPendingApproval runs first, so the move cannot collide.
	{table: "finding_status_approvals", column: "finding_id", tenantCol: "tenant_id"},
	{table: "validation_evidence", column: "finding_id", tenantCol: "tenant_id"},
	{table: "pentest_retests", column: "finding_id", tenantCol: "tenant_id"},
	// At most one pending retest per finding (ux_finding_retests_one_pending):
	// settleLoserPendingRetest runs first, so the move cannot collide.
	{table: "finding_retests", column: "finding_id", tenantCol: "tenant_id"},
	{table: "ai_triage_results", column: "finding_id", tenantCol: "tenant_id"},
	// The unique keys (ux_finding_ai_results_current and _run) hold current
	// results only. settleAIResults ends all of the loser first, so the move
	// cannot collide.
	{table: "finding_ai_results", column: "finding_id", tenantCol: "tenant_id"},
	// Automatic triage still has to look at the loser: it looks at the survivor.
	{table: "ai_triage_marks", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid", //nolint:goconst // the system column, as in the merge plan
		keys: []mergeKey{{}}},
	// In an AI check the survivor stands where the loser did, with the answer and
	// what people judged and opened; its own place in the same check wins.
	{table: "ai_check_findings", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"check_id"}}}},
	// Evidence follows its finding (its secrets hang off the evidence row).
	{table: "finding_evidence", column: "finding_id", tenantCol: "tenant_id"},
	{table: "iocs", column: "source_finding_id", tenantCol: "tenant_id"},
	{table: "ioc_matches", column: "finding_id", tenantCol: "tenant_id"},
	{table: "findings", column: "duplicate_of", tenantCol: "tenant_id"},
	// Every key the loser had (rememberFindingKey adds its current one first)
	// resolves to the survivor from now on. The key is the whole primary key,
	// so a move cannot collide.
	{table: "finding_fingerprints", column: "finding_id", tenantCol: "tenant_id"},

	{table: "finding_suppressions", column: "finding_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"suppression_rule_id"}}}},
	{table: "finding_data_flows", column: "finding_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"flow_index"}}}},
	{table: "finding_group_assignments", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"group_id"}}}},
	{table: "compliance_finding_mappings", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"control_id"}}}},
	{table: "compensating_control_findings", column: "finding_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"control_id"}}}},
	// A job's "found in" link follows the finding that stays.
	{table: "campaign_work_item_findings", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"work_item_id"}}}},
	{table: "finding_branch_occurrences", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"branch_id"}}}},
	{table: "finding_verification_checklists", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{}}},
	{table: "finding_remediation_keys", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{}}},
	// The journal of a retired source follows the finding; a restore acts
	// only while the finding is still the closure the retirement made, so
	// a moved row can never reopen anything else. One row per retirement.
	{table: "source_retirement_findings", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"retirement_id"}}}},
	// Ticket links follow the finding; a loser's link to an issue the
	// survivor already links is dropped (one link per finding and issue).
	{table: "ticket_links", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{"integration_id", "external_key"}}}},
	// Copied tracker history keys follow the finding; a key the survivor
	// already has is dropped (its timeline entry moves with the activities).
	{table: "tracker_history_imports", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"integration_id", mergeColKind, "external_id"}}}},
	// Deadline e-mails already sent follow the finding, so nobody is told twice.
	{table: "work_email_due_sent", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{mergeColUserID, mergeColKind, "clock"}}}},
	// Watchers follow the finding; a person who already has a row on the
	// survivor keeps that one (an unsubscribe on the survivor wins).
	{table: "work_item_subscriptions", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{cols: []string{mergeColUserID}}}},
	// One retest check per finding: the survivor's own check stands, a loser's
	// is dropped when the survivor has one and moves otherwise.
	{table: "finding_retest_checks", column: "finding_id", tenantCol: "tenant_id", idCol: "id",
		keys: []mergeKey{{}}},
	// A held automatic issue follows the finding: the release job re-checks the
	// survivor against the policy; the survivor's own hold wins.
	{table: "ticket_create_holds", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"integration_id"}}}},
	// What an upload or run did to the loser is now what it did to the
	// survivor; a receipt that already acted on the survivor keeps its own
	// row (one row per receipt and finding).
	{table: "finding_ingest_actions", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"receipt_id"}}}},
	// The services a version-match finding is observed on follow it; a
	// location belongs to one finding (unique key), so a move cannot collide.
	{table: "finding_locations", column: "finding_id", tenantCol: "tenant_id"},
	// Who reported the loser reported the survivor; a source the survivor
	// already has keeps the survivor's row (one row per finding and source);
	// from where it was seen was folded into that row first
	// (foldLoserSightingSides).
	{table: "finding_sightings", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"channel", "sender", "tool"}, nullSafe: []string{"sensor_id", "scan_id"}}}}, //nolint:goconst // column names of the key
	// What each source reported: a source the survivor already has was
	// folded into the survivor's record first (foldLoserSourceRecords), so
	// dropping the loser's copy loses nothing; the others move.
	{table: "finding_source_records", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"channel", "sender", "tool"}, nullSafe: []string{"sensor_id"}}}},
	// The finding of a control's latest failed result follows the merge, so
	// the control points at the live finding. The row is keyed by asset and
	// control, not by finding, so a move cannot collide. The history
	// (compliance_check_results.finding_id, no foreign key) keeps the finding
	// it was written with; the tombstone keeps its id, so the link still
	// resolves and no history is lost.
	{table: "compliance_check_states", column: "finding_id", tenantCol: "tenant_id"},
	// A person took the finding out of a fix: the survivor stays out of it.
	{table: "remediation_key_exclusions", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"action_key"}}}}, // A lead about the loser is about the survivor (docs/architecture/exploration.md).
	{table: "exploration_leads", column: "subject_finding_id", tenantCol: "tenant_id"},
	// The list a scoring change's summary links to follows the finding, so it
	// names the live one; a change that raised both keeps the survivor's row.
	{table: "scoring_change_p0_findings", column: "finding_id", tenantCol: "tenant_id", idCol: "ctid",
		keys: []mergeKey{{cols: []string{"scoring_change_id"}}}},
}

// findingMergeKeptRefs reference findings.id and deliberately stay on the
// tombstone.
var findingMergeKeptRefs = map[string]string{
	// The definitions a finding is linked to describe what that finding
	// reported (RFC-044 §5.7); the survivor keeps its own. The tombstone's
	// findings.definition_id names one of these links, so they cannot move.
	"finding_definitions.finding_id": "kept on the tombstone; the survivor keeps its own definitions",
	// A correlation and an injection point describe the finding they were
	// derived from; the survivor's own are re-derived on its next sighting.
	"finding_injection_points.finding_id": "kept on the tombstone; re-derived for the survivor",
	"finding_correlations.primary_id":     "kept on the tombstone; re-derived for the survivor",
	"finding_correlations.member_id":      "kept on the tombstone; re-derived for the survivor",
	// A suspended decision is the history of the finding it was made on.
	"finding_decision_suspensions.finding_id": "kept on the tombstone; history of that finding",
	// A closure proposal is evidence about the loser's own sightings. Once the
	// loser is a tombstone it is no longer eligible, so the next sweep withdraws
	// a pending one (status_changed); the survivor gets its own from coverage.
	"finding_closure_proposals.finding_id": "kept on the tombstone; withdrawn there, survivor re-proposed by coverage",
	"finding_decision_reviews.finding_id":  "kept on the tombstone; a review flag of that finding's decision",
	// A severity request was made on that finding's severity; a pending one
	// on the tombstone can no longer apply (the tombstone is closed).
	"finding_severity_requests.finding_id": "kept on the tombstone; a severity request on that finding",
	// A remediation task membership is the task's history of that finding:
	// the tombstone closes (duplicate) inside its task; the survivor keeps
	// its own task, or is proposed for one.
	"remediation_task_members.finding_id": "kept on the tombstone; the duplicate closes in its task, the survivor keeps its own",
	// The check is of the loser's own text; the survivor has its own.
	"finding_text_checks.finding_id": "kept on the tombstone; it describes that finding's text",
	// Link keys and same-issue links describe the finding they were derived
	// from; tombstones are never link candidates, and the survivor's own are
	// derived again on its next sighting or by the link backfill.
	"finding_link_keys.finding_id":   "kept on the tombstone; tombstones are never link candidates",
	"finding_issue_links.primary_id": "kept on the tombstone; re-derived for the survivor",
	"finding_issue_links.member_id":  "kept on the tombstone; re-derived for the survivor",
	// The recovery journal of the version-match location merge names the
	// findings it folded; it is history and never moves.
	"finding_location_merges.survivor_id": "kept; the location merge journal",
	"finding_location_merges.loser_id":    "kept; the location merge journal",
	// What an exploration step yielded is history: the link names the
	// finding as it was, and the tombstone resolves to the survivor.
	"exploration_links.finding_id": "kept on the tombstone; history of what a lead's step yielded",
	// One row per finding (primary key tenant_id, finding_id): the survivor
	// keeps its own web location, the tombstone keeps the one it observed.
	"finding_web_locations.finding_id": "kept on the tombstone; the survivor keeps its own web location",
	// The days each of the two was counted as open are history: the daily
	// facts read both rows, each with its own periods, so the survivor and
	// the tombstone together say on which days one of them was open
	// (docs/specs/figures-agree.md). A move would count those days wrong, and
	// two lasting holds would collide.
	"finding_open_gaps.finding_id": "kept on the tombstone; the days it was counted as open are its own",
	// The record of a change names the values that finding had before it. On
	// the survivor they would put back a status it never had.
	"mcp_ai_changes.finding_id": "kept on the tombstone; the values the change replaced are that finding's own",
}

// FindingMergeReferenceHandling returns "table.column" for every reference to
// findings.id and what a finding merge does with it. The schema-coverage test
// compares it with the migrated schema.
func FindingMergeReferenceHandling() map[string]string {
	out := make(map[string]string, len(findingMergeRefs)+len(findingMergeKeptRefs))
	for ref, handling := range findingMergeKeptRefs {
		out[ref] = handling
	}
	for _, r := range findingMergeRefs {
		if len(r.keys) == 0 {
			out[r.table+"."+r.column] = "moved to the survivor"
		} else {
			out[r.table+"."+r.column] = "moved to the survivor; rows whose unique key the survivor already has are dropped"
		}
	}
	return out
}

type mergeFinding struct {
	id, assetID, fingerprint, base string
	ruleID, filePath, message      string
	startLine                      int
	createdAt                      time.Time
	identityKey                    []byte // versioned identity tuple, nil for version 1
}

// rekeyMergedFindings re-keys the findings of the merged assets for the kept
// asset and folds each collision into one survivor. It runs before the
// findings are moved, in the merge transaction.
func rekeyMergedFindings(ctx context.Context, tx *sql.Tx, tenantID, keepID string, mergeIDs []string) error {
	// The findings are folded oldest first, which is not the lock order: lock
	// them and the findings that hold their new keys in one pass before. The
	// merged assets are locked (foldMergedAssets), so no finding joins them.
	moved, err := listMergedFindings(ctx, tx, tenantID, mergeIDs)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(moved))
	for _, f := range moved {
		if fp, _ := mergedFindingFingerprint(f, keepID); fp != "" {
			keys = append(keys, fp)
		}
	}
	if err := lockMergedFindings(ctx, tx, tenantID, mergeIDs, keys); err != nil {
		return err
	}
	// As they are under the locks.
	if moved, err = listMergedFindings(ctx, tx, tenantID, mergeIDs); err != nil {
		return err
	}
	for _, f := range moved {
		if err := rekeyMergedFinding(ctx, tx, tenantID, keepID, f); err != nil {
			return err
		}
	}
	return nil
}

// lockMergedFindings locks, in the global lock order of findings
// (finding_lock_order.go), every finding of the merged assets and every
// finding that holds one of keys.
func lockMergedFindings(ctx context.Context, tx *sql.Tx, tenantID string, mergeIDs, keys []string) error {
	if _, err := tx.ExecContext(ctx, `
		SELECT 1 FROM findings
		WHERE tenant_id = $1 AND id IN (
			SELECT id FROM findings WHERE tenant_id = $1 AND asset_id = ANY($2)
			UNION
			SELECT id FROM findings WHERE tenant_id = $1 AND fingerprint = ANY($3))
		ORDER BY `+findingLockOrderSQL+`
		FOR UPDATE`, tenantID, pq.Array(mergeIDs), pq.Array(keys)); err != nil {
		return fmt.Errorf("lock merged findings: %w", err)
	}
	return nil
}

// listMergedFindings reads the live findings of the merged assets, oldest
// first.
func listMergedFindings(ctx context.Context, tx *sql.Tx, tenantID string, mergeIDs []string) ([]mergeFinding, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, asset_id, fingerprint, COALESCE(partial_fingerprints->>$3, ''),
		       COALESCE(rule_id, ''), COALESCE(file_path, ''), COALESCE(message, ''),
		       COALESCE(start_line, 0), created_at, identity_key
		FROM findings
		WHERE tenant_id = $1 AND asset_id = ANY($2) AND status <> 'duplicate'
		ORDER BY created_at, id`, tenantID, pq.Array(mergeIDs), vulnerability.FingerprintBaseKey)
	if err != nil {
		return nil, fmt.Errorf("list merged findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var moved []mergeFinding
	for rows.Next() {
		var f mergeFinding
		if err := rows.Scan(&f.id, &f.assetID, &f.fingerprint, &f.base, &f.ruleID, &f.filePath,
			&f.message, &f.startLine, &f.createdAt, &f.identityKey); err != nil {
			return nil, fmt.Errorf("scan merged finding: %w", err)
		}
		moved = append(moved, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list merged findings: %w", err)
	}
	return moved, nil
}

func rekeyMergedFinding(ctx context.Context, tx *sql.Tx, tenantID, keepID string, f mergeFinding) error {
	newFP, newKey := mergedFindingFingerprint(f, keepID)
	if newFP == "" || newFP == f.fingerprint {
		return nil
	}
	var holderID string
	var holderCreated time.Time
	err := tx.QueryRowContext(ctx,
		`SELECT id, created_at FROM findings WHERE tenant_id = $1 AND fingerprint = $2 FOR UPDATE`,
		tenantID, newFP).Scan(&holderID, &holderCreated)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// The key on the merged-away asset stays an alias of the finding.
		if err := rememberFindingKey(ctx, tx, tenantID, f.id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET fingerprint = $1, identity_key = COALESCE($4::jsonb, identity_key)`+mergedIdentityRecipeSQL+` WHERE id = $2 AND tenant_id = $3`,
			append([]any{newFP, f.id, tenantID, nullJSON(newKey)}, identityKeyRecipeArgs(newKey)...)...); err != nil {
			return fmt.Errorf("re-key merged finding: %w", err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("look up re-keyed fingerprint: %w", err)
	case !f.createdAt.Before(holderCreated):
		// The finding already holding the key is as old or older: it survives.
		return mergeFindingInto(ctx, tx, tenantID, holderID, f.id, causeAssetMerge)
	default:
		// The moved finding is older: it survives and takes the key.
		if err := mergeFindingInto(ctx, tx, tenantID, f.id, holderID, causeAssetMerge); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET fingerprint = $1, identity_key = COALESCE($4::jsonb, identity_key)`+mergedIdentityRecipeSQL+` WHERE id = $2 AND tenant_id = $3`,
			append([]any{newFP, f.id, tenantID, nullJSON(newKey)}, identityKeyRecipeArgs(newKey)...)...); err != nil {
			return fmt.Errorf("re-key surviving finding: %w", err)
		}
		return nil
	}
}

// mergedIdentityRecipeSQL keeps the recorded recipe of a finding re-keyed by
// an asset merge (only the asset value changes, never a field name) and
// fills it from the rewritten tuple ($5, $6) when none was recorded.
const mergedIdentityRecipeSQL = `,
			identity_fields = CASE WHEN identity_algo IS NULL AND $5::varchar IS NOT NULL THEN $6::text[] ELSE identity_fields END,
			identity_algo = COALESCE(identity_algo, $5::varchar)`

// mergedFindingFingerprint is f's fingerprint on the kept asset (and, for a
// versioned key, the rewritten identity tuple), or "" when it cannot be
// recomputed safely.
//   - Versioned findings (RFC-043 §6): the identity tuple with the kept asset.
//   - Ingested findings: CompositeFingerprint(keep, base) from the stored base.
//   - Manual findings (32 characters): ManualFingerprint over the stored
//     columns, but only when those columns still reproduce the stored value on
//     the old asset. A finding edited since creation no longer does, and
//     re-keying it could fold it into an unrelated finding.
//   - Anything else (legacy composite without a base, pentest keys, which do
//     not contain the asset): left as it is.
func mergedFindingFingerprint(f mergeFinding, keepID string) (string, []byte) {
	if len(f.identityKey) > 0 {
		k, err := vulnerability.ParseIdentityKey(f.identityKey)
		// Only a tuple scoped to this finding's asset, and that still
		// reproduces the stored key, is safe to rewrite.
		if err != nil || k.Field(vulnerability.IdentityFieldAsset) != f.assetID || k.Fingerprint() != f.fingerprint {
			return "", nil
		}
		moved := k.WithField(vulnerability.IdentityFieldAsset, keepID)
		raw, err := vulnerability.MarshalIdentityKey(moved)
		if err != nil {
			return "", nil
		}
		return moved.Fingerprint(), raw
	}
	if f.base != "" {
		return vulnerability.CompositeFingerprint(keepID, f.base), nil
	}
	if len(f.fingerprint) == 32 &&
		vulnerability.ManualFingerprint(f.assetID, f.ruleID, f.filePath, f.startLine, f.message) == f.fingerprint {
		return vulnerability.ManualFingerprint(keepID, f.ruleID, f.filePath, f.startLine, f.message), nil
	}
	return "", nil
}

// findingStatusRank orders statuses for a merge: the more deliberate decision
// wins. A closed-as-fixed status ranks below every open one, so a loser that
// was fixed never closes a survivor that is still open.
func findingStatusRank(status string) int {
	switch vulnerability.FindingStatus(status) {
	case vulnerability.FindingStatusFalsePositive, vulnerability.FindingStatusAccepted:
		return 5
	case vulnerability.FindingStatusInProgress, vulnerability.FindingStatusFixApplied:
		return 4
	case vulnerability.FindingStatusConfirmed, vulnerability.FindingStatusInReview:
		return 3
	case vulnerability.FindingStatusNew, vulnerability.FindingStatusDraft:
		return 2
	case vulnerability.FindingStatusResolved:
		return 1
	default:
		return 0
	}
}

// findingMergeCause says why two findings became one, for the activity
// trail of both.
type findingMergeCause struct {
	// Reason is the activity source and the "reason" in its changes.
	Reason string
	// Phrase ends "Marked duplicate of <id> …".
	Phrase string
	// ActorType is "system" or "user"; ActorID is the user for "user".
	ActorType, ActorID string
}

var causeAssetMerge = findingMergeCause{Reason: "asset_merge", Phrase: "by an asset merge", ActorType: "system"}

// mergeFindingInto folds loser into survivor: the survivor inherits the
// loser's state where the loser's is stronger, every row that references the
// loser moves to the survivor, and the loser becomes a tombstone. Used by the
// asset merge, the re-fingerprint job and "mark duplicate of".
func mergeFindingInto(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string, cause findingMergeCause) error {
	var survivorStatus, loserStatus string
	var wasHeld bool
	if err := tx.QueryRowContext(ctx,
		`SELECT (SELECT status FROM findings WHERE id = $1 AND tenant_id = $3),
		        (SELECT status FROM findings WHERE id = $2 AND tenant_id = $3),
		        (SELECT `+heldNowSQL+` FROM findings WHERE id = $1 AND tenant_id = $3)`,
		survivorID, loserID, tenantID).Scan(&survivorStatus, &loserStatus, &wasHeld); err != nil {
		return fmt.Errorf("read statuses for finding merge: %w", err)
	}

	if findingStatusRank(loserStatus) > findingStatusRank(survivorStatus) {
		if _, err := tx.ExecContext(ctx, `
			UPDATE findings s SET
				status = l.status, resolution = l.resolution, closure_reason = l.closure_reason, verification = l.verification,
				-- The survivor leaves the open count now, or left it when it was
				-- closed itself, never on the loser's date: the loser's own
				-- days stay with the loser.
				resolved_at = CASE WHEN NOT `+vulnerability.ClosedStatusSQL("l.status")+` THEN l.resolved_at
					WHEN is_open_finding_status(s.status) THEN NOW()
					WHEN s.status = 'resolved' THEN s.resolved_at
					ELSE l.resolved_at END,
				resolved_by = l.resolved_by,
				-- The status brings its own hold, or none: a decision made
				-- without a doubt ends the survivor's hold. A survivor that
				-- counts as open without a hold gets none.
				verification_state = CASE WHEN s.verification_state = 'held' OR (is_open_finding_status(l.status) AND NOT is_open_finding_status(s.status))
					THEN l.verification_state ELSE s.verification_state END,
				hold_reasons = CASE WHEN s.verification_state = 'held' OR (is_open_finding_status(l.status) AND NOT is_open_finding_status(s.status))
					THEN l.hold_reasons ELSE s.hold_reasons END,
				verified_at = l.verified_at, verified_by = l.verified_by,
				-- an inherited acceptance keeps its end (an accepted risk always ends)
				acceptance_expires_at = CASE WHEN l.status = 'accepted'
					THEN COALESCE(l.acceptance_expires_at, $4) END
			FROM findings l
			WHERE s.id = $1 AND s.tenant_id = $3 AND l.id = $2 AND l.tenant_id = $3`,
			survivorID, loserID, tenantID, time.Now().Add(vulnerability.DefaultAcceptanceDuration)); err != nil {
			return fmt.Errorf("inherit finding status: %w", err)
		}
	}

	// Held only while neither counts as open: a loser that does releases the
	// survivor.
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings s SET verification_state = l.verification_state, hold_reasons = l.hold_reasons
		FROM findings l
		WHERE s.id = $1 AND s.tenant_id = $3 AND l.id = $2 AND l.tenant_id = $3
		  AND s.verification_state = 'held' AND is_open_finding_status(s.status)
		  AND l.verification_state <> 'held' AND is_open_finding_status(l.status)`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("release merged finding: %w", err)
	}
	if err := keepOwnFirstDay(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}

	// Tickets and tags are unioned (survivor's order first), the earliest
	// detection and deadline win, the latest sighting wins, an unassigned
	// survivor takes the loser's assignee.
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings s SET
			work_item_uris = COALESCE(s.work_item_uris, '{}') || ARRAY(
				SELECT u FROM unnest(COALESCE(l.work_item_uris, '{}')) AS u
				WHERE NOT u = ANY(COALESCE(s.work_item_uris, '{}'))),
			tags = COALESCE(s.tags, '{}') || ARRAY(
				SELECT t FROM unnest(COALESCE(l.tags, '{}')) AS t
				WHERE NOT t = ANY(COALESCE(s.tags, '{}'))),
			first_detected_at = LEAST(s.first_detected_at, l.first_detected_at),
			last_seen_at = GREATEST(s.last_seen_at, l.last_seen_at),
			-- a person's "Keep open" of either holds for the merged finding
			kept_open_evidence_at = GREATEST(s.kept_open_evidence_at, l.kept_open_evidence_at),
			sla_deadline = LEAST(s.sla_deadline, l.sla_deadline),
			sla_status = CASE WHEN l.sla_deadline IS NOT NULL
				AND (s.sla_deadline IS NULL OR l.sla_deadline < s.sla_deadline)
				THEN l.sla_status ELSE s.sla_status END,
			sla_kev_capped = CASE WHEN l.sla_deadline IS NOT NULL
				AND (s.sla_deadline IS NULL OR l.sla_deadline < s.sla_deadline)
				THEN l.sla_kev_capped ELSE s.sla_kev_capped END,
			assigned_to = COALESCE(s.assigned_to, l.assigned_to),
			assigned_by = CASE WHEN s.assigned_to IS NULL THEN l.assigned_by ELSE s.assigned_by END,
			assigned_at = CASE WHEN s.assigned_to IS NULL THEN l.assigned_at ELSE s.assigned_at END,
			duplicate_count = COALESCE(s.duplicate_count, 0) + COALESCE(l.duplicate_count, 0) + 1
		FROM findings l
		WHERE s.id = $1 AND s.tenant_id = $3 AND l.id = $2 AND l.tenant_id = $3`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("inherit finding state: %w", err)
	}
	if err := inheritReviewer(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}

	if err := inheritPersonDetails(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}

	if err := settleLoserPendingRetest(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}
	if err := settleLoserPendingApproval(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}

	if err := settleAIResults(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}

	// The loser's key must keep resolving (to the survivor) after the loser
	// gives it up below.
	if err := rememberFindingKey(ctx, tx, tenantID, loserID); err != nil {
		return err
	}

	if err := foldLoserSourceRecords(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}
	if err := foldLoserSightingSides(ctx, tx, tenantID, survivorID, loserID); err != nil {
		return err
	}
	for _, ref := range findingMergeRefs {
		if err := repointRef(ctx, tx, ref, survivorID, []string{loserID}, tenantID); err != nil {
			return fmt.Errorf("finding merge: %w", err)
		}
	}

	// The tombstone keeps its id (links, tickets and audit references still
	// resolve) and gives up its key so the survivor can hold it.
	if _, err := tx.ExecContext(ctx, `
		UPDATE findings SET
			status = 'duplicate', duplicate_of = $1,
			fingerprint = 'dup:' || id::text,
			resolved_at = COALESCE(resolved_at, NOW())
		WHERE id = $2 AND tenant_id = $3`, survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("mark merged finding duplicate: %w", err)
	}

	changes := map[string]string{"merged_from": loserID, "reason": cause.Reason, "loser_status": loserStatus} //nolint:goconst // a key of the timeline entry, not a part of a location key
	mergedMessage, err := tellHold(ctx, tx, tenantID, survivorID, wasHeld, changes)
	if err != nil {
		return err
	}
	survivorChanges, _ := json.Marshal(changes)
	loserChanges, _ := json.Marshal(map[string]string{"duplicate_of": survivorID, "reason": cause.Reason})
	actorType := cause.ActorType
	if actorType == "" {
		actorType = "system"
	}
	var actorID any
	if cause.ActorID != "" {
		actorID = cause.ActorID
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, message)
		VALUES ($1, $2, 'duplicate_marked', $8, $9, $3, $10, $4),
		       ($1, $5, 'duplicate_marked', $8, $9, $6, $10, $7)`,
		tenantID, survivorID, survivorChanges, "Merged duplicate finding "+loserID+" into this finding"+mergedMessage,
		loserID, loserChanges, "Marked duplicate of "+survivorID+" "+cause.Phrase,
		actorType, actorID, cause.Reason); err != nil {
		return fmt.Errorf("record finding merge activity: %w", err)
	}
	return nil
}

// heldNowSQL is whether a findings row is held out of the open count.
const heldNowSQL = `(verification_state = 'held' AND is_open_finding_status(status))`

// tellHold adds to the survivor's timeline entry that the merge ended its hold
// or brought one along ("hold" in changes), and returns the sentence for it. A
// hold that ends any other way has no entry, so this is where a person sees why
// the finding counts from now on.
func tellHold(ctx context.Context, tx *sql.Tx, tenantID, survivorID string, was bool, changes map[string]string) (string, error) {
	var open, held bool
	if err := tx.QueryRowContext(ctx, `SELECT is_open_finding_status(status), `+heldNowSQL+` FROM findings WHERE id = $1 AND tenant_id = $2`,
		survivorID, tenantID).Scan(&open, &held); err != nil {
		return "", fmt.Errorf("read the hold after a finding merge: %w", err)
	}
	switch {
	case was && open && !held:
		changes["hold"] = "ended"
		return "; it is no longer held for a check, because the duplicate already counted as open", nil
	case !was && held:
		changes["hold"] = "taken_over"
		return "; it is held for a check because the duplicate was held", nil
	default:
		return "", nil
	}
}

// keepOwnFirstDay records, before the survivor takes over the loser's earlier
// first-seen date, on which day it was found itself: the daily facts count it
// from then on and the loser for the days before. One row is enough, the first
// one holds the survivor's own date.
func keepOwnFirstDay(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from, gap_until)
		SELECT s.tenant_id, s.id, 'merged', l.first_detected_at, COALESCE(s.first_detected_at, s.created_at)
		FROM findings s JOIN findings l ON l.tenant_id = s.tenant_id AND l.id = $2
		WHERE s.tenant_id = $3 AND s.id = $1 AND l.first_detected_at < COALESCE(s.first_detected_at, s.created_at)
		  AND NOT EXISTS (SELECT 1 FROM finding_open_gaps g
		                  WHERE g.tenant_id = s.tenant_id AND g.finding_id = s.id AND g.kind = 'merged')`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("keep the survivor's first day: %w", err)
	}
	return nil
}

// settleLoserPendingRetest makes room for the loser's retests on the survivor.
// A finding has at most one pending retest; when both have one, the survivor's
// keeps running and the loser's is closed as "inconclusive" (its result would
// describe the same issue twice). Its history moves with the other rows.
func settleLoserPendingRetest(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_retests SET
			status = 'completed', outcome = 'inconclusive', reason_code = 'no_result', completed_at = NOW(),
			reason = 'finding merged into ' || $1::text
		WHERE tenant_id = $3 AND finding_id = $2 AND status = 'pending'
		  AND EXISTS (SELECT 1 FROM finding_retests
		              WHERE tenant_id = $3 AND finding_id = $1 AND status = 'pending')`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("settle merged finding's pending retest: %w", err)
	}
	return nil
}

// settleAIResults ends the current results of the loser: they are about a
// finding that is gone ("this is a duplicate" most of all) and stay as history
// of the survivor. The survivor's end when the loser brings what they did not
// know: a newer comment of a person or answer of a check, or a detection by a
// rule or of a kind the survivor does not have. The rows of the loser only
// move, so the triggers that end results do not see them. A loser's current
// result that contradicts the survivor's leaves the survivor's disputed.
func settleAIResults(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	there := []string{string(vulnerability.AIResultReal), string(vulnerability.AIResultFixFails)}
	opposite := vulnerability.OppositeAIResults(vulnerability.AIResultReal)
	gone := make([]string, 0, len(opposite))
	for _, r := range opposite {
		gone = append(gone, string(r))
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_ai_results s SET disputes = true
		FROM finding_ai_results l
		WHERE s.tenant_id = $3 AND s.finding_id = $1 AND s.ended_at IS NULL
		  AND l.tenant_id = $3 AND l.finding_id = $2 AND l.ended_at IS NULL
		  AND ((s.result = ANY($4) AND l.result = ANY($5)) OR (s.result = ANY($5) AND l.result = ANY($4)))`,
		survivorID, loserID, tenantID, pq.Array(there), pq.Array(gone)); err != nil {
		return fmt.Errorf("compare merged finding's AI results: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_ai_results r SET ended_at = NOW(), ended_why = e.why
		FROM (SELECT c.id, CASE
				WHEN c.finding_id = $2 THEN 'replaced'
				WHEN EXISTS (SELECT 1 FROM finding_comments fc
					WHERE fc.tenant_id = $3 AND fc.finding_id = $2 AND fc.created_at > c.created_at
					  AND fc.via_id IS NULL AND NOT fc.is_status_change) THEN 'person_wrote'
				WHEN EXISTS (SELECT 1 FROM finding_retests t
					WHERE t.tenant_id = $3 AND t.finding_id = $2 AND t.status = 'completed' AND t.completed_at > c.created_at
					  AND t.outcome IN ('confirmed_fixed', 'not_reproduced', 'still_vulnerable')) THEN 'rechecked'
				WHEN EXISTS (SELECT 1 FROM finding_evidence l
					WHERE l.tenant_id = $3 AND l.finding_id = $2 AND l.origin = 'detection'
					  AND NOT EXISTS (SELECT 1 FROM finding_evidence s
						WHERE s.tenant_id = $3 AND s.finding_id = $1 AND s.origin = 'detection'
						  AND s.kind = l.kind AND s.rule_id IS NOT DISTINCT FROM l.rule_id)) THEN 'evidence_changed'
			END AS why
			FROM finding_ai_results c
			WHERE c.tenant_id = $3 AND c.finding_id IN ($1, $2) AND c.ended_at IS NULL) e
		WHERE r.id = e.id AND r.tenant_id = $3 AND e.why IS NOT NULL`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("settle merged finding's AI results: %w", err)
	}
	return nil
}

// settleLoserPendingApproval cancels the loser's pending status request when
// the survivor has one too (one pending request per finding); the survivor's
// request stands and the loser's is kept, canceled, in its history.
func settleLoserPendingApproval(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE finding_status_approvals SET status = 'canceled', version = version + 1
		WHERE tenant_id = $3 AND finding_id = $2 AND status = 'pending'
		  AND EXISTS (SELECT 1 FROM finding_status_approvals
		              WHERE tenant_id = $3 AND finding_id = $1 AND status = 'pending')`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("settle merged finding's pending approval: %w", err)
	}
	return nil
}
