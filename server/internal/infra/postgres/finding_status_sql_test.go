package postgres

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The SQL from-state lists are the domain's lists, rendered.
func TestFindingStatusSQL_ListsComeFromTheLifecycle(t *testing.T) {
	cases := map[string]struct {
		got  string
		want []vulnerability.FindingStatus
	}{
		"autoResolve":   {autoResolveFromSQL, vulnerability.AutoCloseFromStatuses()},
		"vex":           {vexFalsePositiveFromSQL, vulnerability.AutoCloseFromStatuses()},
		"stale":         {staleFromSQL, vulnerability.AutoCloseFromStatuses()},
		"sourceRetired": {sourceRetiredFromSQL, vulnerability.AutoCloseFromStatuses()},
		"regression":    {regressionReopenFromSQL, vulnerability.RegressionReopenFromStatuses()},
		"suppression":   {suppressionLiftFromSQL, vulnerability.SuppressedStatuses()},
		"relink":        {suppressionRelinkFromSQL, vulnerability.SuppressedStatuses()},
	}
	for name, c := range cases {
		if c.got != sqlStatusList(c.want) {
			t.Errorf("%s = %s, want %s", name, c.got, sqlStatusList(c.want))
		}
		if strings.Contains(c.got, "'open'") {
			t.Errorf("%s lists open, which is not a finding status", name)
		}
	}
	if got := sqlStatusList([]vulnerability.FindingStatus{"new", "fix_applied"}); got != "('new', 'fix_applied')" {
		t.Errorf("sqlStatusList = %s", got)
	}
}

// A from-state list with a move the lifecycle does not have stops the program.
func TestFindingStatusSQL_IllegalListPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("platformFromSQL accepted false_positive -> resolved")
		}
	}()
	platformFromSQL(vulnerability.FindingStatusResolved, vulnerability.FindingStatusNew, vulnerability.FindingStatusFalsePositive)
}

// findingStatusWriters counts, per file, the SQL statements that set
// findings.status. Each takes its from-states from finding_status_sql.go (or
// a lifecycle check in Go), except the identity merge in
// asset_merge_findings.go, which is not a lifecycle move. A new statement
// that writes findings.status fails this test: give it a lifecycle guard and
// add it here.
var findingStatusWriters = map[string]int{
	"asset_merge_findings.go":                2, // identity merge: survivor inherits, tombstone -> duplicate
	"ci_coverage_repository.go":              1, // sourceRetiredFromSQL (going stale is observation_state, not a status)
	"source_retirement_repository.go":        2, // sourceRetireFromSQL (archive), restore to the journalled new or confirmed
	"finding_approval_repository.go":         1, // pentestAcceptanceWriteSQL: accepted from pentest.RiskAcceptanceFromStatuses (TestRiskAcceptanceFrom_FollowsThePentestLifecycle), guarded by source and status in the statement
	"finding_acceptance_expiry.go":           1, // accepted -> confirmed when the acceptance ended (guarded by status under lock)
	"finding_decision_review.go":             1, // ReopenResolved: resolved -> confirmed, guarded by fixedReopenFromSQL
	"finding_correlation_repository.go":      2, // correlate: open -> duplicate (isOpenStatus checked under lock); release: duplicate -> prior open status
	"finding_coverage_autoresolve.go":        2, // autoResolveFromSQL
	"finding_counting_branches.go":           1, // autoResolveFromSQL (fixed on every counting branch)
	"finding_closure_proposal_repository.go": 2, // confirm: open -> resolved (proposalEligibleSQL, under lock); reopen of an auto-closed finding (auto_fixed only)
	"finding_import_coverage.go":             1, // autoResolveFromSQL (full-coverage upload)
	"finding_import_file_coverage.go":        2, // autoResolveFromSQL (a scan file's own coverage; a passed compliance check)
	"finding_group_repository.go":            1, // UserFromStatuses($6)
	"finding_location_merge.go":              4, // location merge: fixed survivor reopens (guarded by status), survivor raised to the strongest open status of the group, loser -> duplicate, -down restores the journaled status
	"finding_material_change.go":             1, // false_positive -> confirmed when the approved fields changed (guarded by status under lock)
	"finding_pentest_duplicate.go":           2, // pentest duplicate: draft/in_review -> duplicate, duplicate -> draft (guarded by status)
	"finding_repo_coverage_autoresolve.go":   1, // autoResolveFromSQL
	"finding_repository.go":                  3, // entity Update; UpdateStatusBatch ($7); scan reopen batch
	"finding_retest_repository.go":           2, // moveFindingInTx checks the lifecycle
	"scope_effects_repository.go":            2, // out-of-scope close (scopeEffectsOpenStatuses: published, still needing action) and the reopen back in scope (resolved -> the status it had; guarded by closure_reason); both record a transition
	"asset_liveness_repository.go":           2, // gone close (livenessOpenStatuses: published, still needing action) and the reopen when no longer gone (resolved -> the status it had; guarded by closure_reason and the last close being the pass's); both record a transition
	"softwarematch_repository.go":            1, // regressionReopenFromSQL (reopen); the matcher close builds its SET from autoResolveFromSQL, vexFalsePositiveFromSQL (stale is observation_state)
	"suppression_apply.go":                   1, // suppressionApplyFrom (SuppressionApplyFromStatuses)
	"suppression_repository.go":              2, // suppressionRelinkFromSQL, suppressionLiftFromSQL
	"license_policy_repository.go":           2, // autoResolveFromSQL (policy no longer flags), fixedReopenFromSQL (flags again)
	"info_reclassify_repository.go":          2, // move an informational template match to an exposure: open -> resolved(reclassified_exposure) guarded by autoResolveFromSQL; undo: resolved(reclassified_exposure) -> the timeline status, guarded by the closure reason
	"va_evidence_repository.go":              1, // autoResolveFromSQL: a scanner finding closed by a host check of the same machine (ResolveVerified)
	"vex_statement_repository.go":            1, // per-row move decided by vex.Decide (lifecycle edges, TestDecideFollowsLifecycle), guarded by the old status
}

var (
	updateFindingsRe = regexp.MustCompile(`(?is)UPDATE\s+findings\b[^` + "`" + `]*`)
	setStatusRe      = regexp.MustCompile(`(?is)\bSET\b(.*?)(\bWHERE\b|\bFROM\b|$)`)
	statusAssignRe   = regexp.MustCompile(`(?i)(^|[\s,(])status\s*=`)
	openStatusRe     = regexp.MustCompile(`(?i)\b(f\.)?status\s+(NOT\s+)?IN\s*\([^)]*'open'`)
)

func TestFindingStatusSQL_EveryStatusWriteIsKnown(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range updateFindingsRe.FindAllString(string(src), -1) {
			m := setStatusRe.FindStringSubmatch(stmt)
			if m != nil && statusAssignRe.MatchString(m[1]) {
				got[f]++
			}
		}
		if loc := openStatusRe.FindIndex(src); loc != nil {
			t.Errorf("%s filters findings on status 'open', which is not a status: %q", f, src[loc[0]:loc[1]])
		}
	}
	names := map[string]bool{}
	for f := range got {
		names[f] = true
	}
	for f := range findingStatusWriters {
		names[f] = true
	}
	sorted := make([]string, 0, len(names))
	for f := range names {
		sorted = append(sorted, f)
	}
	sort.Strings(sorted)
	for _, f := range sorted {
		if got[f] != findingStatusWriters[f] {
			t.Errorf("%s: %d statements write findings.status, %d known; check the new one follows the lifecycle and update findingStatusWriters",
				f, got[f], findingStatusWriters[f])
		}
	}
}

// statusWritersRecordedElsewhere are the status writers whose timeline entry
// is written by their caller, each with the reason. Every other writer names
// its transition (findingTransition / execStatusWrite: the trigger writes the
// entry in the same transaction) or inserts its own entries in its statement.
var statusWritersRecordedElsewhere = map[string]string{
	"finding_pentest_duplicate.go": "a pentester marking a duplicate: the pentest service records the entry",
}

// Every file that writes findings.status puts the move on the finding's
// timeline in the same transaction (research: automatic moves had none).
func TestFindingStatusSQL_EveryStatusWriteIsOnTheTimeline(t *testing.T) {
	markers := []string{"findingTransition{", "setFindingTransition(", "execStatusWrite(", "withFindingTransition(", "queryIDsWithTransition(", "INSERT INTO finding_activities"}
	for f := range findingStatusWriters {
		if _, ok := statusWritersRecordedElsewhere[f]; ok {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		recorded := false
		for _, m := range markers {
			recorded = recorded || strings.Contains(string(src), m)
		}
		if !recorded {
			t.Errorf("%s writes findings.status but records no timeline entry: set a findingTransition on the transaction", f)
		}
	}
}
