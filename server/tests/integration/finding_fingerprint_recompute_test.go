package integration

import (
	"context"
	"database/sql"
	"sort"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// An asset merge re-keys the merged assets' findings for the kept asset inside
// the merge transaction, and folds a finding both assets carry into ONE
// survivor — the earliest created — without deleting anything (RFC-043 §9).
// Before, a post-commit recompute deleted the moved copy on collision, and
// with it (ON DELETE CASCADE) its comments, activities, approvals, evidence and
// retests, keeping whichever copy happened to sit on the kept asset.

type mergeFixture struct {
	t      *testing.T
	db     *sql.DB
	tenant shared.ID
	keep   shared.ID
	away   shared.ID
	user   shared.ID
}

func newMergeFixture(t *testing.T, name string) *mergeFixture {
	t.Helper()
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	f := &mergeFixture{t: t, db: db, tenant: createTestTenant(t, db, name)}
	f.keep = createTestAsset(t, db, f.tenant, name+"-keep")
	f.away = createTestAsset(t, db, f.tenant, name+"-away")
	f.user = shared.NewID()
	if _, err := db.Exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'merge test')`,
		f.user.String(), "merge-"+f.user.String()+"@example.test"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM findings WHERE tenant_id=$1`, f.tenant.String())
		_, _ = db.Exec(`DELETE FROM assets WHERE tenant_id=$1`, f.tenant.String())
		_, _ = db.Exec(`DELETE FROM tenants WHERE id=$1`, f.tenant.String())
		_, _ = db.Exec(`DELETE FROM users WHERE id=$1`, f.user.String())
	})
	return f
}

// composite inserts a finding as ingest stores it: composite fingerprint plus
// the persisted base.
func (f *mergeFixture) composite(asset shared.ID, base, status string, created time.Time) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	_, err := f.db.Exec(`
		INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message,
			severity, status, fingerprint, partial_fingerprints, created_at, updated_at)
		VALUES ($1,$2,$3,'sca','trivy','finding','high',$4,$5,$6,$7,$7)`,
		id.String(), f.tenant.String(), asset.String(), status,
		vulnerability.CompositeFingerprint(asset.String(), base),
		`{"`+vulnerability.FingerprintBaseKey+`":"`+base+`"}`, created)
	if err != nil {
		f.t.Fatalf("insert finding: %v", err)
	}
	return id
}

func (f *mergeFixture) merge() {
	f.t.Helper()
	var reviewID string
	if err := f.db.QueryRow(`
		INSERT INTO asset_dedup_review (tenant_id, keep_asset_id, merge_asset_ids, keep_asset_name,
			merge_asset_names, normalized_name, asset_type, status)
		VALUES ($1,$2,ARRAY[$3]::uuid[],'keep',ARRAY['away'],'x','repository','pending') RETURNING id`,
		f.tenant.String(), f.keep.String(), f.away.String()).Scan(&reviewID); err != nil {
		f.t.Fatalf("seed review: %v", err)
	}
	repo := postgres.NewAssetDedupRepository(&postgres.DB{DB: f.db})
	if err := repo.ApproveAndMerge(context.Background(), f.tenant.String(), reviewID, shared.NewID().String(), nil); err != nil {
		f.t.Fatalf("merge: %v", err)
	}
}

type findingState struct {
	asset, fingerprint, status, resolution string
	duplicateOf                            sql.NullString
	tickets                                []string
}

func (f *mergeFixture) state(id shared.ID) findingState {
	f.t.Helper()
	var s findingState
	if err := f.db.QueryRow(`SELECT asset_id, fingerprint, status, COALESCE(resolution,''), duplicate_of::text,
			COALESCE(work_item_uris, '{}') FROM findings WHERE id=$1`, id.String()).
		Scan(&s.asset, &s.fingerprint, &s.status, &s.resolution, &s.duplicateOf, pq.Array(&s.tickets)); err != nil {
		f.t.Fatalf("read finding %s: %v", id, err)
	}
	return s
}

func (f *mergeFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(q, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return n
}

// The merged asset's copy is older and carries a risk acceptance, a ticket and
// a comment; the kept asset's copy is newer and untriaged. The older one
// survives with everything; the newer one becomes its tombstone.
func TestApproveAndMerge_KeepsTriagedFindingAndItsHistory(t *testing.T) {
	f := newMergeFixture(t, "merge-triage")
	old := time.Now().Add(-48 * time.Hour)
	triaged := f.composite(f.away, "base-shared", "new", old)
	fresh := f.composite(f.keep, "base-shared", "new", old.Add(24*time.Hour))
	if _, err := f.db.Exec(`UPDATE findings SET status='accepted', resolution='accepted_risk',
			work_item_uris='{https://jira.example/browse/RISK-1}' WHERE id=$1`, triaged.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE findings SET work_item_uris='{https://jira.example/browse/SEC-2}' WHERE id=$1`, fresh.String()); err != nil {
		t.Fatal(err)
	}
	commentID := shared.NewID()
	if _, err := f.db.Exec(`INSERT INTO finding_comments (id, tenant_id, finding_id, content, author_id)
			VALUES ($1,$2,$3,'risk accepted by CISO',$4)`, commentID.String(), f.tenant.String(), triaged.String(), f.user.String()); err != nil {
		t.Fatalf("seed comment: %v", err)
	}
	before := f.count(`SELECT count(*) FROM findings WHERE tenant_id=$1`, f.tenant.String())

	f.merge()

	if after := f.count(`SELECT count(*) FROM findings WHERE tenant_id=$1`, f.tenant.String()); after != before {
		t.Fatalf("a merge must not delete findings: %d before, %d after", before, after)
	}
	s := f.state(triaged)
	wantFP := vulnerability.CompositeFingerprint(f.keep.String(), "base-shared")
	if s.asset != f.keep.String() || s.fingerprint != wantFP {
		t.Errorf("survivor not re-keyed onto the kept asset: asset=%s fp=%s", s.asset, s.fingerprint)
	}
	if s.status != "accepted" || s.resolution != "accepted_risk" {
		t.Errorf("survivor lost its risk acceptance: status=%s resolution=%s", s.status, s.resolution)
	}
	if len(s.tickets) != 2 {
		t.Errorf("survivor should carry both ticket links, got %v", s.tickets)
	}
	d := f.state(fresh)
	if d.status != "duplicate" || !d.duplicateOf.Valid || d.duplicateOf.String != triaged.String() {
		t.Errorf("newer copy should be a duplicate of the survivor, got status=%s duplicate_of=%v", d.status, d.duplicateOf)
	}
	if n := f.count(`SELECT count(*) FROM finding_comments WHERE id=$1 AND finding_id=$2`, commentID.String(), triaged.String()); n != 1 {
		t.Errorf("the comment was lost or moved off the survivor")
	}
	if n := f.count(`SELECT count(*) FROM finding_activities WHERE finding_id=$1 AND activity_type='duplicate_marked'`, triaged.String()); n != 1 {
		t.Errorf("survivor has no merge activity")
	}
}

// The kept asset's copy is older but untriaged; the merged asset's newer copy
// is a false positive with a comment. The older one survives and inherits the
// deliberate disposition and the comment.
func TestApproveAndMerge_SurvivorInheritsStrongerStateAndChildren(t *testing.T) {
	f := newMergeFixture(t, "merge-inherit")
	old := time.Now().Add(-48 * time.Hour)
	keepCopy := f.composite(f.keep, "base-x", "new", old)
	awayCopy := f.composite(f.away, "base-x", "false_positive", old.Add(time.Hour))
	if _, err := f.db.Exec(`INSERT INTO finding_comments (tenant_id, finding_id, content, author_id) VALUES ($1,$2,'FP: test fixture',$3)`,
		f.tenant.String(), awayCopy.String(), f.user.String()); err != nil {
		t.Fatalf("seed comment: %v", err)
	}

	f.merge()

	if s := f.state(keepCopy); s.status != "false_positive" {
		t.Errorf("survivor should inherit false_positive, got %s", s.status)
	}
	if d := f.state(awayCopy); d.status != "duplicate" || d.duplicateOf.String != keepCopy.String() {
		t.Errorf("loser not tombstoned: %+v", d)
	}
	if n := f.count(`SELECT count(*) FROM finding_comments WHERE finding_id=$1`, keepCopy.String()); n != 1 {
		t.Errorf("loser's comment should move to the survivor, survivor has %d", n)
	}
}

// A resolved (fixed) loser never closes a survivor that is still open.
func TestApproveAndMerge_FixedLoserDoesNotCloseOpenSurvivor(t *testing.T) {
	f := newMergeFixture(t, "merge-fixed")
	old := time.Now().Add(-48 * time.Hour)
	open := f.composite(f.keep, "base-y", "in_progress", old)
	fixed := f.composite(f.away, "base-y", "resolved", old.Add(time.Hour))
	f.merge()
	if s := f.state(open); s.status != "in_progress" {
		t.Errorf("open survivor was closed by a fixed duplicate: %s", s.status)
	}
	if d := f.state(fixed); d.status != "duplicate" {
		t.Errorf("fixed copy should be a duplicate, got %s", d.status)
	}
}

// Findings without a collision are re-keyed; ones that cannot be recomputed
// safely are left as they are.
func TestApproveAndMerge_RekeysWithoutCollision(t *testing.T) {
	f := newMergeFixture(t, "merge-rekey")
	unique := f.composite(f.away, "base-unique", "new", time.Now())

	legacy := shared.NewID()
	legacyFP := vulnerability.CompositeFingerprint(f.away.String(), "legacy")
	if _, err := f.db.Exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message,
			severity, status, fingerprint, partial_fingerprints) VALUES ($1,$2,$3,'sca','trivy','legacy','low','new',$4,'{}')`,
		legacy.String(), f.tenant.String(), f.away.String(), legacyFP); err != nil {
		t.Fatal(err)
	}
	manual := shared.NewID()
	if _, err := f.db.Exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, rule_id,
			file_path, start_line, severity, status, fingerprint) VALUES ($1,$2,$3,'manual','manual','m','R1','a.go',7,'low','new',$4)`,
		manual.String(), f.tenant.String(), f.away.String(),
		vulnerability.ManualFingerprint(f.away.String(), "R1", "a.go", 7, "m")); err != nil {
		t.Fatal(err)
	}

	f.merge()

	if s := f.state(unique); s.fingerprint != vulnerability.CompositeFingerprint(f.keep.String(), "base-unique") {
		t.Errorf("unique finding not re-keyed: %s", s.fingerprint)
	}
	if s := f.state(legacy); s.fingerprint != legacyFP {
		t.Errorf("finding without a stored base must keep its fingerprint, got %s", s.fingerprint)
	}
	if s := f.state(manual); s.fingerprint != vulnerability.ManualFingerprint(f.keep.String(), "R1", "a.go", 7, "m") {
		t.Errorf("manual finding not re-keyed: %s", s.fingerprint)
	}
}

// Both copies have a retest in flight. A finding allows one pending retest,
// so the survivor's keeps running, the loser's is closed as unknown, and every
// retest of the loser ends up on the survivor.
func TestApproveAndMerge_MovesRetestsWithOnePending(t *testing.T) {
	f := newMergeFixture(t, "merge-retests")
	old := time.Now().Add(-48 * time.Hour)
	survivor := f.composite(f.away, "base-r", "new", old)
	loser := f.composite(f.keep, "base-r", "new", old.Add(time.Hour))
	retest := func(finding shared.ID, status string) string {
		t.Helper()
		id := shared.NewID().String()
		q := `INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, status, prior_status,
				template_id, target, deadline_at) VALUES ($1,$2,$3,'manual','pending','new','tpl','https://a.example',NOW()+interval '1 hour')`
		if status == "completed" {
			q = `INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, status, outcome, completed_at,
				prior_status, template_id, target, deadline_at) VALUES ($1,$2,$3,'manual','completed','not_reproduced',NOW(),
				'new','tpl','https://a.example',NOW()-interval '1 hour')`
		}
		if _, err := f.db.Exec(q, id, f.tenant.String(), finding.String()); err != nil {
			t.Fatalf("seed retest: %v", err)
		}
		return id
	}
	survivorPending := retest(survivor, "pending")
	loserPending := retest(loser, "pending")
	loserDone := retest(loser, "completed")

	f.merge()

	if n := f.count(`SELECT count(*) FROM finding_retests WHERE finding_id=$1`, survivor.String()); n != 3 {
		t.Fatalf("survivor should hold all 3 retests, has %d", n)
	}
	if n := f.count(`SELECT count(*) FROM finding_retests WHERE finding_id=$1 AND status='pending'`, survivor.String()); n != 1 {
		t.Fatalf("survivor should have exactly 1 pending retest, has %d", n)
	}
	if n := f.count(`SELECT count(*) FROM finding_retests WHERE id=$1 AND status='pending'`, survivorPending); n != 1 {
		t.Error("the survivor's own pending retest must keep running")
	}
	if n := f.count(`SELECT count(*) FROM finding_retests WHERE id=$1 AND status='completed' AND outcome='inconclusive'`, loserPending); n != 1 {
		t.Error("the loser's pending retest must be closed as unknown")
	}
	if n := f.count(`SELECT count(*) FROM finding_retests WHERE id=$1 AND outcome='not_reproduced'`, loserDone); n != 1 {
		t.Error("the loser's completed retest must keep its outcome")
	}
}

// Every reference to findings.id (the referencing column, also inside a
// composite (tenant_id, finding_id) key) must be re-pointed by a finding
// merge, so a new table cannot lose rows to a tombstone silently.
func TestFindingMergeCoversEveryFindingReference(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	rows, err := db.Query(`
		SELECT c.conrelid::regclass::text || '.' || a.attname
		FROM pg_constraint c
		JOIN pg_attribute a ON a.attrelid = c.conrelid
		 AND a.attnum = c.conkey[array_position(c.confkey,
		     (SELECT attnum FROM pg_attribute WHERE attrelid = 'findings'::regclass AND attname = 'id'))]
		WHERE c.contype = 'f' AND c.confrelid = 'findings'::regclass`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	schema := map[string]bool{}
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			t.Fatal(err)
		}
		schema[ref] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	handled := postgres.FindingMergeReferenceHandling()
	var missing, stale []string
	for ref := range schema {
		if _, ok := handled[ref]; !ok {
			missing = append(missing, ref)
		}
	}
	for ref := range handled {
		if !schema[ref] {
			stale = append(stale, ref)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("finding merge does not re-point these references; add them to findingMergeRefs: %v", missing)
	}
	if len(stale) > 0 {
		t.Errorf("findingMergeRefs names references that are not in the schema: %v", stale)
	}
}

// Both copies wait for a decision: one pending request per finding holds
// after the merge. The survivor's request stands; the loser's is kept,
// canceled, in the survivor's history.
func TestApproveAndMerge_OnePendingApprovalSurvives(t *testing.T) {
	f := newMergeFixture(t, "merge-approvals")
	old := time.Now().Add(-48 * time.Hour)
	keepCopy := f.composite(f.keep, "base-p", "confirmed", old)
	awayCopy := f.composite(f.away, "base-p", "confirmed", old.Add(time.Hour))
	for _, id := range []shared.ID{keepCopy, awayCopy} {
		if _, err := f.db.Exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, justification, status)
			VALUES ($1, $2, 'false_positive', $3, 'fixture', 'pending')`, f.tenant.String(), id.String(), f.user.String()); err != nil {
			t.Fatalf("seed request: %v", err)
		}
	}
	f.merge()
	if n := f.count(`SELECT count(*) FROM finding_status_approvals WHERE finding_id=$1 AND status='pending'`, keepCopy.String()); n != 1 {
		t.Fatalf("pending requests on the survivor: %d", n)
	}
	if n := f.count(`SELECT count(*) FROM finding_status_approvals WHERE finding_id=$1 AND status='canceled'`, keepCopy.String()); n != 1 {
		t.Fatalf("the loser's request is not kept canceled: %d", n)
	}
}

// A finding that automatic triage still has to look at is not forgotten when it
// is merged: the survivor is looked at, once.
func TestFindingMerge_AITriageMarkFollowsSurvivor(t *testing.T) {
	f := newMergeFixture(t, "merge-ai-mark")
	old := time.Now().Add(-48 * time.Hour)
	mark := func(id shared.ID) {
		t.Helper()
		if _, err := f.db.ExecContext(context.Background(), `INSERT INTO ai_triage_marks (tenant_id, finding_id) VALUES ($1, $2)`,
			f.tenant.String(), id.String()); err != nil {
			t.Fatalf("seed mark: %v", err)
		}
	}
	oneKeep := f.composite(f.keep, "base-m1", "confirmed", old)
	oneAway := f.composite(f.away, "base-m1", "confirmed", old.Add(time.Hour))
	bothKeep := f.composite(f.keep, "base-m2", "confirmed", old)
	bothAway := f.composite(f.away, "base-m2", "confirmed", old.Add(time.Hour))
	mark(oneAway)
	mark(bothKeep)
	mark(bothAway)
	f.merge()
	for _, id := range []shared.ID{oneKeep, bothKeep} {
		if n := f.count(`SELECT count(*) FROM ai_triage_marks WHERE tenant_id=$1 AND finding_id=$2`, f.tenant.String(), id.String()); n != 1 {
			t.Errorf("%d marks on a survivor, want 1", n)
		}
	}
	if n := f.count(`SELECT count(*) FROM ai_triage_marks WHERE tenant_id=$1`, f.tenant.String()); n != 2 {
		t.Errorf("%d marks, want 2", n)
	}
}

// A control's state points at its failed finding; when that finding is merged
// into a survivor the state points at the survivor, and the history row keeps
// the loser's id (the tombstone still resolves).
func TestFindingMerge_ComplianceStateFollowsSurvivor(t *testing.T) {
	f := newMergeFixture(t, "merge-compliance-state")
	old := time.Now().Add(-48 * time.Hour)
	keepCopy := f.composite(f.keep, "base-cs", "confirmed", old)
	awayCopy := f.composite(f.away, "base-cs", "confirmed", old.Add(time.Hour))
	if _, err := f.db.ExecContext(context.Background(), `INSERT INTO compliance_check_states
		(tenant_id, asset_id, benchmark_key, benchmark_name, control_id, result, finding_id, first_seen_at, last_checked_at, last_changed_at)
		VALUES ($1, $2, 'cis-test', 'CIS test', '1.1', 'fail', $3, now(), now(), now())`,
		f.tenant.String(), f.away.String(), awayCopy.String()); err != nil {
		t.Fatalf("seed state: %v", err)
	}
	if _, err := f.db.ExecContext(context.Background(), `INSERT INTO compliance_check_results
		(tenant_id, asset_id, benchmark_key, control_id, result, finding_id, observed_at)
		VALUES ($1, $2, 'cis-test', '1.1', 'fail', $3, now())`,
		f.tenant.String(), f.away.String(), awayCopy.String()); err != nil {
		t.Fatalf("seed history: %v", err)
	}
	f.merge()
	if n := f.count(`SELECT count(*) FROM compliance_check_states WHERE tenant_id=$1 AND finding_id=$2`, f.tenant.String(), keepCopy.String()); n != 1 {
		t.Fatalf("the control state does not point at the survivor: %d", n)
	}
	if n := f.count(`SELECT count(*) FROM compliance_check_results WHERE tenant_id=$1 AND finding_id=$2`, f.tenant.String(), awayCopy.String()); n != 1 {
		t.Fatalf("the history lost its row: %d", n)
	}
}

// A merge ends the results of the finding that goes and keeps them as history
// on the one that stays, whose own result ends only when the other finding
// brings something its AI did not know.
func TestApproveAndMerge_KeepsAIResults(t *testing.T) {
	const (
		person   = `INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content, created_at) VALUES (uuid_generate_v7(), $1, $2, $3, 'behind a VPN', $4)`
		evidence = `INSERT INTO finding_evidence (tenant_id, finding_id, kind, origin, content, content_sha256, rule_id)
			VALUES ($1, $2, 'http', 'detection', '{}', uuid_generate_v7()::text, $3)`
		check = `INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, status, outcome, prior_status, template_id, target, deadline_at, completed_at)
			VALUES (uuid_generate_v7(), $1, $2, 'manual', 'completed', 'still_vulnerable', 'new', 'tpl', 'https://a.example', $3::timestamptz, $3::timestamptz)`
	)
	for _, c := range []struct {
		name   string
		brings func(f *aiMerge) // what the finding that goes has
		stays  string           // why the result of the other one ended
	}{
		{"nothing new", func(*aiMerge) {}, ""},
		{"an older comment", func(f *aiMerge) { f.exec(person, f.tenant.String(), f.loser, f.user.String(), f.at(-1)) }, ""},
		{"a newer comment", func(f *aiMerge) { f.exec(person, f.tenant.String(), f.loser, f.user.String(), f.at(1)) }, "person_wrote"},
		{"the same rule", func(f *aiMerge) {
			f.exec(evidence, f.tenant.String(), f.survivor, "rule-1")
			f.exec(evidence, f.tenant.String(), f.loser, "rule-1")
		}, ""},
		{"another rule", func(f *aiMerge) {
			f.exec(evidence, f.tenant.String(), f.survivor, "rule-1")
			f.exec(evidence, f.tenant.String(), f.loser, "rule-2")
		}, "evidence_changed"},
		{"an older check", func(f *aiMerge) { f.exec(check, f.tenant.String(), f.loser, f.at(-1)) }, ""},
		{"a newer check", func(f *aiMerge) { f.exec(check, f.tenant.String(), f.loser, f.at(1)) }, "rechecked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newAIMerge(t)
			c.brings(f)
			one, two := f.label("app-1", "One"), f.label("app-2", "Two")
			ends := map[string]string{
				f.result(f.survivor, "real", one, 0): c.stays,
				// Newer, of another application.
				f.result(f.loser, "duplicate", two, 2): "replaced",
			}
			// History of the finding that goes moves as it is.
			f.exec(`INSERT INTO finding_ai_results (tenant_id, finding_id, source, result, via_id, ended_at, ended_why)
				SELECT $1::uuid, $2::uuid, 'comment', 'duplicate', set_config('openctem.via_label', $3, true)::uuid, now(), 'earlier_stays'`,
				f.tenant.String(), f.loser, one)
			f.merge()
			f.wantEnds(ends)
		})
	}
	t.Run("one piece of work about both", func(t *testing.T) {
		f := newAIMerge(t)
		run, via := shared.NewID().String(), f.label("app-1", "One")
		f.exec(`INSERT INTO ai_runs (id, tenant_id, use_case, kind, subject_type, subject_id, status) VALUES ($1, $2, 'triage', 'triage.v1', 'finding', $3, 'completed')`,
			run, f.tenant.String(), f.survivor)
		ends := map[string]string{f.result(f.survivor, "real", via, 0): "", f.result(f.loser, "real", via, 0): "replaced"}
		f.exec(`UPDATE finding_ai_results SET source = 'work', run_id = $2, turn = 1 WHERE tenant_id = $1`, f.tenant.String(), run)
		f.merge()
		f.wantEnds(ends)
	})
}

// When the two findings of a merge had opposite results, the one that stays
// says that they contradict each other.
func TestAICheckMergeOpposite(t *testing.T) {
	for _, c := range []struct {
		survivor, loser string
		disputed        bool
	}{
		{"real", "false_positive", true},
		{"false_positive", "real", true},
		{"fix_holds", "fix_fails", true},
		{"real", "real", false},
		{"real", "duplicate", false},
		{"duplicate", "false_positive", false},
	} {
		t.Run(c.survivor+" and "+c.loser, func(t *testing.T) {
			f := newAIMerge(t)
			kept := f.result(f.survivor, c.survivor, f.label("app-1", "One"), 0)
			gone := f.result(f.loser, c.loser, f.label("app-2", "Two"), 2)
			f.merge()
			f.wantEnds(map[string]string{kept: "", gone: "replaced"})
			want := 0
			if c.disputed {
				want = 1
			}
			if n := f.count(`SELECT count(*) FROM finding_ai_results WHERE id = $1 AND disputes`, kept); n != want {
				t.Errorf("disputed = %d, want %d", n, want)
			}
		})
	}
}

// aiMerge is two findings that are merged: survivor stays, loser goes.
type aiMerge struct {
	*mergeFixture
	survivor, loser string
	now             time.Time
}

func newAIMerge(t *testing.T) *aiMerge {
	t.Helper()
	f := &aiMerge{mergeFixture: newMergeFixture(t, "merge-ai-results"), now: time.Now().Add(-24 * time.Hour)}
	old := f.now.Add(-24 * time.Hour)
	f.survivor = f.composite(f.away, "base-ai", "new", old).String()
	f.loser = f.composite(f.keep, "base-ai", "new", old.Add(time.Hour)).String()
	return f
}

// at is hours after the result of the survivor.
func (f *aiMerge) at(hours int) time.Time { return f.now.Add(time.Duration(hours) * time.Hour) }

func (f *aiMerge) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *aiMerge) label(ref, name string) string {
	f.t.Helper()
	id := shared.NewID().String()
	f.exec(`INSERT INTO via_labels (id, tenant_id, kind, person_id, ref, name, fingerprint) VALUES ($1::uuid, $2, 'connected', $3, $4, $5, sha256($1::text::bytea))`,
		id, f.tenant.String(), f.user.String(), ref, name)
	return id
}

func (f *aiMerge) result(finding, result, via string, hours int) string {
	f.t.Helper()
	id := shared.NewID().String()
	f.exec(`INSERT INTO finding_ai_results (id, tenant_id, finding_id, source, result, known_by, via_id, created_at)
		SELECT $1::uuid, $2::uuid, $3::uuid, 'comment', $4, 'code', set_config('openctem.via_label', $5, true)::uuid, $6::timestamptz`,
		id, f.tenant.String(), finding, result, via, f.at(hours))
	return id
}

func (f *aiMerge) wantEnds(ends map[string]string) {
	f.t.Helper()
	for id, want := range ends {
		if n := f.count(`SELECT count(*) FROM finding_ai_results WHERE id = $1 AND finding_id = $2 AND COALESCE(ended_why, '') = $3`,
			id, f.survivor, want); n != 1 {
			f.t.Errorf("result %s is not on the finding that stays, ended %q", id, want)
		}
	}
}
