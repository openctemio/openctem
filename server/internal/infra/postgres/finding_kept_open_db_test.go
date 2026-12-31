package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/licensepolicy"
	"github.com/openctemio/openctem/server/pkg/domain/correlation"
	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/domain/vex"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// keep sets a finding as kept open by a person on evidence 30 minutes old,
// last seen an hour ago.
func (f *coverageFixture) keep(t *testing.T, ids ...shared.ID) {
	t.Helper()
	for _, id := range ids {
		f.exec(t, `UPDATE findings SET last_seen_at = NOW() - interval '1 hour', kept_open_evidence_at = NOW() - interval '30 minutes' WHERE id = $1`, id)
	}
}

// Every rule that closes findings leaves one a person keeps open, and closes
// its twin.
func TestKeepOpen_NoRuleCloses_DB(t *testing.T) {
	ctx := context.Background()
	type rig struct {
		*coverageFixture
		db   *DB
		repo *FindingRepository
		b    countingBranches
		upID shared.ID // the receipt of a full upload
	}
	past := time.Now().UTC().Add(-time.Minute)
	cases := []struct {
		name  string
		tool  string
		setup func(t *testing.T, r *rig, ids []shared.ID)
		close func(r *rig, ids []shared.ID) error
	}{
		{"host scan", "nuclei", nil, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveCoverageStale(ctx, r.tenant, ids)
			return err
		}},
		{"source reported mitigated", "nuclei", nil, func(r *rig, ids []shared.ID) error {
			var items []vulnerability.SourceMitigation
			for _, id := range ids {
				items = append(items, vulnerability.SourceMitigation{Fingerprint: "fp-" + id.String(), AssetID: r.host, MitigatedAt: past})
			}
			_, err := r.repo.ResolveSourceMitigated(ctx, r.tenant, "nuclei", items, false, nil)
			return err
		}},
		{"default branch", "semgrep", func(t *testing.T, r *rig, ids []shared.ID) {
			for _, id := range ids {
				r.exec(t, `UPDATE findings SET asset_id = $2, branch_id = $3 WHERE id = $1`, id, r.repoAsset, r.b.main)
			}
		}, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveRepoCoverageStale(ctx, r.tenant, ids)
			return err
		}},
		{"every counting branch", "semgrep", func(t *testing.T, r *rig, ids []shared.ID) {
			for _, id := range ids {
				r.exec(t, `UPDATE findings SET asset_id = $2, branch_id = $3 WHERE id = $1`, id, r.repoAsset, r.b.main)
				r.occurrence(t, id, r.b.main, "auto_fixed", "s")
				r.occurrence(t, id, r.b.release, "auto_fixed", "s")
			}
		}, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveFixedOnEveryCountingBranch(ctx, r.tenant, r.b.release, ids)
			return err
		}},
		{"full upload", "nuclei", func(t *testing.T, r *rig, ids []shared.ID) { r.uploads(t, &r.upID, ids) }, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveImportCoverage(ctx, r.tenant, []shared.ID{r.host}, ids, "nuclei", r.upID)
			return err
		}},
		{"scan file", "nuclei", func(t *testing.T, r *rig, ids []shared.ID) { r.uploads(t, &r.upID, ids) }, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveFileCoverage(ctx, r.tenant, []shared.ID{r.host}, "nuclei", r.upID, timed(ids, past))
			return err
		}},
		{"passed check", "nuclei", func(t *testing.T, r *rig, ids []shared.ID) {
			r.uploads(t, &r.upID, ids)
			for _, id := range ids {
				r.exec(t, `UPDATE findings SET finding_type = 'compliance' WHERE id = $1`, id)
			}
		}, func(r *rig, ids []shared.ID) error {
			_, err := r.repo.ResolveCompliancePassed(ctx, r.tenant, []shared.ID{r.host}, "nuclei", timed(ids, past))
			return err
		}},
		{"vulnerability scanner", "tenable", nil, func(r *rig, ids []shared.ID) error {
			_, err := NewVAEvidenceRepository(r.db).ResolveVerified(ctx, r.tenant, "tenable", vaevidence.TriggerRescan, ids)
			return err
		}},
		{"other installed version", softwarematch.ToolName, nil, func(r *rig, ids []shared.ID) error {
			_, err := NewSoftwareMatchRepository(r.db).CloseFindings(ctx, r.tenant, ids, softwarematch.CloseVersionChanged)
			return err
		}},
		{"advisory changed", softwarematch.ToolName, nil, func(r *rig, ids []shared.ID) error {
			_, err := NewSoftwareMatchRepository(r.db).CloseFindings(ctx, r.tenant, ids, softwarematch.CloseAdvisoryUpdated)
			return err
		}},
		{"license policy", licensepolicy.ToolName, nil, func(r *rig, ids []shared.ID) error {
			_, err := NewLicensePolicyRepository(r.db).ResolveFindings(ctx, r.tenant, ids)
			return err
		}},
		{"asset gone", "nuclei", func(t *testing.T, r *rig, ids []shared.ID) {
			r.exec(t, `INSERT INTO asset_liveness (tenant_id, asset_id, state) VALUES ($1, $2, 'gone')`, r.tenant, r.host)
		}, func(r *rig, ids []shared.ID) error {
			_, err := NewAssetLivenessRepository(r.db).CloseGone(ctx, r.tenant, 10)
			return err
		}},
		{"retest nobody asked for", "nuclei", nil, func(r *rig, ids []shared.ID) error { return r.settle(ctx, retest.TriggerAuto, ids) }},
		{"vendor statement", "nuclei", nil, func(r *rig, ids []shared.ID) error {
			var effects []vex.Effect
			for _, id := range ids {
				effects = append(effects, vex.Effect{FindingID: id, OldStatus: "new", NewStatus: "resolved",
					ClosureReason: "fixed", Verification: "vex_statement", Resolution: "fixed"})
			}
			_, err := NewVEXStatementRepository(r.db).WriteEffects(ctx, r.tenant, effects, vex.InForce{Now: time.Now()})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newCoverageFixture(t)
			db := &DB{DB: f.db}
			r := &rig{coverageFixture: f, db: db, repo: NewFindingRepository(db)}
			r.b = f.countingBranches(t)
			kept, twin := f.finding(t, f.host, c.tool, "s0", nil), f.finding(t, f.host, c.tool, "s0", nil)
			ids := []shared.ID{kept, twin}
			for _, id := range ids {
				f.exec(t, `UPDATE findings SET last_seen_at = NOW() - interval '1 hour' WHERE id = $1`, id)
			}
			f.keep(t, kept)
			if c.setup != nil {
				c.setup(t, r, ids)
			}
			if err := c.close(r, ids); err != nil {
				t.Fatal(err)
			}
			if got := f.status(t, twin); vulnerability.IsOpenStatus(vulnerability.FindingStatus(got)) {
				t.Errorf("the twin is still %s: the test closes nothing", got)
			}
			if got := f.status(t, kept); got != "new" {
				t.Errorf("a person keeps it open, and it is %s", got)
			}
			// Seen again after the evidence: the rule counts again.
			f.exec(t, `UPDATE findings SET last_seen_at = NOW() - interval '20 minutes' WHERE id = $1`, kept)
			if err := c.close(r, []shared.ID{kept}); err != nil {
				t.Fatal(err)
			}
			if got := f.status(t, kept); got == "new" {
				t.Error("seen again after the evidence, and the rule still does not close it")
			}
		})
	}
}

// uploads gives the findings a last sighting by an upload and records a later
// complete upload that reports none of them.
func (f *coverageFixture) uploads(t *testing.T, later *shared.ID, ids []shared.ID) {
	t.Helper()
	first := shared.NewID()
	*later = shared.NewID()
	for _, id := range []shared.ID{first, *later} {
		f.exec(t, `INSERT INTO ingest_receipts (id, tenant_id, source_kind, source_ref, tool_name) VALUES ($1, $2, 'upload', $3, 'nuclei')`,
			id, f.tenant, "u-"+id.String())
	}
	for _, id := range ids {
		f.exec(t, `INSERT INTO finding_ingest_actions (tenant_id, receipt_id, finding_id, action) VALUES ($1, $2, $3, 'still_detected')`, f.tenant, first, id)
	}
}

func timed(ids []shared.ID, at time.Time) []vulnerability.TimedClose {
	out := make([]vulnerability.TimedClose, len(ids))
	for i, id := range ids {
		out[i] = vulnerability.TimedClose{ID: id, At: at}
	}
	return out
}

// settle confirms the fix of each finding by a retest of the given trigger.
func (f *coverageFixture) settle(ctx context.Context, trigger retest.Trigger, ids []shared.ID) error {
	repo := NewFindingRetestRepository(&DB{DB: f.db})
	for _, id := range ids {
		rt := shared.NewID()
		if _, err := f.db.ExecContext(ctx, `INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at)
			VALUES ($1, $2, $3, $4, 'new', 'tpl', 'https://example.com', NOW() + interval '1 hour')`,
			rt.String(), f.tenant.String(), id.String(), string(trigger)); err != nil {
			return err
		}
		if _, err := repo.Settle(ctx, retest.SettleInput{TenantID: f.tenant, RetestID: rt, FindingID: id, Trigger: trigger,
			Outcome: retest.OutcomeConfirmedFixed, TemplateID: "tpl", Source: vulnerability.SourceAuto,
			Decide: func(vulnerability.FindingStatus) retest.SettleDecision {
				return retest.SettleDecision{Next: vulnerability.FindingStatusResolved, Change: true}
			}}); err != nil {
			return err
		}
	}
	return nil
}

// A retest a person asked for is that person's act: it may close.
func TestKeepOpen_ARetestAPersonAskedForCloses_DB(t *testing.T) {
	f := newCoverageFixture(t)
	id := f.finding(t, f.host, "nuclei", "s0", nil)
	f.keep(t, id)
	if err := f.settle(t.Context(), retest.TriggerManual, []shared.ID{id}); err != nil {
		t.Fatal(err)
	}
	if got := f.status(t, id); got != "resolved" {
		t.Errorf("status %s, want resolved", got)
	}
}

func (f *coverageFixture) keptAt(t *testing.T, id shared.ID) *time.Time {
	t.Helper()
	var at *time.Time
	if err := f.db.QueryRowContext(t.Context(), `SELECT kept_open_evidence_at FROM findings WHERE id = $1`, id.String()).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// The choice: who, when and why; not offered again; the branch counts it as
// open; taken back, it is offered again. Nothing of it crosses organizations.
func TestKeepOpen_ChoiceAndTakeBack_DB(t *testing.T) {
	f, other := newCoverageFixture(t), newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx := t.Context()
	b := f.countingBranches(t)
	person := f.user(t)
	id := f.finding(t, f.repoAsset, "semgrep", "s0", &b.main)
	f.occurrence(t, id, b.main, "open", "s0")
	f.exec(t, `UPDATE finding_branch_occurrences SET status = 'auto_fixed', resolved_at = NOW(), resolved_reason = 'not_seen_in_scan' WHERE finding_id = $1`, id)
	prop := f.propose(t, repo, id)[id]

	if res, err := repo.DismissClosureProposals(ctx, other.tenant, nil, []shared.ID{prop}, person, "Reviewer", vulnerability.ClosureDismissOther, "x"); err != nil || len(res.Applied) != 0 {
		t.Fatalf("another organization kept it open: %+v, %v", res, err)
	}
	none := &shared.DataScope{TenantID: f.tenant, UserID: person}
	if res, err := repo.DismissClosureProposals(ctx, f.tenant, none, []shared.ID{prop}, person, "Reviewer", vulnerability.ClosureDismissOther, "x"); err != nil || len(res.Applied) != 0 || res.Skipped[prop] != "not_found" {
		t.Fatalf("a member without the asset kept it open: %+v, %v", res, err)
	}
	res, err := repo.DismissClosureProposals(ctx, f.tenant, nil, []shared.ID{prop}, person, "Reviewer", vulnerability.ClosureDismissStillPresent, "still in the code")
	if err != nil || len(res.Applied) != 1 {
		t.Fatalf("keep open: %+v, %v", res, err)
	}
	if got := f.occurrenceStatus(t, id, b.main); got != "open" {
		t.Errorf("the default branch counts it as %s", got)
	}
	k, err := repo.KeptOpen(ctx, f.tenant, id)
	if err != nil || k == nil {
		t.Fatalf("kept open: %+v, %v", k, err)
	}
	if k.By != person || k.ByName != "closure reviewer" || k.Reason != vulnerability.ClosureDismissStillPresent || k.Note != "still in the code" || time.Since(k.At) > time.Minute {
		t.Errorf("kept open says %+v", k)
	}
	if k, err := repo.KeptOpen(ctx, other.tenant, id); err != nil || k != nil {
		t.Errorf("another organization reads it: %+v, %v", k, err)
	}
	rec := []vulnerability.ClosureProposalRecord{{FindingID: id, Method: vulnerability.ClosureMethodCoveredScan}}
	if n, err := repo.RecordClosureProposals(ctx, f.tenant, rec); err != nil || n != 0 {
		t.Errorf("offered again: %d, %v", n, err)
	}
	events := func(event string) (n int) {
		t.Helper()
		if err := f.db.QueryRowContext(ctx, `SELECT count(*) FROM finding_activities WHERE finding_id = $1 AND changes->>'event' = $2 AND actor_id = $3`,
			id.String(), event, person.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if events("kept_open") != 1 {
		t.Error("the timeline does not say who kept it open")
	}

	if ok, err := repo.EndKeptOpen(ctx, other.tenant, id, person, "Reviewer"); err != nil || ok {
		t.Fatalf("another organization took it back: %v, %v", ok, err)
	}
	key := vialabel.With(ctx, vialabel.APIKey(f.tenant, nil, shared.NewID().String(), "review script"))
	if ok, err := repo.EndKeptOpen(key, f.tenant, id, person, "Reviewer"); err != nil || !ok {
		t.Fatalf("take back: %v, %v", ok, err)
	}
	if ok, err := repo.EndKeptOpen(ctx, f.tenant, id, person, "Reviewer"); err != nil || ok {
		t.Fatalf("taken back twice: %v, %v", ok, err)
	}
	if events("kept_open_ended") != 1 || f.status(t, id) != "new" {
		t.Error("taking it back is not on the timeline, or it moved the finding")
	}
	if n, err := repo.RecordClosureProposals(ctx, f.tenant, rec); err != nil || n != 1 {
		t.Errorf("after the choice was taken back: %d proposals, %v; want 1", n, err)
	}
	if n, err := repo.CountClosureProposals(ctx, f.tenant, nil); err != nil || n != 1 {
		t.Errorf("Ready to close lists %d, %v; want 1", n, err)
	}
}

// Automatic correlation does not close a kept finding as another detection of
// the same issue; a person who confirms the link does.
func TestKeepOpen_NotLinkedByItself_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingCorrelationRepository(&DB{DB: f.db})
	first, kept, plain := f.finding(t, f.host, "nuclei", "s0", nil), f.finding(t, f.host, "zap", "s0", nil), f.finding(t, f.host, "burp", "s0", nil)
	f.keep(t, kept)
	link := func(member shared.ID, reason string) string {
		t.Helper()
		if err := repo.link(t.Context(), f.tenant.String(), correlation.Link{PrimaryID: first.String(), MemberID: member.String(), Tier: correlation.TierAuto}, reason, "p"); err != nil {
			t.Fatal(err)
		}
		return f.status(t, member)
	}
	if got := link(plain, "same_cve"); got != "duplicate" {
		t.Fatalf("a finding nobody kept: %s, want duplicate", got)
	}
	if got := link(kept, "same_cve"); got != "new" || f.keptAt(t, kept) == nil {
		t.Errorf("a kept finding is %s after a link by itself, want new and still kept", got)
	}
	if got := link(kept, correlationConfirmed); got != "duplicate" {
		t.Errorf("a kept finding is %s after a person confirmed the link, want duplicate", got)
	}
}

// A person's closing ends the choice; "no longer ours" leaves it, so it holds
// again when that is undone.
func TestKeepOpen_EndsWithAPersonsClosing_DB(t *testing.T) {
	f := newCoverageFixture(t)
	for _, c := range []struct {
		status, reason string
		ends           bool
	}{
		{"resolved", "fixed", true}, {"false_positive", "detection_error", true}, {"accepted", "risk_accepted", true},
		{"resolved", "out_of_scope", false}, {"resolved", "obsolete_source", false},
	} {
		id := f.finding(t, f.host, "nuclei", "s0", nil)
		f.keep(t, id)
		f.exec(t, `UPDATE findings SET status = $2::text, closure_reason = $3::text, verification = CASE WHEN $2::text = 'resolved' THEN 'none' END, resolved_at = NOW() WHERE id = $1`, id, c.status, c.reason)
		if got := f.keptAt(t, id) == nil; got != c.ends {
			t.Errorf("%s / %s: ended %v, want %v", c.status, c.reason, got, c.ends)
		}
	}
}

// "Keep open" and an automatic closing at the same moment: whoever commits
// first wins, and a finding is never closed after its "Keep open" was
// confirmed.
func TestKeepOpen_AgainstAClosingAtTheSameMoment_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	person := f.user(t)
	ctx := t.Context()

	// The closing waits for the row while the choice is made.
	id := f.finding(t, f.host, "nuclei", "s0", nil)
	prop := f.propose(t, repo, id)[id]
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, dismissProposalsSQL("TRUE"), f.tenant.String(), "{"+prop.String()+"}", person.String(), "other", "n", "Reviewer"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{id})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the closing did not wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := f.status(t, id); got != "new" {
		t.Errorf("closed (%s) after it was kept open", got)
	}

	// Many at once, both orders: what was confirmed as kept is open.
	for range 20 {
		id := f.finding(t, f.host, "nuclei", "s0", nil)
		prop := f.propose(t, repo, id)[id]
		var wg sync.WaitGroup
		var res vulnerability.ClosureDecisionResult
		var kerr, cerr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, kerr = repo.DismissClosureProposals(ctx, f.tenant, nil, []shared.ID{prop}, person, "Reviewer", vulnerability.ClosureDismissStillPresent, "")
		}()
		go func() {
			defer wg.Done()
			_, cerr = repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{id})
		}()
		wg.Wait()
		if kerr != nil || cerr != nil {
			t.Fatal(kerr, cerr)
		}
		open := f.status(t, id) == "new"
		if kept := len(res.Applied) == 1; kept != open {
			t.Fatalf("kept open confirmed: %v, finding open: %v", kept, open)
		}
		if !open && res.Skipped[prop] != "not_eligible" {
			t.Fatalf("closed first, and the person is told %q", res.Skipped[prop])
		}
	}
}

// The finding that stays after a merge is kept open when either was, and the
// choice still names the person.
func TestKeepOpen_SurvivesAMerge_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	person := f.user(t)
	ctx := t.Context()
	survivor, loser := f.finding(t, f.host, "nuclei", "s0", nil), f.finding(t, f.host, "nuclei", "s0", nil)
	prop := f.propose(t, repo, loser)[loser]
	if _, err := repo.DismissClosureProposals(ctx, f.tenant, nil, []shared.ID{prop}, person, "Reviewer", vulnerability.ClosureDismissWrongAsset, ""); err != nil {
		t.Fatal(err)
	}
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := mergeFindingInto(ctx, tx, f.tenant.String(), survivor.String(), loser.String(), causeAssetMerge); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{survivor}); err != nil {
		t.Fatal(err)
	}
	k, err := repo.KeptOpen(ctx, f.tenant, survivor)
	if err != nil || k == nil || k.By != person {
		t.Fatalf("status %s, kept open %+v, %v", f.status(t, survivor), k, err)
	}
}

// The upgrade check counts what was closed after a person kept it open.
func TestKeepOpen_CountClosedDespite_DB(t *testing.T) {
	f, other := newCoverageFixture(t), newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	person := f.user(t)
	ctx := t.Context()
	closed, seen, open := f.finding(t, f.host, "nuclei", "s0", nil), f.finding(t, f.host, "nuclei", "s0", nil), f.finding(t, f.host, "nuclei", "s0", nil)
	props := f.propose(t, repo, closed, seen, open)
	for _, p := range props {
		if _, err := repo.DismissClosureProposals(ctx, f.tenant, nil, []shared.ID{p}, person, "Reviewer", vulnerability.ClosureDismissOther, "n"); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(t, `UPDATE findings SET last_seen_at = NOW() + interval '1 second' WHERE id = $1`, seen)
	for _, id := range []shared.ID{closed, seen} {
		f.exec(t, `UPDATE findings SET status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed', verification = 'covered_scan', resolved_at = NOW() + interval '2 seconds' WHERE id = $1`, id)
	}
	if n, err := repo.CountClosedDespiteKeptOpen(ctx, f.tenant); err != nil || n != 1 {
		t.Errorf("count %d, %v; want 1", n, err)
	}
	if n, err := repo.CountClosedDespiteKeptOpen(ctx, other.tenant); err != nil || n != 0 {
		t.Errorf("another organization counts %d, %v", n, err)
	}
	if _, err := repo.ListClosureProposals(ctx, f.tenant, nil, pagination.New(1, 10)); err != nil {
		t.Fatal(err)
	}
}
