package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

const idleTestAge = 30 * 24 * time.Hour

// stoppedAndIdle is a finding that the tool stopped no longer sees, and that
// the tool idle last saw days ago.
func (f *coverageFixture) stoppedAndIdle(t *testing.T, asset shared.ID, stopped, idle string, days int) shared.ID {
	t.Helper()
	id := f.finding(t, asset, stopped, "x", nil)
	f.sees(t, id, "scan", stopped, idle)
	f.exec(t, `UPDATE finding_source_records SET stale_at = NOW() - interval '1 day', stale_reason = 'not_seen' WHERE finding_id = $1 AND tool = $2`, id, stopped)
	f.exec(t, `UPDATE finding_source_records SET first_seen_at = NOW() - make_interval(days => $3), last_seen_at = NOW() - make_interval(days => $3)
		WHERE finding_id = $1 AND tool = $2`, id, idle, days)
	return id
}

// idle returns, of the given findings, those the sweep would propose.
func (f *coverageFixture) idle(t *testing.T, ids ...shared.ID) map[shared.ID]vulnerability.IdleToolFinding {
	t.Helper()
	repo := NewFindingRepository(&DB{DB: f.db})
	out := map[shared.ID]vulnerability.IdleToolFinding{}
	var after shared.ID
	for {
		page, next, err := repo.IdleToolFindingsForPlatform(context.Background(), time.Now().Add(-idleTestAge), after, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range page {
			for _, id := range ids {
				if x.FindingID == id && x.TenantID == f.tenant {
					out[id] = x
				}
			}
		}
		if next.IsZero() {
			return out
		}
		after = next
	}
}

func TestIdleTools_WhatIsListed(t *testing.T) {
	f := newCoverageFixture(t)

	yes := f.stoppedAndIdle(t, f.host, "grype", "trivy", 40)
	got := f.idle(t, yes)[yes]
	if len(got.Stopped) != 1 || got.Stopped[0] != "grype" || len(got.Idle) != 1 || got.Idle[0].Tool != "trivy" ||
		time.Since(got.Idle[0].LastRun) < 39*24*time.Hour {
		t.Fatalf("listed as %+v", got)
	}

	// Every reason to leave a finding alone, one at a time, each on its own asset.
	newHost := func() shared.ID { return seedTestAsset(context.Background(), t, f.db, f.tenant) }
	recent := f.stoppedAndIdle(t, newHost(), "grype", "trivy", 29)
	none := f.finding(t, newHost(), "trivy", "x", nil)
	f.sees(t, none, "scan", "trivy")
	f.exec(t, `UPDATE finding_source_records SET last_seen_at = NOW() - interval '40 days', first_seen_at = NOW() - interval '40 days' WHERE finding_id = $1`, none)
	third := f.stoppedAndIdle(t, newHost(), "grype", "trivy", 40)
	f.sees(t, third, "scan", "osv")
	elsewhere := newHost()
	otherFinding := f.stoppedAndIdle(t, elsewhere, "grype", "trivy", 40)
	f.sees(t, f.finding(t, elsewhere, "trivy", "x", nil), "scan", "trivy")
	closed := f.stoppedAndIdle(t, newHost(), "grype", "trivy", 40)
	f.exec(t, `UPDATE findings SET status = 'accepted' WHERE id = $1`, closed)
	unknown := f.stoppedAndIdle(t, newHost(), "grype", "trivy", 40)
	f.exec(t, `UPDATE findings SET last_seen_tool = 'version-match' WHERE id = $1`, unknown)
	out := newHost()
	unscanned := f.stoppedAndIdle(t, out, "grype", "trivy", 40)
	f.exec(t, `UPDATE assets SET out_of_scope_kind = 'do_not_scan', out_of_scope_since = NOW() WHERE id = $1`, out)

	// A later command of trivy for the same target, whatever its result.
	commanded := f.stoppedAndIdle(t, newHost(), "grype", "trivy", 40)
	target := commanded.String() + ".example.com"
	command := func(days int) shared.ID {
		id := shared.NewID()
		f.exec(t, `INSERT INTO commands (id, tenant_id, type, priority, payload, status, created_at, expires_at)
			VALUES ($1, $2, 'scan', 'normal', jsonb_build_object('scanner', 'trivy', 'targets', jsonb_build_array($3::text)), 'failed',
				NOW() - make_interval(days => $4), NOW())`, id, f.tenant, target, days)
		return id
	}
	f.sighted(t, commanded, command(40), "scan", "trivy")
	if len(f.idle(t, commanded)) != 1 {
		t.Error("not listed while the tool has no later command")
	}
	command(3)

	// On the default branch it is listed; with a second default branch, which
	// Ready to close would not offer, it is not.
	b := f.countingBranches(t)
	branched := f.stoppedAndIdle(t, f.repoAsset, "grype", "trivy", 40)
	f.exec(t, `UPDATE findings SET branch_id = $2 WHERE id = $1`, branched, b.main)
	if len(f.idle(t, branched)) != 1 {
		t.Error("not listed on the default branch")
	}
	f.exec(t, `UPDATE repository_branches SET is_default = true WHERE id = $1`, b.feature)

	left := map[string]shared.ID{"two default branches": branched, "29 days": recent, "no tool stopped": none, "a third tool sees it": third,
		"the tool ran on the asset": otherFinding, "not open": closed, "the last tool is not recorded": unknown,
		"out of scope": unscanned, "a later command": commanded}
	for name, id := range left {
		if len(f.idle(t, id)) != 0 {
			t.Errorf("%s: listed", name)
		}
	}
}

func TestIdleTools_DismissedAndWithdrawn(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	propose := func(id shared.ID) {
		t.Helper()
		x, ok := f.idle(t, id)[id]
		if !ok {
			t.Fatal("not listed")
		}
		if _, err := repo.RecordClosureProposals(ctx, f.tenant, []vulnerability.ClosureProposalRecord{x.Proposal(time.Now())}); err != nil {
			t.Fatal(err)
		}
	}
	pending := func() map[shared.ID]shared.ID {
		t.Helper()
		items, err := repo.ListClosureProposals(ctx, f.tenant, nil, pagination.New(1, 50))
		if err != nil {
			t.Fatal(err)
		}
		out := map[shared.ID]shared.ID{}
		for _, it := range items.Data {
			out[it.FindingID] = it.ID
		}
		return out
	}
	back := f.stoppedAndIdle(t, f.host, "grype", "trivy", 40)
	keptOpen := f.stoppedAndIdle(t, seedTestAsset(ctx, t, f.db, f.tenant), "grype", "trivy", 40)
	propose(back)
	propose(keptOpen)

	// trivy runs on the first asset again.
	f.sees(t, f.finding(t, f.host, "trivy", "x", nil), "scan", "trivy")
	if _, err := repo.WithdrawIdleToolProposalsForPlatform(ctx, time.Now().Add(-idleTestAge)); err != nil {
		t.Fatal(err)
	}
	p := pending()
	if _, still := p[back]; still || len(p) != 1 {
		t.Fatalf("pending %v, want only %s: a new run of the tool withdraws the proposal", p, keptOpen)
	}
	if len(f.idle(t, keptOpen)) != 0 {
		t.Fatal("listed again while a proposal is pending")
	}
	// A person keeps it open: it does not come back by itself.
	if _, err := repo.DismissClosureProposals(ctx, f.tenant, nil, []shared.ID{p[keptOpen]}, f.user(t), "Lan", vulnerability.ClosureDismissScanNotTrustworthy, ""); err != nil {
		t.Fatal(err)
	}
	if len(f.idle(t, keptOpen)) != 0 {
		t.Fatal("listed again after a person kept it open")
	}
}

// A proposal for a finding of a repository's default branch is listed and can
// be confirmed; one of a feature branch, or still open on a protected branch,
// is not.
func TestClosureProposals_DefaultBranch_DB(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	b := f.countingBranches(t)
	on := f.finding(t, f.repoAsset, "semgrep", "", &b.main)
	off := f.finding(t, f.repoAsset, "semgrep", "", &b.feature)
	release := f.finding(t, f.repoAsset, "semgrep", "", &b.main)
	f.occurrence(t, release, b.release, "open", "")
	recs := make([]vulnerability.ClosureProposalRecord, 0, 3)
	for _, id := range []shared.ID{on, off, release} {
		recs = append(recs, vulnerability.ClosureProposalRecord{FindingID: id, Method: vulnerability.ClosureMethodCIDefaultBranch, Evidence: map[string]any{"tool": "semgrep"}})
	}
	if _, err := repo.RecordClosureProposals(ctx, f.tenant, recs); err != nil {
		t.Fatal(err)
	}
	items, err := repo.ListClosureProposals(ctx, f.tenant, nil, pagination.New(1, 50))
	if err != nil || len(items.Data) != 1 || items.Data[0].FindingID != on {
		t.Fatalf("listed %+v (err %v), want only the default-branch finding %s", items.Data, err, on)
	}
	res, err := repo.ConfirmClosureProposals(ctx, f.tenant, nil, []shared.ID{items.Data[0].ID}, f.user(t), "Lan", "")
	if err != nil || len(res.Applied) != 1 || f.status(t, on) != "resolved" {
		t.Fatalf("confirm %+v, err %v, status %s", res, err, f.status(t, on))
	}
}
