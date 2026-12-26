package integration

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// No alert storms (docs/architecture/scoring-versions.md): a recompute caused
// by a scoring change sends one summary per change and tenant, not one
// priority event per finding; other recomputes keep their per-finding events.

type capturePriorityEvents struct {
	mu  sync.Mutex
	got []finding.PriorityChangeEvent
}

func (c *capturePriorityEvents) Publish(_ context.Context, ev finding.PriorityChangeEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, ev)
	return nil
}

func (c *capturePriorityEvents) forTenant(tid shared.ID) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ev := range c.got {
		if ev.TenantID == tid && ev.PreviousClass != nil {
			n++
		}
	}
	return n
}

// intoP0 counts the tenant's events that moved a classified finding into P0.
func (c *capturePriorityEvents) intoP0(tid shared.ID) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ev := range c.got {
		if ev.TenantID == tid && ev.PreviousClass != nil && ev.NewClass == vulnerability.PriorityP0 {
			n++
		}
	}
	return n
}

type captureScoringSummaries struct {
	mu  sync.Mutex
	got []scoring.ChangeSummary
}

func (c *captureScoringSummaries) PublishScoringSummaryInTx(_ context.Context, _ *sql.Tx, s scoring.ChangeSummary) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, s)
	return nil
}

func (c *captureScoringSummaries) forTenant(tid shared.ID) []scoring.ChangeSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []scoring.ChangeSummary
	for _, s := range c.got {
		if s.TenantID == tid {
			out = append(out, s)
		}
	}
	return out
}

func TestScoringSummary_OneNotificationPerChange(t *testing.T) {
	fx := newScoringFixture(t)
	events := &capturePriorityEvents{}
	summaries := &captureScoringSummaries{}
	fx.cls.SetChangePublisher(events)
	fx.recl.SetSummaryPublisher(summaries)

	tid := fx.newTenant(t)
	other := fx.newTenant(t)
	var assets []shared.ID
	for _, name := range []string{"a", "b", "c"} {
		aid := fx.newAsset(t, tid, "github.com/acme/summary-"+name)
		fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "summary-"+name)
		assets = append(assets, aid)
	}
	oaid := fx.newAsset(t, other, "github.com/acme/summary-other")
	fx.newFinding(t, other, oaid, vulnerability.SeverityHigh, "summary-other")
	fx.drain(t, append(assets, oaid)...)
	before := events.forTenant(tid)

	// The tenant's rule raises every high finding to P0.
	fx.addRule(t, tid, "high", "P0")
	fx.drain(t, assets...)

	// Moves into P0 keep their own event (ticket, workflow); the summary
	// still counts them.
	if got := events.forTenant(tid) - before; got != 3 || events.intoP0(tid) != 3 {
		t.Fatalf("%d per-finding events (%d into P0) for a change raising 3 findings to P0, want 3 into P0", got, events.intoP0(tid))
	}
	got := summaries.forTenant(tid)
	if len(got) != 1 {
		t.Fatalf("summaries = %d, want exactly 1: %+v", len(got), got)
	}
	s := got[0]
	if s.Changed != 3 || s.Raised != 3 || s.RaisedToP0 != 3 || s.Source != "priority_rules" {
		t.Fatalf("summary = %+v, want 3 raised to P0 by priority rules", s)
	}
	if len(summaries.forTenant(other)) != 0 {
		t.Fatal("another tenant got a summary for this tenant's change")
	}

	// A change that is not a scoring change keeps its per-finding event:
	// a finding moved to critical severity on an asset of the tenant.
	if _, err := fx.db.Exec(`DELETE FROM priority_override_rules WHERE tenant_id = $1`, tid.String()); err != nil {
		t.Fatal(err)
	}
	beforeDrop := events.forTenant(tid)
	fx.drain(t, assets...)
	if got := events.forTenant(tid) - beforeDrop; got != 0 {
		t.Fatalf("%d per-finding events for a scoring change that lowered priorities, want 0 (the summary covers them)", got)
	}
	if n := len(summaries.forTenant(tid)); n != 2 {
		t.Fatalf("summaries after the rule removal = %d, want 2 (one per change)", n)
	}
	fx.addRule(t, tid, "critical", "P0")
	fx.drain(t, assets...)
	mark := events.forTenant(tid)
	if _, err := fx.db.Exec(`UPDATE findings SET severity = 'critical' WHERE tenant_id = $1 AND asset_id = $2`, tid.String(), assets[0].String()); err != nil {
		t.Fatal(err)
	}
	fx.drain(t, assets[0])
	if events.forTenant(tid) == mark {
		t.Fatal("a severity change sent no per-finding priority event")
	}
}

// A scoring change that raises findings but not into P0 sends no per-finding
// event: only the summary.
func TestScoringSummary_RaiseBelowP0IsSummaryOnly(t *testing.T) {
	fx := newScoringFixture(t)
	events := &capturePriorityEvents{}
	summaries := &captureScoringSummaries{}
	fx.cls.SetChangePublisher(events)
	fx.recl.SetSummaryPublisher(summaries)

	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/summary-p1")
	fid := fx.newFinding(t, tid, aid, vulnerability.SeverityLow, "summary-p1")
	fx.drain(t, aid)
	if c := fx.row(t, tid, fid).class; c == "P0" || c == "P1" {
		t.Fatalf("baseline class %s, want below P1 for this test", c)
	}
	before := events.forTenant(tid)
	fx.addRule(t, tid, "low", "P1")
	fx.drain(t, aid)
	if c := fx.row(t, tid, fid).class; c != "P1" {
		t.Fatalf("class after the rule = %s, want P1", c)
	}
	if got := events.forTenant(tid) - before; got != 0 {
		t.Fatalf("%d per-finding events for a raise to P1 by a scoring change, want 0", got)
	}
	if got := summaries.forTenant(tid); len(got) != 1 || got[0].Raised != 1 || got[0].RaisedToP0 != 0 {
		t.Fatalf("summaries = %+v, want one with 1 raised, 0 to P0", got)
	}
}

// failingSummaries fails its first send for each change, then captures.
type failingSummaries struct {
	captureScoringSummaries
	failed map[int64]bool
}

func (f *failingSummaries) PublishScoringSummaryInTx(ctx context.Context, tx *sql.Tx, s scoring.ChangeSummary) error {
	f.mu.Lock()
	first := !f.failed[s.ChangeID]
	f.failed[s.ChangeID] = true
	f.mu.Unlock()
	if first {
		return errors.New("outbox unavailable")
	}
	return f.captureScoringSummaries.PublishScoringSummaryInTx(ctx, tx, s)
}

// A summary whose enqueue fails is not marked notified: the next pass
// sends it.
func TestScoringSummary_FailedEnqueueIsRetried(t *testing.T) {
	fx := newScoringFixture(t)
	summaries := &failingSummaries{failed: map[int64]bool{}}
	fx.recl.SetSummaryPublisher(summaries)

	tid := fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/summary-retry")
	fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "summary-retry")
	fx.drain(t, aid)
	fx.addRule(t, tid, "high", "P0")
	fx.drain(t, aid) // the send fails

	if n := len(summaries.forTenant(tid)); n != 0 {
		t.Fatalf("summaries after a failed send = %d, want 0", n)
	}
	var pending int
	if err := fx.db.QueryRow(`SELECT COUNT(*) FROM scoring_change_impacts WHERE tenant_id = $1 AND notified_at IS NULL`,
		tid.String()).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("pending summaries after a failed send = %d, want 1 (not marked notified)", pending)
	}

	// The next pass retries.
	if _, err := fx.recl.ProcessQueue(context.Background(), 500, 500, time.Time{}); err != nil {
		t.Fatal(err)
	}
	got := summaries.forTenant(tid)
	if len(got) != 1 || got[0].RaisedToP0 != 1 {
		t.Fatalf("summaries after the retry = %+v, want one with 1 raised to P0", got)
	}
	if err := fx.db.QueryRow(`SELECT COUNT(*) FROM scoring_change_impacts WHERE tenant_id = $1 AND notified_at IS NULL`,
		tid.String()).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending summaries after the retry = %d, want 0", pending)
	}
}

type captureOutbox struct {
	mu  sync.Mutex
	got []outbox.EnqueueParams
}

func (c *captureOutbox) EnqueueInTx(_ context.Context, _ *sql.Tx, p outbox.EnqueueParams) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, p)
	return nil
}

func (c *captureOutbox) forTenant(tid shared.ID) (out []outbox.EnqueueParams) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.got {
		if p.TenantID == tid {
			out = append(out, p)
		}
	}
	return out
}

// 200 findings that a new model makes P0 are one critical message, whose link
// lists these 200 and nothing else. A P0 of an ordinary day keeps its own.
func TestScoringModelChange_200NewP0(t *testing.T) {
	fx := newScoringFixture(t)
	fx.newModel(t)
	events, box := &capturePriorityEvents{}, &captureOutbox{}
	fx.cls.SetChangePublisher(events)
	fx.recl.SetSummaryPublisher(finding.NewOutboxScoringSummaryPublisher(box, nil))

	tid, other := fx.newTenant(t), fx.newTenant(t)
	aid := fx.newAsset(t, tid, "github.com/acme/new-p0")
	raised := make([]shared.ID, 0, 200)
	for i := range 200 {
		raised = append(raised, fx.newFinding(t, tid, aid, vulnerability.SeverityHigh, "p0-"+strconv.Itoa(i)))
	}
	later := fx.newFinding(t, tid, aid, vulnerability.SeverityLow, "later")
	fx.addRule(t, tid, "high", "P0")
	fx.drain(t, aid)
	// As the old model left them: ranked P1, not yet ranked by the new one.
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET priority_class = 'P1' WHERE tenant_id = $1 AND severity = 'high'`, tid.String()); err != nil {
		t.Fatal(err)
	}
	fx.before(t, tid, append([]shared.ID{later}, raised...)...)
	if err := fx.scoring.EnqueueAssets(t.Context(), tid, []shared.ID{aid}, scoring.ReasonAssetChange); err != nil {
		t.Fatal(err)
	}
	// The budget of single messages is full again: the rule above spent it.
	fx.cls.SetPriorityFloodGuard(finding.NewPriorityFloodGuard(finding.PriorityFloodConfig{}))
	singles, sent := events.intoP0(tid), len(box.forTenant(tid))
	fx.drain(t, aid)

	if n := events.intoP0(tid) - singles; n != 0 {
		t.Errorf("%d single messages beside the summary, want 0", n)
	}
	got := box.forTenant(tid)[sent:]
	if len(got) != 1 {
		t.Fatalf("%d summaries for 200 new P0, want 1: %+v", len(got), got)
	}
	if got[0].Severity != "critical" || !strings.Contains(got[0].Title, "200 findings became P0") {
		t.Errorf("summary %q, %s", got[0].Title, got[0].Severity)
	}
	link, err := url.Parse(got[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	// The page reads "all" as no condition on the practice; the API has no such value.
	query := link.Query()
	if got := query.Get("practice"); got != "all" {
		t.Errorf("the link shows practice %q, so the page would leave findings out", got)
	}
	query.Del("practice")
	list := func(tenant shared.ID) map[string]bool {
		t.Helper()
		spec, err := filterspec.ParseValues(query, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatalf("link %s: %v", got[0].URL, err)
		}
		where, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, filterspec.SystemActor(tenant, "test"))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := fx.db.QueryContext(t.Context(), `SELECT findings.id FROM findings WHERE `+where.SQL, where.Args...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		out := map[string]bool{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out[id] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	exactly := func(when string) {
		t.Helper()
		in := list(tid)
		if len(in) != len(raised) {
			t.Errorf("%s: the link lists %d findings, want the 200", when, len(in))
		}
		for _, id := range raised {
			if !in[id.String()] {
				t.Fatalf("%s: a new P0 is not in the list", when)
			}
		}
	}
	exactly("at once")
	if n := len(list(other)); n != 0 {
		t.Errorf("the link lists %d findings to another organization", n)
	}

	// The next day: one is fixed, another finding becomes P0 for its own reason.
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET status = 'resolved' WHERE id = $1`, raised[0].String()); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.db.ExecContext(t.Context(), `UPDATE findings SET severity = 'high' WHERE id = $1`, later.String()); err != nil {
		t.Fatal(err)
	}
	fx.drain(t, aid)
	if n := events.intoP0(tid) - singles; n != 1 {
		t.Errorf("%d messages for a P0 of an ordinary day, want its own one", n)
	}
	if n := len(box.forTenant(tid)) - sent; n != 1 {
		t.Errorf("%d summaries, want the first only", n)
	}
	exactly("later")
}

// A finding that the model never ranks keeps the change open, but not its
// summaries: two at most, then each new P0 sends its own message. None is
// left without one.
func TestScoringModelChange_SummariesEnd(t *testing.T) {
	fx := newScoringFixture(t)
	fx.newModel(t)
	events, box := &capturePriorityEvents{}, &captureOutbox{}
	fx.cls.SetChangePublisher(events)
	fx.recl.SetSummaryPublisher(finding.NewOutboxScoringSummaryPublisher(box, nil))
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := fx.db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	tid := fx.newTenant(t)
	moving, stuck := fx.newAsset(t, tid, "github.com/acme/moving"), fx.newAsset(t, tid, "github.com/acme/stuck")
	never := fx.newFinding(t, tid, stuck, vulnerability.SeverityLow, "never")
	raised := make([]shared.ID, 0, 5)
	for i := range 5 {
		raised = append(raised, fx.newFinding(t, tid, moving, vulnerability.SeverityHigh, "moves-"+strconv.Itoa(i)))
	}
	fx.addRule(t, tid, "high", "P0")
	fx.drain(t, moving, stuck)
	singles, sent := events.intoP0(tid), len(box.forTenant(tid))

	for _, id := range raised {
		exec(`UPDATE findings SET priority_class = 'P1' WHERE id = $1`, id.String())
		fx.before(t, tid, id, never)
		exec(`UPDATE finding_priority_queue SET enqueued_at = now() + interval '1 day' WHERE asset_id = $1`, stuck.String())
		if err := fx.scoring.EnqueueAssets(t.Context(), tid, []shared.ID{moving}, scoring.ReasonAssetChange); err != nil {
			t.Fatal(err)
		}
		fx.drain(t, moving)
		exec(`UPDATE scoring_change_impacts SET updated_at = now() - interval '61 minutes' WHERE tenant_id = $1`, tid.String())
		if _, err := fx.recl.ProcessQueue(t.Context(), 500, 500, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	got := box.forTenant(tid)[sent:]
	if len(got) != 2 {
		t.Errorf("%d summaries, want 2", len(got))
	}
	if n := events.intoP0(tid) - singles; n != 3 {
		t.Errorf("%d single messages, want 3 for the P0 after the last summary", n)
	}
	if len(got) > 1 && !strings.Contains(got[1].Title, "2 findings became P0") {
		t.Errorf("second summary %q, want the total of 2", got[1].Title)
	}
}
