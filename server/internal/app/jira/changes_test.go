package jira

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// Scenarios of docs/specs/jira-changes-without-webhook.md.

const (
	stConfirmed  = vulnerability.FindingStatusConfirmed
	stInProgress = vulnerability.FindingStatusInProgress
	stClaimed    = vulnerability.FindingStatusFixApplied
	claimByOne   = "SEC-7:fix_applied:" + personAccount
	startByOne   = "SEC-7:in_progress:" + personAccount
)

func TestChanges_MoveWithoutAWebhook(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "Done", personAccount)
	f.after(time.Minute)
	if r := f.round(); !r.Read || r.Problem != "" || r.NextIn < ReadEvery/2 || r.NextIn > ReadEvery*3/2 {
		t.Fatalf("round = %+v", r)
	}
	f.want(stClaimed, claimByOne) // a claim, never a close
	for i := 0; i < 5; i++ {
		f.after(2 * time.Minute)
		f.round()
	}
	f.want(stClaimed, claimByOne) // once
	if len(f.hist.entries) != 1 {
		t.Fatalf("timeline entries = %d, want 1", len(f.hist.entries))
	}
}

// A mapping that would close findings still cannot, by reading either.
func TestChanges_ReadingNeverClosesAFinding(t *testing.T) {
	f := newChangesFixture(t)
	m := DefaultMappingConfig()
	m.SiteURL, m.DefaultProjectKey = "https://jira.example.com", "SEC"
	m.StatusInbound["done"] = vulnerability.FindingStatusResolved
	f.s.SetMappingResolver(fixedMapping(m))
	f.after(time.Minute)
	f.site.move(f.issue, "Done", personAccount)
	f.round()
	if f.rules.status[f.finding] == vulnerability.FindingStatusResolved {
		t.Fatal("a ticket closed a finding")
	}
	if len(f.site.asked) != 1 {
		t.Fatalf("the change was not read: %v", f.site.asked)
	}
}

func TestChanges_BothWaysApplyOnce(t *testing.T) {
	t.Run("webhook first", func(t *testing.T) {
		f := newChangesFixture(t)
		f.after(time.Minute)
		e := f.site.move(f.issue, "Ready for retest", personAccount)
		f.deliver(f.issue, e)
		f.want(stClaimed, claimByOne)
		f.rules.status[f.finding] = stInProgress // a person reopened it since
		f.round()
		f.want(stInProgress, claimByOne)
	})
	t.Run("reading first", func(t *testing.T) {
		f := newChangesFixture(t)
		f.after(time.Minute)
		e := f.site.move(f.issue, "Ready for retest", personAccount)
		f.round()
		f.want(stClaimed, claimByOne)
		f.rules.status[f.finding] = stInProgress
		f.deliver(f.issue, e)
		f.want(stInProgress, claimByOne)
	})
	t.Run("at the same time", func(t *testing.T) {
		f := newChangesFixture(t)
		f.after(time.Minute)
		e := f.site.move(f.issue, "Ready for retest", personAccount)
		d := f.site.delivery(f.issue, e)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _ = f.s.HandleDelivery(context.Background(), f.tenant, f.intg, d) }()
		}
		f.round()
		wg.Wait()
		f.want(stClaimed, claimByOne)
		if n := len(f.store.handled[ck(f.tenant, f.intg, "10007")]); n != 1 {
			t.Fatalf("handled records = %d, want 1", n)
		}
	})
}

func TestChanges_RestartInTheMiddle(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "In Progress", personAccount)
	f.after(10 * time.Second)
	f.site.move(f.issue, "Ready for retest", personAccount)
	f.store.failMark = 2 // the process stops after the second is applied, before it is stored
	if r := f.s.ReadChanges(context.Background(), f.read); r.Problem != ReadProblemApply || !r.ReadFrom["SEC"].Before(f.issue.entries[0].At) {
		t.Fatalf("the place moved although a change is not stored: %+v", r)
	}
	f.s = f.service() // another replica continues
	f.after(4 * time.Minute)
	f.round()
	f.want(stClaimed, startByOne+" "+claimByOne)
}

func TestChanges_OrderIsKept(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "In Progress", personAccount)
	f.after(time.Second)
	f.site.move(f.issue, "Ready for retest", personAccount)
	f.round()
	f.want(stClaimed, startByOne+" "+claimByOne)
}

// The webhook brought only the later move: the earlier one is recorded, not
// applied, and what came with it (assignee, resolution) is not lost.
func TestChanges_AnOlderMoveNeverUndoesANewerOne(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "In Progress", personAccount, ChangeItem{Field: "assignee", To: "acct-dev", ToString: "Dev Two"})
	f.after(5 * time.Second)
	e2 := f.site.move(f.issue, "Ready for retest", personAccount)
	f.deliver(f.issue, e2)
	f.round()
	f.want(stClaimed, claimByOne)
	if len(f.hist.entries) != 2 {
		t.Fatalf("timeline entries = %d, want both moves", len(f.hist.entries))
	}
	if got := f.links.rows[0].External.AssigneeName; got != "Dev Two" {
		t.Fatalf("assignee = %q, want the one set with the first move", got)
	}
}

// A later change of another field, already handled, does not hide a move the
// webhook missed.
func TestChanges_AFieldChangeDoesNotHideAMove(t *testing.T) {
	assign := ChangeItem{Field: "assignee", To: "acct-dev", ToString: "Dev Two"}
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "Done", personAccount)
	f.after(5 * time.Second)
	f.deliver(f.issue, f.site.entry(f.issue, personAccount, assign))
	f.round()
	f.want(stClaimed, claimByOne)

	// The same by webhook alone, out of order.
	f = newChangesFixture(t)
	f.after(time.Minute)
	e1 := f.site.move(f.issue, "Done", personAccount)
	f.after(5 * time.Second)
	f.deliver(f.issue, f.site.entry(f.issue, personAccount, assign))
	f.deliver(f.issue, e1)
	f.want(stClaimed, claimByOne)
}

// A webhook message about a ticket nobody linked leaves nothing behind.
func TestChanges_WebhookOfAnUnlinkedTicketStoresNothing(t *testing.T) {
	f := newChangesFixture(t)
	other := f.site.add("10008", "SEC-8")
	f.after(time.Minute)
	f.deliver(other, f.site.move(other, "Done", personAccount))
	if len(f.store.handled) != 0 || len(f.hist.entries) != 0 {
		t.Fatalf("handled %v, timeline %d", f.store.handled, len(f.hist.entries))
	}
}

// An older message that arrives late (a retry) is not applied either, and
// reading still picks up its assignee.
func TestChanges_LateWebhookMessage(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	e1 := f.site.move(f.issue, "In Progress", personAccount, ChangeItem{Field: "assignee", To: "acct-dev", ToString: "Dev Two"})
	d1 := f.site.delivery(f.issue, e1)
	f.after(5 * time.Second)
	e2 := f.site.move(f.issue, "Ready for retest", personAccount)
	f.deliver(f.issue, e2)
	if err := f.s.HandleDelivery(context.Background(), f.tenant, f.intg, d1); err != nil {
		t.Fatal(err)
	}
	f.want(stClaimed, claimByOne)
	if late := f.hist.entries[1].Activity.Changes(); late["not_applied"] != "later_move" || late["tracker_user"] != personAccount {
		t.Fatalf("the late move reads %v", late)
	}
	f.round()
	f.want(stClaimed, claimByOne)
	if got := f.links.rows[0].External.AssigneeName; got != "Dev Two" {
		t.Fatalf("assignee = %q", got)
	}
}

func TestChanges_OutageThenAllInOrder(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.round()
	place := f.read.ReadFrom["SEC"]
	f.site.err = &httpsec.UpstreamStatusError{Provider: "jira", Status: 503}
	var last time.Duration
	for i := 0; i < 8; i++ {
		f.after(20 * time.Minute)
		if i == 1 {
			f.site.move(f.issue, "In Progress", personAccount)
		}
		if i == 6 {
			f.site.move(f.issue, "Ready for retest", personAccount)
		}
		f.read.Failures = i
		r := f.round()
		if r.Problem != ReadProblemUnreachable || !r.ReadFrom["SEC"].Equal(place) {
			t.Fatalf("outage round %d = %+v, place was %s", i, r, place)
		}
		if r.NextIn < last && last < time.Hour {
			t.Fatalf("round %d waits %s after %s: no back-off", i, r.NextIn, last)
		}
		last = r.NextIn
	}
	if last < 50*time.Minute || last > 75*time.Minute {
		t.Fatalf("back-off after 8 failures = %s, want about an hour", last)
	}
	f.site.err, f.read.Failures = nil, 0
	f.after(20 * time.Minute)
	f.round()
	f.want(stClaimed, startByOne+" "+claimByOne)
}

func TestChanges_WaitTimeIsHonoured(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.err = &RetryAfterError{After: 45 * time.Minute}
	r := f.round()
	if r.Problem != ReadProblemRateLimit || r.NextIn < 45*time.Minute || !r.Wait {
		t.Fatalf("round = %+v, want at least 45 minutes that nothing shortens", r)
	}
	if f.site.searches != 0 {
		t.Fatalf("%d searches after the refusal", f.site.searches)
	}
}

func TestChanges_ManyTicketsNoneMissed(t *testing.T) {
	f := newChangesFixture(t)
	size := readSearchSize
	readSearchSize = 500
	defer func() { readSearchSize = size }()
	const n = 560 // more than one search lists
	want := map[shared.ID]bool{}
	f.after(time.Minute)
	for i := 0; i < n; i++ {
		is := f.site.add(fmt.Sprint(20000+i), fmt.Sprintf("SEC-%d", 100+i))
		id := shared.NewID()
		f.link(is, id, ticketlink.SourcePlatform)
		want[id] = true
	}
	f.after(time.Minute)
	for i := 0; i < n; i++ {
		if i%40 == 0 {
			f.after(time.Second)
		}
		f.site.move(f.site.issues[fmt.Sprint(20000+i)], "Done", personAccount)
	}
	rounds := 0
	for ; rounds < 12; rounds++ {
		if r := f.round(); r.Problem != "" {
			t.Fatalf("round %d: %+v", rounds, r)
		}
		f.after(2 * time.Minute)
	}
	missed := 0
	for id := range want {
		if f.rules.status[id] != stClaimed {
			missed++
		}
	}
	if missed != 0 {
		t.Fatalf("%d of %d tickets missed", missed, n)
	}
}

// More changes at once than can be listed at all: the connection says so
// instead of looking as if it worked.
func TestChanges_TooManyAtOnceIsAProblem(t *testing.T) {
	size := readSearchSize
	readSearchSize = 10
	defer func() { readSearchSize = size }()
	f := newChangesFixture(t)
	f.after(time.Minute)
	for i := 0; i < 90; i++ {
		is := f.site.add(fmt.Sprint(20000+i), fmt.Sprintf("SEC-%d", 100+i))
		f.link(is, shared.NewID(), ticketlink.SourcePlatform)
		f.site.move(is, "Done", personAccount)
	}
	if r := f.round(); r.Read || r.Problem != ReadProblemApply {
		t.Fatalf("round = %+v, want a problem", r)
	}
}

// Load: a quiet round costs the same however many tickets are linked.
func TestChanges_QuietRoundIsThreeRequests(t *testing.T) {
	f := newChangesFixture(t)
	for i := 0; i < 1000; i++ {
		f.link(f.site.add(fmt.Sprint(20000+i), fmt.Sprintf("SEC-%d", 100+i)), shared.NewID(), ticketlink.SourcePlatform)
	}
	f.after(time.Hour)
	f.round()
	f.after(2 * time.Hour)
	f.round()
	f.site.requests = 0
	f.after(2 * time.Minute)
	if r := f.round(); f.site.requests != 3 || r.NextIn < ReadEvery/2 {
		t.Fatalf("a quiet round made %d requests and runs again in %s; want 3 and 2 minutes", f.site.requests, r.NextIn)
	}
	f.read.WebhookWorks = true
	if r := f.round(); r.NextIn < ReadEveryWithWebhook/2 {
		t.Fatalf("with a working webhook the next round is in %s, want 15 minutes", r.NextIn)
	}
	// 100 changed tickets: one page of the search and one request pair.
	for i := 0; i < 100; i++ {
		f.site.move(f.site.issues[fmt.Sprint(20000+i)], "Done", personAccount)
	}
	f.site.requests = 0
	f.after(time.Minute)
	f.round()
	if f.site.requests > 6 {
		t.Fatalf("100 changed tickets made %d requests, want at most 6", f.site.requests)
	}
}

func TestChanges_PersonWithTheConnectionsOwnToken(t *testing.T) {
	for name, how := range map[string]func(*changesFixture, HistoryEntry){
		"webhook": func(f *changesFixture, e HistoryEntry) { f.deliver(f.issue, e) },
		"reading": func(f *changesFixture, _ HistoryEntry) { f.round() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newChangesFixture(t)
			f.after(time.Minute)
			how(f, f.site.move(f.issue, "Done", botAccount))
			f.want(stClaimed, "SEC-7:fix_applied:"+botAccount)
		})
	}
}

// push sends the finding's status to the ticket the way the platform does.
func (f *changesFixture) push(st vulnerability.FindingStatus) error {
	f.t.Helper()
	fi := buildFinding(f.t, "https://jira.example.com/browse/SEC-7")
	for _, next := range []vulnerability.FindingStatus{stConfirmed, stInProgress, stClaimed} {
		if fi.Status() == st {
			break
		}
		if err := fi.TransitionStatus(next, "", nil); err != nil {
			f.t.Fatal(err)
		}
	}
	delete(f.rules.status, f.finding)
	f.finding = fi.ID() // the ticket's one finding
	f.rules.status[f.finding] = st
	f.s.findingRepo = &stubFindingRepo{finding: fi}
	f.links.rows[0].FindingID = &f.finding
	return f.s.SyncFindingStatus(context.Background(), f.tenant, fi.ID())
}

func TestChanges_OurOwnMoveIsNotApplied(t *testing.T) {
	for _, name := range []string{"webhook", "reading"} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s lost answer %v", name, lost), func(t *testing.T) {
				f := newChangesFixture(t)
				f.after(time.Minute)
				f.site.lose = lost
				if err := f.push(stInProgress); (err != nil) != lost {
					t.Fatalf("push: %v", err)
				}
				if f.issue.status != "In Progress" {
					t.Fatalf("the ticket was not moved: %s", f.issue.status)
				}
				// A person moved the finding on since: our own entry must
				// not take it back.
				f.rules.status[f.finding] = stClaimed
				if name == "webhook" {
					f.deliver(f.issue, f.issue.entries[0])
				}
				f.round()
				f.want(stClaimed, "")
			})
		}
	}
}

// A recorded move is used once: the same move made again by a person with
// the same account counts.
func TestChanges_ARecordedMoveIsUsedOnce(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	if err := f.push(stInProgress); err != nil {
		t.Fatal(err)
	}
	f.round()
	f.after(time.Minute)
	f.site.move(f.issue, "To Do", botAccount)
	f.after(time.Second)
	f.site.move(f.issue, "In Progress", botAccount)
	f.round()
	f.want(stInProgress, "SEC-7:confirmed:"+botAccount+" SEC-7:in_progress:"+botAccount)
}

// A refused transition leaves no record that could swallow a person's move.
func TestChanges_ARefusedMoveLeavesNoRecord(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.transitionErr = &PermanentError{Status: 400, Err: errors.New("no")}
	_ = f.push(stInProgress)
	f.site.transitionErr = nil
	f.rules.status[f.finding] = stConfirmed
	f.site.move(f.issue, "In Progress", botAccount)
	f.round()
	f.want(stInProgress, "SEC-7:in_progress:"+botAccount)
}

// pathSite adds the workflow calls of a mapping with a path.
type pathSite struct{ *fakeSite }

func (p pathSite) CreateIssueFields(context.Context, string, string, map[string]any, *IssueMarker) (*CreateIssueResult, error) {
	return nil, errors.New("not used")
}
func (p pathSite) CurrentStatus(_ context.Context, key string) (ticketmap.WorkflowStatus, error) {
	return siteStatuses[p.byKey(key).status], nil
}
func (p pathSite) AvailableTransitions(context.Context, string) ([]ticketmap.WorkflowTransition, error) {
	return threeSteps.Transitions, nil
}
func (p pathSite) Transition(ctx context.Context, key, id string, _ map[string]string, _ string) error {
	for _, tr := range threeSteps.Transitions {
		if tr.ID == id {
			for name, st := range siteStatuses {
				if st.ID == tr.To {
					return p.TransitionToStatus(ctx, key, name, "")
				}
			}
		}
	}
	return errors.New("unknown transition")
}
func (p pathSite) IssueTypeOf(context.Context, string) (string, error) { return "10001", nil }

var threeSteps = ticketmap.Workflow{ //nolint:gochecknoglobals // fixture
	Statuses: []ticketmap.WorkflowStatus{siteStatuses["To Do"], siteStatuses["In Progress"], siteStatuses["Ready for retest"], siteStatuses["Done"]},
	Transitions: []ticketmap.WorkflowTransition{
		{ID: "11", Name: "Start", From: []string{"1"}, To: "3"},
		{ID: "12", Name: "Review", From: []string{"3"}, To: "5"},
		{ID: "13", Name: "Close", From: []string{"5"}, To: "10"},
	},
}

func TestChanges_OurThreeStepPathChangesNothing(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	p := pathSite{f.site}
	in := OwnMove{TenantID: f.tenant, IntegrationID: f.intg, IssueKey: "SEC-7"}
	if err := f.s.runStatusPath(context.Background(), p, in, ticketmap.StatusTarget{StatusID: "10"}, threeSteps, ""); err != nil {
		t.Fatal(err)
	}
	if len(f.issue.entries) != 3 {
		t.Fatalf("steps = %d", len(f.issue.entries))
	}
	f.deliver(f.issue, f.issue.entries[1]) // one by webhook, the rest by reading
	f.round()
	f.want(stConfirmed, "")
	for _, m := range f.store.moves {
		if m.entry == "" || !m.confirmed {
			t.Fatalf("a step was not recorded and matched: %+v", m)
		}
	}
}

func TestChanges_PlatformAndPersonWithinAMinute(t *testing.T) {
	t.Run("the person last", func(t *testing.T) {
		f := newChangesFixture(t)
		f.after(time.Minute)
		if err := f.push(stInProgress); err != nil {
			t.Fatal(err)
		}
		f.after(20 * time.Second)
		f.site.move(f.issue, "Ready for retest", botAccount)
		f.round()
		f.want(stClaimed, "SEC-7:fix_applied:"+botAccount)
	})
	t.Run("ours last", func(t *testing.T) {
		f := newChangesFixture(t)
		f.after(time.Minute)
		f.site.move(f.issue, "Ready for retest", personAccount)
		f.after(20 * time.Second)
		if err := f.push(stInProgress); err != nil {
			t.Fatal(err)
		}
		f.round()
		f.want(stInProgress, "") // the ticket is In Progress, and so is the finding
		// The finding's history shows the person's move and why it does not count.
		if len(f.hist.entries) != 2 {
			t.Fatalf("timeline entries = %d, want both", len(f.hist.entries))
		}
		theirs, ours := f.hist.entries[0].Activity.Changes(), f.hist.entries[1].Activity.Changes()
		at := func(e HistoryEntry) string { return e.At.Format(time.RFC3339) }
		if theirs["tracker_user"] != personAccount || theirs["changed_at"] != at(f.issue.entries[0]) || theirs["not_applied"] != "later_move" ||
			theirs["later_own_move"] != true || theirs["later_status"] != "In Progress" || theirs["later_at"] != at(f.issue.entries[1]) {
			t.Fatalf("the person's move reads %v", theirs)
		}
		if ours["own_move"] != true || ours["not_applied"] != nil {
			t.Fatalf("our move reads %v", ours)
		}
	})
}

// Both directions on: a person moves the ticket, later the finding; both
// sides settle after one move each.
func TestChanges_NoPingPong(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Minute)
	f.site.move(f.issue, "In Progress", personAccount)
	f.round()
	f.want(stInProgress, startByOne)
	if err := f.push(stClaimed); err != nil { // the finding is marked fixed
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		f.after(2 * time.Minute)
		f.round()
	}
	f.want(stClaimed, startByOne)
	if len(f.site.transitions) != 1 || f.issue.status != "Done" || len(f.issue.entries) != 2 {
		t.Fatalf("transitions = %v, status %s, entries %d", f.site.transitions, f.issue.status, len(f.issue.entries))
	}
}

func TestChanges_SearchLag(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Hour)
	f.round()
	f.site.move(f.issue, "Done", personAccount)
	f.issue.visibleAt = f.site.now.Add(10 * time.Minute)
	for i := 0; i < 6; i++ {
		f.after(2 * time.Minute)
		f.round()
	}
	f.want(stClaimed, claimByOne)
}

// Our clock 40 minutes wrong, either way: nothing missed, nothing old applied.
func TestChanges_ClockDifference(t *testing.T) {
	for _, skew := range []time.Duration{40 * time.Minute, -40 * time.Minute} {
		t.Run(skew.String(), func(t *testing.T) {
			f := newChangesFixture(t)
			f.s.nowFn = func() time.Time { return time.Now().Add(skew) }
			f.read.StartedAt = f.read.StartedAt.Add(skew)
			f.links.rows[0].CreatedAt = f.links.rows[0].CreatedAt.Add(skew)
			f.links.rows[0].Source = ticketlink.SourcePerson
			f.after(5 * time.Second)
			f.site.move(f.issue, "Done", personAccount)
			f.round()
			f.want(stClaimed, claimByOne)
		})
	}
}

func TestChanges_OtherTicketsAreNotRead(t *testing.T) {
	f := newChangesFixture(t)
	other := f.site.add("10008", "SEC-8") // nobody's
	theirs := f.site.add("10009", "SEC-9")
	tenant2, finding2 := shared.NewID(), shared.NewID()
	l := f.link(theirs, finding2, ticketlink.SourcePerson)
	l.TenantID, l.IntegrationID = tenant2, shared.NewID()
	f.after(time.Minute)
	f.site.move(other, "Done", personAccount)
	f.site.move(theirs, "Done", personAccount)
	f.round()
	if slices.Contains(f.site.asked, "10008") || slices.Contains(f.site.asked, "10009") || len(f.hist.entries) != 0 || len(f.rules.log) != 0 || len(f.store.handled) != 0 {
		t.Fatalf("asked %v, timeline %d, moves %q, handled %v", f.site.asked, len(f.hist.entries), f.rules.moves(), f.store.handled)
	}
	if f.site.searches == 0 {
		t.Fatal("nothing was searched")
	}
}

// Two organizations on one site and project, each with its own ticket and
// both with SEC-7: each follows its own links only.
func TestChanges_TwoOrganizationsOneProject(t *testing.T) {
	f := newChangesFixture(t)
	tenant2, intg2, finding2 := shared.NewID(), shared.NewID(), shared.NewID()
	mine := f.site.add("10010", "SEC-10")
	l := f.link(mine, finding2, ticketlink.SourcePlatform)
	l.TenantID, l.IntegrationID = tenant2, intg2
	f.after(time.Minute)
	f.site.move(f.issue, "Done", personAccount)
	f.site.move(mine, "In Progress", personAccount)
	f.round()
	f.want(stClaimed, claimByOne)
	if f.rules.status[finding2] != stConfirmed {
		t.Fatal("the other organization's finding moved")
	}
	f.site.intg = intg2 // the other organization's connection
	f.s.ReadChanges(context.Background(), ChangeRead{TenantID: tenant2, IntegrationID: intg2, StartedAt: f.read.StartedAt})
	if f.rules.status[finding2] != stInProgress || f.rules.status[f.finding] != stClaimed {
		t.Fatalf("statuses = %v", f.rules.status)
	}
}

func TestChanges_OneProjectCannotBeSeen(t *testing.T) {
	f := newChangesFixture(t)
	m := DefaultMappingConfig()
	m.SiteURL, m.DefaultProjectKey = "https://jira.example.com", "SEC"
	m.Routing = []RoutingRule{{ProjectKey: "PAY"}}
	f.s.SetMappingResolver(fixedMapping(m))
	pay := f.site.add("10020", "PAY-1")
	payFinding := shared.NewID()
	f.link(pay, payFinding, ticketlink.SourcePlatform)
	f.site.refuse["PAY"] = true
	f.after(time.Minute)
	f.site.move(pay, "Done", personAccount)
	f.site.move(f.issue, "Done", personAccount)
	r := f.round()
	f.want(stClaimed, claimByOne)
	if !r.Read || r.Problem != ReadProblemProject || r.ProblemProject != "PAY" {
		t.Fatalf("round = %+v", r)
	}
	for i := 0; i < 90; i++ { // three hours
		f.after(2 * time.Minute)
		f.round()
	}
	f.site.refuse["PAY"] = false
	if r := f.round(); r.Problem != "" || f.rules.status[payFinding] != stClaimed {
		t.Fatalf("the refused project's change was lost: %+v %v", r, f.rules.status[payFinding])
	}
}

// refusingResolver cannot build a client.
type refusingResolver struct{ err error }

func (r refusingResolver) Resolve(context.Context, shared.ID) (Client, error) { return nil, r.err }
func (r refusingResolver) ResolveByID(context.Context, shared.ID, shared.ID) (Client, error) {
	return nil, r.err
}

func TestChanges_ProblemsAreNamed(t *testing.T) {
	up := func(st int) error { return &httpsec.UpstreamStatusError{Provider: "jira", Status: st} }
	for name, c := range map[string]struct {
		login, err error
		want       string
	}{
		"login":       {login: up(401), want: ReadProblemLogin},
		"right":       {err: up(403), want: ReadProblemNoAccess},
		"address":     {err: up(410), want: ReadProblemUnsupported},
		"server":      {err: up(502), want: ReadProblemUnreachable},
		"no answer":   {err: errors.New("dial tcp: timeout"), want: ReadProblemUnreachable},
		"rate":        {login: &RetryAfterError{After: time.Minute}, want: ReadProblemRateLimit},
		"login wraps": {login: &PermanentError{Status: 401, Err: up(401)}, want: ReadProblemLogin},
	} {
		t.Run(name, func(t *testing.T) {
			f := newChangesFixture(t)
			f.site.login, f.site.err = c.login, c.err
			if r := f.round(); r.Problem != c.want {
				t.Fatalf("problem = %q, want %q", r.Problem, c.want)
			}
		})
	}
	t.Run("not connected", func(t *testing.T) {
		f := newChangesFixture(t)
		f.site.intg = shared.NewID()
		if r := f.round(); r.Problem != ReadProblemConnection {
			t.Fatalf("problem = %q", r.Problem)
		}
	})
	// Nothing was read: these never say that a change could not be stored.
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"no token":         {integration.ErrNoCredentials, ReadProblemNoToken},
		"unreadable token": {fmt.Errorf("resolve: %w", integration.ErrCredentialsUnreadable), ReadProblemNoToken},
		"unknown host":     {errors.New("invalid Jira URL: lookup jira.example.com: no such host"), ReadProblemConnection},
	} {
		t.Run(name, func(t *testing.T) {
			f := newChangesFixture(t)
			f.s.jiraClient, f.s.clientResolver = nil, refusingResolver{err: c.err}
			if r := f.round(); r.Read || r.Problem != c.want {
				t.Fatalf("read %v, problem = %q, want %q", r.Read, r.Problem, c.want)
			}
		})
	}
	t.Run("no project", func(t *testing.T) {
		f := newChangesFixture(t)
		f.s.SetMappingResolver(fixedMapping(DefaultMappingConfig()))
		if r := f.round(); r.Problem != ReadProblemNoProject {
			t.Fatalf("problem = %q", r.Problem)
		}
	})
}

// One finding that cannot be stored holds the place, not the other tickets.
func TestChanges_AFailureKeepsThePlaceAndTheOthersGoOn(t *testing.T) {
	f := newChangesFixture(t)
	f.after(time.Hour)
	f.round()
	place := f.read.ReadFrom["SEC"]
	f.site.move(f.issue, "Done", personAccount)
	f.rules.fail = errors.New("database down")
	f.after(2 * time.Minute)
	if r := f.round(); r.Problem != ReadProblemApply || !r.ReadFrom["SEC"].Equal(place) {
		t.Fatalf("round = %+v, place was %s", r, place)
	}
	f.rules.fail = nil
	f.after(2 * time.Minute)
	f.round()
	f.want(stClaimed, claimByOne)
}

func TestChanges_OldChangesAreNotTakenOver(t *testing.T) {
	t.Run("before the switch", func(t *testing.T) {
		f := newChangesFixture(t)
		f.site.move(f.issue, "Done", personAccount)
		f.after(10 * time.Minute)
		f.read.StartedAt = time.Now()
		f.round()
		f.after(time.Minute)
		f.site.entry(f.issue, personAccount, ChangeItem{Field: "assignee", To: "x", ToString: "X"})
		f.round()
		f.want(stConfirmed, "")
	})
	t.Run("before a person linked it", func(t *testing.T) {
		f := newChangesFixture(t)
		old := f.site.add("10030", "SEC-30")
		f.after(time.Minute)
		f.site.move(old, "Done", personAccount)
		f.after(time.Minute)
		late := shared.NewID()
		f.link(old, late, ticketlink.SourcePerson)
		f.after(time.Second)
		f.site.entry(old, personAccount, ChangeItem{Field: "assignee", To: "x", ToString: "X"})
		f.round()
		if f.rules.status[late] != stConfirmed {
			t.Fatalf("a move made before the link was applied: %s", f.rules.status[late])
		}
	})
}

func TestChanges_SwitchOff(t *testing.T) {
	f := newChangesFixture(t)
	f.store.off[ck(f.tenant, f.intg)] = true
	f.after(time.Minute)
	e := f.site.move(f.issue, "Done", personAccount, ChangeItem{Field: "assignee", To: "x", ToString: "X"})
	f.deliver(f.issue, e)
	f.want(stConfirmed, "")
	if len(f.hist.entries) != 0 || f.links.rows[0].External.AssigneeName != "" {
		t.Fatal("something of an ignored message was stored")
	}
	if f.store.ignored[ck(f.tenant, f.intg)] != 1 || f.store.messages[ck(f.tenant, f.intg)] != 0 {
		t.Fatal("the ignored message's time was not remembered")
	}
	// Turned off while a round runs: the round applies nothing more.
	f.round()
	f.want(stConfirmed, "")
}

func TestChanges_Comments(t *testing.T) {
	body, _ := json.Marshal("Fixed on prod")
	setup := func(t *testing.T, on bool) *changesFixture {
		f := newChangesFixture(t)
		f.s.SetProfileSource(&commentsProfiles{on: on})
		f.after(time.Minute)
		at := f.site.now.Format("2006-01-02T15:04:05.000-0700")
		f.issue.comments = []WebhookComment{
			{ID: "71", Author: WebhookUser{DisplayName: "Dev One"}, Body: body, Created: at, Updated: at},
			{ID: "72", Body: body, Created: at, Updated: at, Visibility: &WebhookCommentVisibility{Type: "role", Value: "Admins"}},
			{ID: "60", Body: body, Created: "2026-01-02T15:04:05.000+0000", Updated: "2026-01-02T15:04:05.000+0000"},
		}
		f.issue.updated = f.site.now
		return f
	}
	t.Run("on", func(t *testing.T) {
		f := setup(t, true)
		for i := 0; i < 4; i++ {
			f.after(2 * time.Minute)
			f.round()
		}
		if len(f.hist.entries) != 1 || f.hist.entries[0].ExternalID != "c:71" {
			t.Fatalf("copied = %+v, want the one new public comment once", f.hist.entries)
		}
		if len(f.site.comRead) != 1 {
			t.Fatalf("comments read %d times for one change", len(f.site.comRead))
		}
	})
	t.Run("off", func(t *testing.T) {
		f := setup(t, false)
		f.after(2 * time.Minute)
		f.round()
		if len(f.site.comRead) != 0 || len(f.hist.entries) != 0 {
			t.Fatal("comments were read although the import is off")
		}
	})
}

// The status a mapping sees is the one of the entry, with its own category
// and the resolution of that moment, not the ticket's present state.
func TestChanges_EntryAsItWas(t *testing.T) {
	f := newChangesFixture(t)
	p := &commentsProfiles{}
	p.inbound = &ticketmap.StatusMap{Inbound: []ticketmap.InboundRule{
		{Category: "done", Resolution: "Won't Do", Intent: ticketmap.IntentRequestAccept},
		{Category: "done", Intent: ticketmap.IntentFixClaim},
		{Category: "indeterminate", Intent: ticketmap.IntentInProgress},
	}}
	f.s.SetProfileSource(p)
	f.after(time.Minute)
	f.site.move(f.issue, "Done", personAccount, ChangeItem{Field: "resolution", ToString: "Fixed"})
	f.after(time.Second)
	f.site.move(f.issue, "In Progress", personAccount, ChangeItem{Field: "resolution", FromString: "Fixed"})
	f.round()
	f.want(stInProgress, claimByOne+" "+startByOne)
}

// A message cannot say of itself that it does not count.
func TestChanges_OutcomeIsNotReadFromAMessage(t *testing.T) {
	var p WebhookPayload
	if err := json.Unmarshal([]byte(`{"Outcome":{"Own":true},"outcome":{"own":true}}`), &p); err != nil || p.Outcome != nil {
		t.Fatalf("outcome = %+v %v", p.Outcome, err)
	}
}

// Jira's example message has a number as the history id.
func TestChangelog_NumericID(t *testing.T) {
	var p WebhookPayload
	if err := json.Unmarshal([]byte(`{"changelog":{"id":10124,"items":[{"field":"status","toString":"Done"}]}}`), &p); err != nil || p.Changelog.ID != "10124" {
		t.Fatalf("numeric id: %v %+v", err, p.Changelog)
	}
	if err := json.Unmarshal([]byte(`{"changelog":{"id":"10124","items":[]}}`), &p); err != nil || p.Changelog.ID != "10124" {
		t.Fatalf("text id: %v %+v", err, p.Changelog)
	}
}

// 100 connections do not ask at the same second, also when they all ended a
// round together, and each settles on exactly its interval.
func TestChanges_ConnectionsAreSpread(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	perSecond := map[int64]int{}
	for i := 0; i < 100; i++ {
		id := shared.NewID()
		wait := nextTurn(id, now, ReadEvery)
		if wait < ReadEvery/2 || wait >= ReadEvery*3/2 {
			t.Fatalf("wait %s", wait)
		}
		if again := nextTurn(id, now.Add(wait), ReadEvery); again != ReadEvery {
			t.Fatalf("the turn after is in %s, want %s", again, ReadEvery)
		}
		perSecond[int64(wait/time.Second)]++
	}
	for s, n := range perSecond {
		if n > 8 {
			t.Fatalf("%d of 100 connections start in second %d", n, s)
		}
	}
	if len(perSecond) < 40 {
		t.Fatalf("100 connections use only %d different seconds", len(perSecond))
	}
}

func TestDescribeChanges(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	on := ReadState{FollowsTicket: true, HasLinks: true, StartedAt: now.Add(-time.Hour), LastSuccessAt: ago(time.Minute)}
	with := func(f func(*ReadState)) ReadState { s := on; f(&s); return s }
	for name, c := range map[string]struct {
		in   ReadState
		want string
	}{
		"off":               {with(func(s *ReadState) { s.FollowsTicket = false }), "off   0"},
		"connection off":    {with(func(s *ReadState) { s.Disabled = true }), "paused   0"},
		"no ticket yet":     {with(func(s *ReadState) { s.HasLinks = false; s.LastSuccessAt = nil }), "waiting reading  120"},
		"reading":           {on, "on reading  120"},
		"webhook":           {with(func(s *ReadState) { s.WebhookWorks = true }), "on webhook  900"},
		"just turned on":    {with(func(s *ReadState) { s.LastSuccessAt = nil; s.StartedAt = now.Add(-time.Minute) }), "starting reading  120"},
		"never read":        {with(func(s *ReadState) { s.LastSuccessAt = nil }), "problem reading late 120"},
		"stopped":           {with(func(s *ReadState) { s.LastSuccessAt = ago(time.Hour) }), "problem reading late 120"},
		"login":             {with(func(s *ReadState) { s.Problem, s.Failures = ReadProblemLogin, 1 }), "problem reading login_refused 120"},
		"one hiccup":        {with(func(s *ReadState) { s.Problem, s.Failures = ReadProblemUnreachable, 1 }), "on reading  120"},
		"down":              {with(func(s *ReadState) { s.Problem, s.Failures = ReadProblemUnreachable, 2 }), "problem reading unreachable 120"},
		"webhook, no login": {with(func(s *ReadState) { s.WebhookWorks, s.Problem, s.Failures = true, ReadProblemLogin, 3 }), "problem webhook login_refused 900"},
	} {
		got := DescribeChanges(c.in, now)
		if s := strings.Join([]string{got.State, got.Via, got.Problem, fmt.Sprint(got.ReadEverySeconds)}, " "); s != c.want {
			t.Errorf("%s: %q, want %q", name, s, c.want)
		}
	}
}
