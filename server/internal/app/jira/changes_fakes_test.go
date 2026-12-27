package jira

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// memChanges is an in-memory ChangeStore with the rules of the tables.
type memChanges struct {
	mu       sync.Mutex
	locks    map[string]*sync.Mutex
	off      map[string]bool
	ignored  map[string]int
	messages map[string]int
	handled  map[string][]HandledChange
	moves    []*memMove
	own      map[string]string
	said     []*memComment
	links    *memLinks
	now      func() time.Time
	// failMark makes the n-th MarkHandled of a history entry fail (a stop
	// in the middle).
	failMark int
	marks    int
}

type memMove struct {
	id        shared.ID
	m         OwnMove
	at        time.Time
	confirmed bool
	entry     string
}

// memComment is a comment of ours; id is "" until the tracker's is known.
type memComment struct {
	rec shared.ID
	c   OwnComment
	id  string
}

func (m *memChanges) RecordComment(_ context.Context, c OwnComment) (shared.ID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := shared.NewID()
	m.said = append(m.said, &memComment{rec: rec, c: c})
	return rec, nil
}

func (m *memChanges) ConfirmComment(_ context.Context, _, rec shared.ID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.said {
		if x.rec == rec {
			x.id = id
		}
	}
	return nil
}

func (m *memChanges) DropComment(_ context.Context, _, rec shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.said = slices.DeleteFunc(m.said, func(x *memComment) bool { return x.rec == rec && x.id == "" })
	return nil
}

func (m *memChanges) MatchComment(_ context.Context, c OwnComment, id string, byText bool) (CommentMatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.said {
		if x.id == id && x.c.TenantID == c.TenantID && x.c.IntegrationID == c.IntegrationID {
			return CommentMatch{Own: true, SameText: x.c.TextHash == c.TextHash}, nil
		}
	}
	for _, x := range m.said {
		if byText && x.id == "" && x.c == c {
			x.id = id
			return CommentMatch{Own: true, SameText: true}, nil
		}
	}
	return CommentMatch{}, nil
}

func newMemChanges(links *memLinks) *memChanges {
	return &memChanges{locks: map[string]*sync.Mutex{}, off: map[string]bool{}, ignored: map[string]int{}, messages: map[string]int{},
		handled: map[string][]HandledChange{}, own: map[string]string{}, links: links, now: time.Now}
}

func ck(parts ...any) string { return fmt.Sprintln(parts...) }

func (m *memChanges) FollowsTicket(_ context.Context, t, i shared.ID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.off[ck(t, i)], nil
}

func (m *memChanges) RecordMessage(_ context.Context, t, i shared.ID, applied bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if applied {
		m.messages[ck(t, i)]++
	} else {
		m.ignored[ck(t, i)]++
	}
	return nil
}

func (m *memChanges) LockIssue(_ context.Context, t, i shared.ID, issue string) (func(), error) {
	m.mu.Lock()
	l := m.locks[ck(t, i, issue)]
	if l == nil {
		l = &sync.Mutex{}
		m.locks[ck(t, i, issue)] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock, nil
}

func (m *memChanges) Handled(_ context.Context, t, i shared.ID, issue string) ([]HandledChange, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]HandledChange(nil), m.handled[ck(t, i, issue)]...), nil
}

func (m *memChanges) MarkHandled(_ context.Context, t, i shared.ID, issue string, changes ...HandledChange) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range changes {
		if c.isEntry() {
			if m.marks++; m.marks == m.failMark {
				return fmt.Errorf("stopped")
			}
		}
		m.handled[ck(t, i, issue)] = append(m.handled[ck(t, i, issue)], c)
	}
	return nil
}

func (m *memChanges) RecordMove(_ context.Context, mv OwnMove) (shared.ID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := shared.NewID()
	m.moves = append(m.moves, &memMove{id: id, m: mv, at: m.now()})
	return id, nil
}

func (m *memChanges) ConfirmMove(_ context.Context, _, id shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.moves {
		if x.id == id {
			x.confirmed = true
		}
	}
	return nil
}

func (m *memChanges) DropMove(_ context.Context, _, id shared.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.moves[:0]
	for _, x := range m.moves {
		if x.id != id {
			kept = append(kept, x)
		}
	}
	m.moves = kept
	return nil
}

func sameStatus(a, b ticketmap.WorkflowStatus) bool {
	if a.ID != "" && b.ID != "" {
		return a.ID == b.ID
	}
	return strings.EqualFold(a.Name, b.Name)
}

func (m *memChanges) MatchMove(_ context.Context, mv OwnMove, entry string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.moves {
		if x.entry == entry && x.m.IntegrationID == mv.IntegrationID {
			return true, nil
		}
	}
	for _, x := range m.moves {
		known := x.m.From.ID != "" || x.m.From.Name != ""
		if x.entry != "" || x.m.TenantID != mv.TenantID || x.m.IntegrationID != mv.IntegrationID || x.m.IssueKey != mv.IssueKey ||
			!sameStatus(x.m.To, mv.To) || (known && !sameStatus(x.m.From, mv.From)) {
			continue
		}
		if age := m.now().Sub(x.at); age > OwnMoveOpenFor && (!x.confirmed || age > OwnMoveKeptFor) {
			continue
		}
		x.entry = entry
		return true, nil
	}
	return false, nil
}

func (m *memChanges) WasOwnMove(_ context.Context, _, i shared.ID, entry string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.moves {
		if x.entry == entry && x.m.IntegrationID == i {
			return true, nil
		}
	}
	return false, nil
}

func (m *memChanges) OwnAccount(_ context.Context, t, i shared.ID) (string, error) {
	return m.own[ck(t, i)], nil
}

func (m *memChanges) LinkedIssues(_ context.Context, t, i shared.ID, _ string, issues []ChangedIssue) ([]LinkedIssue, error) {
	links := map[string]*ticketlink.Link{}
	for _, l := range m.links.rows {
		if l.TenantID == t && l.IntegrationID == i && l.State == ticketlink.StateActive {
			links[l.ExternalID] = l
		}
	}
	var out []LinkedIssue
	for _, is := range issues {
		if l := links[is.ID]; l != nil {
			out = append(out, LinkedIssue{ID: is.ID, Key: is.Key, LinkedAt: l.CreatedAt, ByPlatform: l.Source == ticketlink.SourcePlatform})
		}
	}
	return out, nil
}

func (m *memChanges) State(context.Context, shared.ID, shared.ID) (*ReadState, error) {
	return &ReadState{}, nil
}
func (m *memChanges) ClaimDue(context.Context, int, time.Duration) ([]ChangeRead, error) {
	return nil, nil
}
func (m *memChanges) FinishRead(context.Context, ChangeRead, ReadResult) error { return nil }
func (m *memChanges) Purge(context.Context) (int64, error)                     { return 0, nil }

// statusesOf is the fake site's workflow: name -> id and category.
var siteStatuses = map[string]ticketmap.WorkflowStatus{ //nolint:gochecknoglobals // fixture
	"To Do":            {ID: "1", Name: "To Do", Category: "new"},
	"In Progress":      {ID: "3", Name: "In Progress", Category: "indeterminate"},
	"Ready for retest": {ID: "5", Name: "Ready for retest", Category: "indeterminate"},
	"Done":             {ID: "10", Name: "Done", Category: "done"},
}

type fakeIssue struct {
	id, key    string
	status     string
	resolution string
	updated    time.Time
	// visibleAt is when the search shows the last change (it lags).
	visibleAt time.Time
	entries   []HistoryEntry
	comments  []WebhookComment
}

// fakeSite is one Jira site: tickets with a history, a clock of its own, a
// search that may lag, and a count of the requests it got.
type fakeSite struct {
	recordingClient
	intg     shared.ID
	account  string
	now      time.Time
	issues   map[string]*fakeIssue
	seq      int
	requests int
	searches int
	asked    []string // tickets whose details were read
	comRead  []string
	// refuse makes a project unknown; err fails everything after login.
	refuse map[string]bool
	login  error
	err    error
	// onTransition runs after a move is stored (a delivery that overtakes
	// our own bookkeeping); lose drops the answer.
	lose bool
}

const (
	botAccount    = "acct-connection"
	personAccount = "acct-person"
)

func newSite(intg shared.ID) *fakeSite {
	return &fakeSite{intg: intg, account: botAccount, now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), issues: map[string]*fakeIssue{}, refuse: map[string]bool{}}
}

func (c *fakeSite) add(id, key string) *fakeIssue {
	is := &fakeIssue{id: id, key: key, status: "To Do", updated: c.now, visibleAt: c.now}
	c.issues[id] = is
	return is
}

func (c *fakeSite) entry(is *fakeIssue, author string, items ...ChangeItem) HistoryEntry {
	c.seq++
	e := HistoryEntry{ID: strconv.Itoa(5000 + c.seq), At: c.now, Author: WebhookUser{AccountID: author, DisplayName: author}, Items: items}
	is.entries = append(is.entries, e)
	is.updated, is.visibleAt = c.now, c.now
	return e
}

func statusItem(from, to string) ChangeItem {
	return ChangeItem{Field: issueFieldStatus, From: siteStatuses[from].ID, FromString: from, To: siteStatuses[to].ID, ToString: to}
}

func (c *fakeSite) move(is *fakeIssue, to, author string, more ...ChangeItem) HistoryEntry {
	it := append([]ChangeItem{statusItem(is.status, to)}, more...)
	is.status = to
	return c.entry(is, author, it...)
}

// delivery is the webhook message Jira sends for an entry.
func (c *fakeSite) delivery(is *fakeIssue, e HistoryEntry) WebhookPayload {
	st := siteStatuses[is.status]
	return WebhookPayload{WebhookEvent: "jira:issue_updated", Timestamp: e.At.Add(120 * time.Millisecond).UnixMilli(), User: e.Author,
		Issue: WebhookIssue{ID: is.id, Key: is.key, Fields: map[string]any{
			issueFieldStatus: statusField(st)}},
		Changelog: &Changelog{ID: e.ID, Items: e.Items}}
}

func (c *fakeSite) IntegrationID() shared.ID { return c.intg }
func (c *fakeSite) SiteURL() string          { return "https://jira.example.com" }
func (c *fakeSite) IssueIdentity(context.Context, string) (string, string, error) {
	return "", "", ErrIssueNotVisible
}

func (c *fakeSite) byKey(key string) *fakeIssue {
	for _, is := range c.issues {
		if is.key == key {
			return is
		}
	}
	return nil
}

func (c *fakeSite) GetIssueStatus(_ context.Context, key string) (string, error) {
	return c.byKey(key).status, nil
}

func (c *fakeSite) TransitionToStatus(_ context.Context, key, target, _ string) error {
	if c.transitionErr != nil {
		return c.transitionErr
	}
	c.move(c.byKey(key), target, c.account)
	c.transitions = append(c.transitions, target)
	if c.lose {
		return fmt.Errorf("connection reset")
	}
	return nil
}

func (c *fakeSite) OwnAccount(context.Context) (string, error) {
	c.requests++
	return c.account, c.login
}

func (c *fakeSite) ServerTime(context.Context) (time.Time, error) {
	c.requests++
	return c.now, c.err
}

func (c *fakeSite) ChangedIssues(_ context.Context, projects []string, minutes, max int) ([]ChangedIssue, error) {
	c.requests++
	c.searches++
	if c.err != nil {
		return nil, c.err
	}
	want := map[string]bool{}
	for _, p := range projects {
		if c.refuse[p] {
			return nil, &httpsec.UpstreamStatusError{Provider: "jira", Status: 400}
		}
		want[p] = true
	}
	from := c.now.Add(-time.Duration(minutes) * time.Minute)
	var out []ChangedIssue
	for _, is := range c.issues {
		if want[ticketlink.ProjectOf(is.key)] && !is.updated.Before(from) && !is.visibleAt.After(c.now) {
			out = append(out, ChangedIssue{ID: is.id, Key: is.key, Updated: is.updated})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Updated.Equal(out[j].Updated) {
			return out[i].ID < out[j].ID
		}
		return out[i].Updated.Before(out[j].Updated)
	})
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

func (c *fakeSite) IssueHistories(_ context.Context, ids []string) ([]IssueHistory, error) {
	c.requests += 2
	c.asked = append(c.asked, ids...)
	var out []IssueHistory
	for _, id := range ids {
		is := c.issues[id]
		out = append(out, IssueHistory{ID: is.id, Key: is.key, TypeID: "10001", Status: siteStatuses[is.status], Resolution: is.resolution,
			Entries: append([]HistoryEntry(nil), is.entries...)})
	}
	return out, nil
}

func (c *fakeSite) StatusCategories(context.Context) (map[string]string, error) {
	c.requests++
	out := map[string]string{}
	for _, s := range siteStatuses {
		out[s.ID] = s.Category
	}
	return out, nil
}

func (c *fakeSite) IssueComments(_ context.Context, id string, _ int) ([]WebhookComment, error) {
	c.requests++
	c.comRead = append(c.comRead, id)
	return c.issues[id].comments, nil
}

// findingRules stands for the finding service: it keeps the statuses and
// refuses what a ticket may not do, as finding.ApplyTicketStatus does.
type findingRules struct {
	mu     sync.Mutex
	status map[shared.ID]vulnerability.FindingStatus
	log    []string
	fail   error
}

func (a *findingRules) ApplyTicketStatus(_ context.Context, _ shared.ID, ids []shared.ID, target vulnerability.FindingStatus, _, ref, who string) ([]shared.ID, []InboundRefusal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return nil, nil, a.fail
	}
	var done []shared.ID
	var no []InboundRefusal
	for _, id := range ids {
		switch st := a.status[id]; {
		case st == target:
		case st.IsClosed():
			no = append(no, InboundRefusal{FindingID: id.String(), Reason: "closed"})
		default:
			a.status[id] = target
			a.log = append(a.log, ref+":"+string(target)+":"+who)
			done = append(done, id)
		}
	}
	return done, no, nil
}

func (a *findingRules) RequestTicketDisposition(context.Context, shared.ID, []shared.ID, vulnerability.FindingStatus, string, string, string) ([]shared.ID, []shared.ID, []InboundRefusal, error) {
	return nil, nil, nil, nil
}

func (a *findingRules) moves() string { return strings.Join(a.log, " ") }

// noWorkItems: no finding names a ticket by address only.
type noWorkItems struct{}

func (noWorkItems) ListIDsByWorkItemURI(context.Context, shared.ID, string, int) ([]shared.ID, error) {
	return nil, nil
}

// changesFixture is one connection of one organization on a fake site with
// one ticket, SEC-7, linked to one finding.
type changesFixture struct {
	t       *testing.T
	s       *SyncService
	site    *fakeSite
	store   *memChanges
	links   *memLinks
	rules   *findingRules
	hist    *memHistory
	tenant  shared.ID
	intg    shared.ID
	finding shared.ID
	issue   *fakeIssue
	read    ChangeRead
	// skew is how far our clock is from Jira's.
	last ReadResult
}

func newChangesFixture(t *testing.T) *changesFixture {
	t.Helper()
	f := &changesFixture{t: t, links: &memLinks{}, hist: &memHistory{}, tenant: shared.NewID(), intg: shared.NewID(), finding: shared.NewID(),
		rules: &findingRules{status: map[shared.ID]vulnerability.FindingStatus{}}}
	f.site = newSite(f.intg)
	f.store = newMemChanges(f.links)
	f.store.now = func() time.Time { return f.site.now }
	f.store.own[ck(f.tenant, f.intg)] = botAccount
	f.issue = f.site.add("10007", "SEC-7")
	f.link(f.issue, f.finding, ticketlink.SourcePlatform)
	f.s = f.service()
	// The switch was turned on when the ticket was made, by our clock.
	f.read = ChangeRead{TenantID: f.tenant, IntegrationID: f.intg, StartedAt: time.Now()}
	f.s.nowFn = time.Now
	return f
}

// service builds another replica over the same store and site.
func (f *changesFixture) service() *SyncService {
	s := newSync(&stubFindingRepo{}, f.site)
	s.SetLinkStore(f.links)
	s.SetTrackerHistoryStore(f.hist)
	s.SetInboundApplier(f.rules)
	s.SetWorkItemFindingLister(noWorkItems{})
	s.SetChangeStore(f.store)
	m := DefaultMappingConfig()
	m.SiteURL, m.DefaultProjectKey = "https://jira.example.com", "SEC"
	m.StatusInbound["ready for retest"] = vulnerability.FindingStatusFixApplied
	m.Switches.TicketFollowsFinding, m.Switches.TicketFollowsUnmapped, m.Switches.CheckResultComments = true, true, true
	s.SetMappingResolver(fixedMapping(m))
	return s
}

func (f *changesFixture) link(is *fakeIssue, finding shared.ID, source string) *ticketlink.Link {
	f.t.Helper()
	l, err := ticketlink.New(f.tenant, f.intg, ticketlink.ForFinding(finding), is.key, is.id, "https://jira.example.com",
		"https://jira.example.com/browse/"+is.key, ticketlink.RoleOwn, source, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	l.CreatedAt = time.Now()
	f.links.rows = append(f.links.rows, l)
	if _, ok := f.rules.status[finding]; !ok {
		f.rules.status[finding] = vulnerability.FindingStatusConfirmed
	}
	return l
}

// after moves both clocks: Jira's and, through the start times, ours.
func (f *changesFixture) after(d time.Duration) {
	f.site.now = f.site.now.Add(d)
	f.read.StartedAt = f.read.StartedAt.Add(-d)
	for _, l := range f.links.rows {
		l.CreatedAt = l.CreatedAt.Add(-d)
	}
}

func (f *changesFixture) round() ReadResult {
	f.t.Helper()
	f.last = f.s.ReadChanges(context.Background(), f.read)
	f.read.ReadFrom = f.last.ReadFrom
	return f.last
}

func (f *changesFixture) deliver(is *fakeIssue, e HistoryEntry) {
	f.t.Helper()
	if err := f.s.HandleDelivery(context.Background(), f.tenant, f.intg, f.site.delivery(is, e)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *changesFixture) want(status vulnerability.FindingStatus, moves string) {
	f.t.Helper()
	if got := f.rules.status[f.finding]; got != status || f.rules.moves() != moves {
		f.t.Fatalf("finding = %s, moves = %q; want %s, %q", got, f.rules.moves(), status, moves)
	}
}
