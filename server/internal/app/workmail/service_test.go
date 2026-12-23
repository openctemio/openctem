package workmail

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var t0 = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

// fakeStore keeps the queue in memory; the limits themselves are the
// database's and are tested there.
type fakeStore struct {
	queued   []Event
	entries  []Entry
	taken    bool
	dueRuns  int
	released int
	returned []shared.ID
	to       Recipient
	toErr    error
	leaveOut map[shared.ID]bool
	leaveErr error
	pruned   []time.Time
	// waiting are the organizations with people due, each a person per name.
	waiting map[shared.ID][]shared.ID
	asked   [][]shared.ID
}

func (f *fakeStore) Enqueue(_ context.Context, ev Event) error {
	f.queued = append(f.queued, ev)
	return nil
}
func (f *fakeStore) Waiting(context.Context, time.Time) ([]shared.ID, error) {
	if f.waiting == nil {
		return []shared.ID{org}, nil
	}
	return slices.Collect(maps.Keys(f.waiting)), nil
}
func (f *fakeStore) Due(_ context.Context, _ time.Time, orgs []shared.ID, limit int) (out []Person, _ error) {
	f.asked = append(f.asked, slices.Clone(orgs))
	if f.waiting == nil {
		return []Person{{TenantID: org, UserID: lan}}, nil
	}
	// org is the oldest.
	for _, id := range append([]shared.ID{org}, slices.DeleteFunc(slices.Clone(orgs), func(id shared.ID) bool { return id == org })...) {
		if slices.Contains(orgs, id) {
			for _, u := range f.waiting[id] {
				out = append(out, Person{TenantID: id, UserID: u})
			}
		}
	}
	return out[:min(limit, len(out))], nil
}
func (f *fakeStore) Take(_ context.Context, p Person, _ time.Time) (shared.ID, []Entry, bool, error) {
	if f.waiting != nil {
		f.waiting[p.TenantID] = slices.DeleteFunc(f.waiting[p.TenantID], func(id shared.ID) bool { return id == p.UserID })
		return shared.NewID(), f.entries, true, nil
	}
	if f.taken {
		return shared.ID{}, nil, false, nil
	}
	f.taken = true
	return shared.NewID(), f.entries, true, nil
}
func (f *fakeStore) Release(ctx context.Context, _ Person, _ shared.ID) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.released++
	return nil
}
func (f *fakeStore) Return(ctx context.Context, _ Person, _ shared.ID, ids []shared.ID, _ int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.returned = append(f.returned, ids...)
	return nil
}
func (f *fakeStore) Recipient(context.Context, Person) (Recipient, error) { return f.to, f.toErr }
func (f *fakeStore) LeaveOut(context.Context, Person, []Entry) (map[shared.ID]bool, error) {
	return f.leaveOut, f.leaveErr
}
func (f *fakeStore) Prune(_ context.Context, done, waiting time.Time) (int64, error) {
	f.pruned = []time.Time{done, waiting}
	return 0, nil
}

func (f *fakeStore) ReadSettings(context.Context, shared.ID) (Settings, error) {
	return Settings{}, nil
}
func (f *fakeStore) Switch(context.Context, shared.ID, bool, shared.ID) (bool, error) {
	return true, nil
}
func (f *fakeStore) DismissNotice(context.Context, shared.ID, shared.ID) error { return nil }

func (f *fakeStore) EnqueueDueSoon(context.Context, time.Time) (int64, error) {
	f.dueRuns++
	return 0, nil
}

// Deadlines are read every 10 minutes, not on every run.
func TestRun_ReadsDeadlinesEveryTenMinutes(t *testing.T) {
	s, st, _ := fixture(nil)
	at := t0
	s.now = func() time.Time { return at }
	for range 25 {
		run(t, s)
		at = at.Add(time.Minute)
	}
	if st.dueRuns != 3 {
		t.Errorf("deadlines read %d times in 25 minutes, want 3", st.dueRuns)
	}
}

type fakeOpener struct {
	closed map[shared.ID]bool
	err    map[shared.ID]error
}

func (o fakeOpener) CanOpen(_ context.Context, _ shared.ID, it participation.Item, _ shared.ID) (bool, error) {
	return !o.closed[it.ID], o.err[it.ID]
}

type fakeMailer struct {
	sent    []Mail
	err     error
	noRelay bool
	// refuses are organizations whose mail server takes nothing; readied
	// counts how often each was asked for.
	refuses map[shared.ID]bool
	mailbox bool // it works, and refuses each address
	tries   int
	readied map[shared.ID]int
}

func (m *fakeMailer) Ready(_ context.Context, id shared.ID) bool {
	if m.readied == nil {
		m.readied = map[shared.ID]int{}
	}
	m.readied[id]++
	return !m.noRelay
}
func (m *fakeMailer) SendWorkMail(_ context.Context, x Mail) error {
	if m.err != nil {
		return m.err
	}
	if m.refuses[x.TenantID] {
		m.tries++
		if m.mailbox {
			return fmt.Errorf("%w (550)", ErrMailbox)
		}
		return errors.New("dial tcp: connection refused")
	}
	m.sent = append(m.sent, x)
	return nil
}

var org, lan = shared.NewID(), shared.NewID()

func entries(n int, k Kind) []Entry {
	out := make([]Entry, n)
	for i := range out {
		out[i] = Entry{ID: shared.NewID(), Kind: k, Item: participation.ItemFinding, ItemID: shared.NewID(),
			Type: notification.TypeFindingAssigned, Severity: "high", CreatedAt: t0.Add(-10 * time.Minute)}
	}
	return out
}

func fixture(e []Entry) (*Service, *fakeStore, *fakeMailer) {
	on := t0.Add(-24 * time.Hour)
	st := &fakeStore{entries: e, to: Recipient{Email: "lan@example.com", Organization: "Example Org", Active: true, WantsMail: true,
		OnSince: &on, Prefs: notification.DefaultPreferences(org, lan)}}
	m := &fakeMailer{}
	s := NewService(st, fakeOpener{}, m, nil)
	s.now = func() time.Time { return t0 }
	return s, st, m
}

func run(t *testing.T, s *Service) int {
	t.Helper()
	n, err := s.Run(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Scenario 2: 400 assignments are one e-mail with 10 links and "390 more".
func TestRun_ManyAssignmentsAreOneMail(t *testing.T) {
	s, _, m := fixture(entries(400, KindAssigned))
	if n := run(t, s); n != 1 || len(m.sent) != 1 {
		t.Fatalf("sent %d (%d), want one e-mail", n, len(m.sent))
	}
	x := m.sent[0]
	if x.Counts[KindAssigned] != 400 || x.Total != 400 || len(x.Links) != 10 || x.More != 390 {
		t.Errorf("counts %v total %d links %d more %d", x.Counts, x.Total, len(x.Links), x.More)
	}
}

// The same thing told twice counts once; what is late comes first.
func TestRun_CountsOnceAndOrdersByUrgency(t *testing.T) {
	e := entries(2, KindAssigned)
	late := entries(1, KindOverdue)
	s, _, m := fixture(append(append(e, e[0]), late...))
	run(t, s)
	if len(m.sent) != 1 || m.sent[0].Total != 3 || m.sent[0].Links[0].Kind != KindOverdue {
		t.Fatalf("mail = %+v", m.sent)
	}
}

// Scenarios 4, 6, 7, 11 and requirement R11: what is left out, one by one.
func TestRun_LeavesOut(t *testing.T) {
	keepOne := func(change func(s *Service, st *fakeStore, e []Entry)) func(t *testing.T) {
		return func(t *testing.T) {
			e := entries(2, KindAssigned)
			s, st, m := fixture(e)
			change(s, st, e)
			run(t, s)
			if len(m.sent) != 1 || m.sent[0].Total != 1 || m.sent[0].Links[0].ItemID != e[1].ItemID {
				t.Fatalf("mail = %+v, want only the second item", m.sent)
			}
		}
	}
	t.Run("an item they can no longer open", keepOne(func(s *Service, _ *fakeStore, e []Entry) {
		s.opener = fakeOpener{closed: map[shared.ID]bool{e[0].ItemID: true}}
	}))
	t.Run("an item that is held, read or no longer theirs", keepOne(func(_ *Service, st *fakeStore, e []Entry) {
		st.leaveOut = map[shared.ID]bool{e[0].ID: true}
	}))
	t.Run("an event before it was turned on", keepOne(func(_ *Service, st *fakeStore, e []Entry) {
		on := t0.Add(-15 * time.Minute)
		st.to.OnSince = &on
		st.entries[0].CreatedAt = t0.Add(-20 * time.Minute)
	}))
	t.Run("an event older than 3 days", keepOne(func(_ *Service, st *fakeStore, _ []Entry) {
		on := t0.Add(-30 * 24 * time.Hour)
		st.to.OnSince = &on
		st.entries[0].CreatedAt = t0.Add(-73 * time.Hour)
	}))
	t.Run("a muted type", keepOne(func(_ *Service, st *fakeStore, _ []Entry) {
		st.entries[0].Type = notification.TypeRemediationTask
		st.to.Prefs = notification.ReconstitutePref(org, lan, true, "none", []string{notification.TypeRemediationTask}, "", t0)
	}))
	t.Run("a severity under their minimum", keepOne(func(_ *Service, st *fakeStore, _ []Entry) {
		st.entries[0].Severity = "low"
		st.to.Prefs = notification.ReconstitutePref(org, lan, true, "none", nil, "high", t0)
	}))
}

// The bell switched off does not switch the e-mail off: they are two choices.
func TestRun_BellOffStillMails(t *testing.T) {
	s, st, m := fixture(entries(1, KindAssigned))
	st.to.Prefs = notification.ReconstitutePref(org, lan, false, "none", nil, "", t0)
	run(t, s)
	if len(m.sent) != 1 {
		t.Fatal("no e-mail")
	}
}

// Nothing is sent, and the reserved e-mail is given back, when nobody should
// get it or it cannot be known.
func TestRun_SendsNothing(t *testing.T) {
	for name, change := range map[string]func(*Service, *fakeStore){
		"suspended, expired or disabled": func(_ *Service, st *fakeStore) { st.to.Active = false },
		"turned off by the person":       func(_ *Service, st *fakeStore) { st.to.WantsMail = false },
		"off for the organization":       func(_ *Service, st *fakeStore) { st.to.OnSince = nil },
		"no address":                     func(_ *Service, st *fakeStore) { st.to.Email = "" },
		"nothing left they can open": func(s *Service, st *fakeStore) {
			s.opener = fakeOpener{closed: map[shared.ID]bool{st.entries[0].ItemID: true}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, st, m := fixture(entries(1, KindAssigned))
			change(s, st)
			run(t, s)
			if len(m.sent) != 0 || !st.taken || st.released != 1 {
				t.Errorf("sent %d, released %d, want 0 and 1", len(m.sent), st.released)
			}
		})
	}
	t.Run("no mail server", func(t *testing.T) {
		s, st, m := fixture(entries(1, KindAssigned))
		m.noRelay = true
		run(t, s)
		if st.taken || len(m.sent) != 0 {
			t.Error("entries were used up without a mail server")
		}
		m.noRelay = false
		run(t, s)
		if len(m.sent) != 1 {
			t.Error("not sent once the mail server works")
		}
	})
}

// A check that could not be made sends nothing and loses nothing: every entry
// is given back, also those that were already found fine.
func TestRun_FailedCheckIsMadeAgain(t *testing.T) {
	for name, change := range map[string]func(*Service, *fakeStore){
		"the person":           func(_ *Service, st *fakeStore) { st.toErr = errors.New("db down") },
		"held, read or theirs": func(_ *Service, st *fakeStore) { st.leaveErr = errors.New("db down") },
		"who may open the last": func(s *Service, st *fakeStore) {
			s.opener = fakeOpener{err: map[shared.ID]error{st.entries[1].ItemID: errors.New("db down")}}
		},
		"who may open the first": func(s *Service, st *fakeStore) {
			s.opener = fakeOpener{err: map[shared.ID]error{st.entries[0].ItemID: errors.New("db down")}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := entries(2, KindAssigned)
			s, st, m := fixture(e)
			change(s, st)
			if n := run(t, s); n != 0 || len(m.sent) != 0 || !slices.Equal(st.returned, []shared.ID{e[0].ID, e[1].ID}) || st.released != 0 {
				t.Errorf("sent %d, given back %v, ended %d, want nothing sent and both given back", n, st.returned, st.released)
			}
		})
	}
}

type openFunc func() (bool, error)

func (f openFunc) CanOpen(context.Context, shared.ID, participation.Item, shared.ID) (bool, error) {
	return f()
}

// stopping is a mail server connection cut by the stop of the server.
type stopping struct {
	fakeMailer
	stop func()
}

func (m *stopping) SendWorkMail(ctx context.Context, _ Mail) error { m.stop(); return ctx.Err() }

// The server stops (every deploy) in the middle of an e-mail: the entries
// wait again and the reservation is gone, though the run is cancelled.
func TestRun_AStopInTheMiddleLosesNothing(t *testing.T) {
	for name, c := range map[string]struct {
		change             func(ctx context.Context, s *Service, stop func())
		returned, released int
	}{
		"while an item is checked": {func(ctx context.Context, s *Service, stop func()) {
			s.opener = openFunc(func() (bool, error) { stop(); return false, ctx.Err() })
		}, 2, 0},
		"while it is sent": {func(_ context.Context, s *Service, stop func()) { s.mailer = &stopping{stop: stop} }, 2, 0},
		"when nothing is left to say": {func(_ context.Context, s *Service, stop func()) {
			s.opener = openFunc(func() (bool, error) { stop(); return false, nil })
		}, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, st, _ := fixture(entries(2, KindAssigned))
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			c.change(ctx, s, stop)
			if n, _ := s.Run(ctx, 10); n != 0 || len(st.returned) != c.returned || st.released != c.released {
				t.Errorf("sent %d, given back %d, ended %d, want 0, %d, %d", n, len(st.returned), st.released, c.returned, c.released)
			}
		})
	}
}

// An organization whose mail server takes nothing is left alone after three
// refusals in a row, and the places of its people go to others.
func TestRun_ARefusingServerDoesNotHoldUpOthers(t *testing.T) {
	s, st, m := fixture(entries(1, KindAssigned))
	other, minh := shared.NewID(), shared.NewID()
	st.waiting = map[shared.ID][]shared.ID{org: nil, other: {minh}}
	for range 50 {
		st.waiting[org] = append(st.waiting[org], shared.NewID())
	}
	m.refuses = map[shared.ID]bool{org: true}
	if n := run(t, s); n != 1 || len(m.sent) != 1 || m.sent[0].TenantID != other { // at most 10 people
		t.Fatalf("sent %d: %+v, want the one of the other organization", n, m.sent)
	}
	if m.tries != 3 {
		t.Errorf("tried the refusing server %d times, want 3", m.tries)
	}
	if m.readied[org] != 1 || m.readied[other] != 1 {
		t.Errorf("read the mail servers %v times, want once each", m.readied)
	}
}

// An address the server refuses says nothing about the server: everyone else
// of the organization still gets theirs, however many addresses are wrong.
func TestRun_ARefusedMailboxIsNotTheServer(t *testing.T) {
	s, st, m := fixture(entries(1, KindAssigned))
	st.waiting = map[shared.ID][]shared.ID{org: nil}
	for range 6 {
		st.waiting[org] = append(st.waiting[org], shared.NewID())
	}
	m.refuses, m.mailbox = map[shared.ID]bool{org: true}, true
	if n := run(t, s); n != 0 || m.tries != 6 || len(st.returned) != 6 {
		t.Errorf("sent %d, tried %d, gave back %d, want all 6 tried and given back", n, m.tries, len(st.returned))
	}
}

// Handled entries go after 7 days, waiting ones after 3.
func TestRun_Prunes(t *testing.T) {
	s, st, _ := fixture(nil)
	run(t, s)
	if want := []time.Time{t0.Add(-7 * 24 * time.Hour), t0.Add(-72 * time.Hour)}; !slices.Equal(st.pruned, want) {
		t.Errorf("pruned %v, want %v", st.pruned, want)
	}
}

// A mail server that refuses gives the entries back for another try.
func TestRun_FailedSendIsTriedAgain(t *testing.T) {
	e := entries(2, KindAssigned)
	s, st, m := fixture(e)
	m.err = errors.New("smtp 421")
	if n := run(t, s); n != 0 || !slices.Equal(st.returned, []shared.ID{e[0].ID, e[1].ID}) {
		t.Fatalf("sent %d, given back %v", n, st.returned)
	}
}

// Requirement R8: nobody is told about their own action.
func TestTell_NeverTheActor(t *testing.T) {
	s, st, _ := fixture(nil)
	minh, f := shared.NewID(), shared.NewID()
	s.Tell(context.Background(), Event{TenantID: org, Kind: KindAssigned, Item: participation.ItemFinding, ItemIDs: []shared.ID{f},
		UserIDs: []shared.ID{lan}, ActorID: &lan})
	if len(st.queued) != 0 {
		t.Fatalf("queued their own action: %+v", st.queued)
	}
	s.Tell(context.Background(), Event{TenantID: org, Kind: KindAssigned, Item: participation.ItemFinding, ItemIDs: []shared.ID{f},
		UserIDs: []shared.ID{lan, minh}, ActorID: &lan})
	if len(st.queued) != 1 || !slices.Equal(st.queued[0].UserIDs, []shared.ID{minh}) {
		t.Fatalf("queued %+v, want only the other person", st.queued)
	}
}
