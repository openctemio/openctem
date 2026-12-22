package workmail

import (
	"context"
	"errors"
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
	quiet    map[shared.ID]bool
}

func (f *fakeStore) Enqueue(_ context.Context, ev Event) error {
	f.queued = append(f.queued, ev)
	return nil
}
func (f *fakeStore) Due(context.Context, time.Time, int) ([]Person, error) {
	return []Person{{TenantID: org, UserID: lan}}, nil
}
func (f *fakeStore) Take(context.Context, Person, time.Time) (shared.ID, []Entry, bool, error) {
	if f.taken {
		return shared.ID{}, nil, false, nil
	}
	f.taken = true
	return shared.NewID(), f.entries, true, nil
}
func (f *fakeStore) Release(context.Context, Person, shared.ID) error { f.released++; return nil }
func (f *fakeStore) Return(_ context.Context, _ Person, _ shared.ID, ids []shared.ID, _ int) error {
	f.returned = ids
	return nil
}
func (f *fakeStore) Recipient(context.Context, Person) (Recipient, error) { return f.to, f.toErr }
func (f *fakeStore) Quiet(context.Context, Person, []Entry) (map[shared.ID]bool, error) {
	return f.quiet, nil
}
func (f *fakeStore) Prune(context.Context, time.Time) (int64, error) { return 0, nil }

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

type fakeOpener struct{ closed map[shared.ID]bool }

func (o fakeOpener) CanOpen(_ context.Context, _ shared.ID, it participation.Item, _ shared.ID) bool {
	return !o.closed[it.ID]
}

type fakeMailer struct {
	sent    []Mail
	err     error
	noRelay bool
}

func (m *fakeMailer) Ready(context.Context, shared.ID) bool { return !m.noRelay }
func (m *fakeMailer) SendWorkMail(_ context.Context, x Mail) error {
	if m.err != nil {
		return m.err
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
	t.Run("an item that is held or already read", keepOne(func(_ *Service, st *fakeStore, e []Entry) {
		st.quiet = map[shared.ID]bool{e[0].ID: true}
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
		"the check fails":                func(_ *Service, st *fakeStore) { st.toErr = errors.New("db down") },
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
