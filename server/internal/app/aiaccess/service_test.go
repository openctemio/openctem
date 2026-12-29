package aiaccess

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeList struct {
	aiaccess.Repository
	levels  map[shared.ID]aiaccess.Level
	match   []aiaccess.Subject
	set     []aiaccess.Subject
	readErr error
	service shared.ID // a service account
}

func (f *fakeList) LevelOf(_ context.Context, _, p shared.ID) (aiaccess.Held, error) {
	return aiaccess.Held{Level: f.levels[p], ByOwner: f.service == p && !p.IsZero()}, f.readErr
}

func (f *fakeList) Matching(context.Context, shared.ID, aiaccess.Filter) ([]aiaccess.Subject, error) {
	return f.match, nil
}

func (f *fakeList) Set(_ context.Context, _ shared.ID, _ *shared.ID, _ aiaccess.Level, who []aiaccess.Subject) ([]aiaccess.Change, error) {
	f.set = who
	out := make([]aiaccess.Change, len(who))
	for i, s := range who {
		out[i] = aiaccess.Change{Subject: s, Name: "An", Before: aiaccess.Use}
	}
	return out, nil
}

func (f *fakeList) WithoutAI(_ context.Context, _ shared.ID, of []aiaccess.Subject) ([]shared.ID, error) {
	var out []shared.ID
	for _, s := range of {
		if s.Kind == aiaccess.KindPerson && f.levels[s.ID] == aiaccess.None {
			out = append(out, s.ID)
		}
	}
	return out, nil
}

type fakeWork struct {
	back  []shared.ID
	woken []string
}

func (f *fakeWork) WithdrawAll(_ context.Context, _, p shared.ID) (int, error) {
	f.back = append(f.back, p)
	return 1, nil
}

func (f *fakeWork) WakeHeld(_ context.Context, _ shared.ID, reason string) error {
	f.woken = append(f.woken, reason)
	return nil
}

// Taken off: what waits is taken back, but not for somebody a group still gives
// AI. Given: what was held starts.
func TestChange_WaitingWork(t *testing.T) {
	gone, still := shared.NewID(), shared.NewID()
	f := &fakeList{levels: map[shared.ID]aiaccess.Level{still: aiaccess.Use}}
	s, _ := newTestService(f)
	w := &fakeWork{}
	s.SetWork(w)
	actx := auditapp.AuditContext{TenantID: shared.NewID().String(), ActorID: shared.NewID().String()}
	who := []aiaccess.Subject{aiaccess.Person(gone), aiaccess.Person(still)}
	_, err := s.Change(t.Context(), actx, ChangeInput{Level: aiaccess.None, Who: who})
	require.NoError(t, err)
	require.Equal(t, []shared.ID{gone}, w.back)
	require.Empty(t, w.woken)
	_, err = s.Change(t.Context(), actx, ChangeInput{Level: aiaccess.Work, Who: who})
	require.NoError(t, err)
	require.Equal(t, []string{aitriage.WaitNoAIAccess}, w.woken)
}

type fakeAudit struct{ events int }

func (f *fakeAudit) LogEvent(context.Context, auditapp.AuditContext, auditapp.AuditEvent) error {
	f.events++
	return nil
}

func newTestService(f *fakeList) (*Service, *fakeAudit) {
	a := &fakeAudit{}
	return NewService(f, a, logger.NewNop()), a
}

func TestRequire(t *testing.T) {
	user, worker, nobody := shared.NewID(), shared.NewID(), shared.NewID()
	f := &fakeList{levels: map[shared.ID]aiaccess.Level{user: aiaccess.Use, worker: aiaccess.Work}}
	s, _ := newTestService(f)
	for _, c := range []struct {
		who  shared.ID
		need aiaccess.Level
		may  bool
	}{
		{user, aiaccess.Use, true},
		{user, aiaccess.Work, false},
		{worker, aiaccess.Use, true},
		{worker, aiaccess.Work, true},
		{nobody, aiaccess.Use, false},
		{shared.ID{}, aiaccess.Use, false},
	} {
		err := s.Require(t.Context(), shared.NewID(), c.who, c.need)
		require.Equal(t, c.may, err == nil, "%+v: %v", c, err)
		if !c.may {
			require.ErrorIs(t, err, ErrRequired)
		}
	}
	// A service account is not told about itself, and the refusal stays the same one.
	f.service = nobody
	for who, byOwner := range map[shared.ID]bool{nobody: true, shared.NewID(): false} {
		err := s.Require(t.Context(), shared.NewID(), who, aiaccess.Use)
		require.ErrorIs(t, err, ErrRequired)
		require.Equal(t, byOwner, errors.Is(err, ErrOwnerRequired))
	}
	// SECURITY: a list that cannot be read lets nobody through, and does not
	// tell them that they are not on it.
	f.readErr = errors.New("down")
	err := s.Require(t.Context(), shared.NewID(), user, aiaccess.Use)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrRequired)
	// A service that was never wired refuses too.
	require.Error(t, (*Service)(nil).Require(t.Context(), shared.NewID(), user, aiaccess.Use))
}

func TestChange(t *testing.T) {
	two := []aiaccess.Subject{aiaccess.Person(shared.NewID()), aiaccess.Group(shared.NewID())}
	actx := auditapp.AuditContext{TenantID: shared.NewID().String(), ActorID: shared.NewID().String()}

	f := &fakeList{match: two}
	s, a := newTestService(f)
	n, err := s.Change(t.Context(), actx, ChangeInput{Level: aiaccess.Work, Who: two})
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, 2, a.events, "one entry for each")

	// Everything the search finds, when it is still the number that was confirmed.
	_, err = s.Change(t.Context(), actx, ChangeInput{Level: aiaccess.None, Matching: &aiaccess.Filter{Search: "a"}, Expected: 2})
	require.NoError(t, err)
	require.Equal(t, two, f.set)
	f.set = nil
	_, err = s.Change(t.Context(), actx, ChangeInput{Level: aiaccess.None, Matching: &aiaccess.Filter{Search: "a"}, Expected: 3})
	var moved *MovedError
	require.ErrorAs(t, err, &moved)
	require.Equal(t, 2, moved.Now)
	require.Nil(t, f.set, "nothing is written")

	f.match = make([]aiaccess.Subject, aiaccess.MaxAtOnce+1)
	for name, in := range map[string]ChangeInput{
		"nobody":            {Level: aiaccess.Use},
		"too many":          {Level: aiaccess.Use, Who: f.match},
		"too many found":    {Level: aiaccess.Use, Matching: &aiaccess.Filter{}, Expected: aiaccess.MaxAtOnce + 1},
		"both ways at once": {Level: aiaccess.Use, Who: two, Matching: &aiaccess.Filter{}, Expected: 2},
	} {
		_, err = s.Change(t.Context(), actx, in)
		require.ErrorIs(t, err, shared.ErrValidation, name)
		require.Nil(t, f.set, name)
	}
}
