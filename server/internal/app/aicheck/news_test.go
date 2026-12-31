package aicheck

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneCheck struct {
	aicheckdom.Store
	s aicheckdom.Stored
}

func (o oneCheck) Get(context.Context, shared.ID, shared.ID) (*aicheckdom.Stored, error) {
	return &o.s, nil
}

type bell struct {
	got []notification.NotificationParams
}

func (b *bell) Notify(_ context.Context, p notification.NotificationParams) error {
	b.got = append(b.got, p)
	return nil
}

type admins []shared.ID

func (a admins) ActiveAdminIDs(context.Context, shared.ID) ([]shared.ID, error) { return a, nil }

// The person and the administrators are told, each once. The trial waits for
// the person only.
func TestBell_WhoIsTold(t *testing.T) {
	person, admin := shared.NewID(), shared.NewID()
	tenant, check := shared.NewID(), shared.NewID()
	tell := func(n News) []notification.NotificationParams {
		b := &bell{}
		NewBell(oneCheck{s: aicheckdom.Stored{StartedBy: person, Runner: person}}, b, admins{admin, person}, logger.NewNop()).Tell(t.Context(), tenant, check, n)
		return b.got
	}
	for _, n := range []News{{What: Finished}, {What: SlowNow}, {What: GoesOn}, {What: StandsStill, Why: aicheckdom.HeldBudget}, {What: StandsStill, Why: aicheckdom.HeldNoAccess}} {
		got := tell(n)
		require.Len(t, got, 2, n)
		for _, p := range got {
			require.Equal(t, tenant, p.TenantID)
			require.NotEmpty(t, p.Title)
			require.NotEmpty(t, p.Body)
			require.NotNil(t, p.Message)
			require.Equal(t, "/ai-work/"+check.String(), p.URL, "the notice opens the work it is about")
		}
	}
	got := tell(News{What: TrialWaits})
	require.Len(t, got, 1)
	require.Equal(t, "/ai-work/"+check.String(), got[0].URL)
	require.Equal(t, person, *got[0].AudienceID)
	require.Empty(t, tell(News{What: StandsStill, Why: aicheckdom.HeldPerson}), "somebody paused it and knows")
}

// Every reason to stand still that the server finds has its own words.
func TestBell_EveryReason(t *testing.T) {
	for _, why := range []aicheckdom.Held{aicheckdom.HeldBudget, aicheckdom.HeldLimit, aicheckdom.HeldAway, aicheckdom.HeldAnswersFail, aicheckdom.HeldProvider,
		aicheckdom.HeldNotAllowed, aicheckdom.HeldNoAccess, aicheckdom.HeldChanged, aicheckdom.HeldFirst, aicheckdom.HeldNotOpened} {
		_, ok := wordsFor(News{What: StandsStill, Why: why})
		require.True(t, ok, why)
	}
}

type auditLog struct {
	who []auditapp.AuditContext
	did []auditapp.AuditEvent
}

func (a *auditLog) LogEvent(_ context.Context, who auditapp.AuditContext, did auditapp.AuditEvent) error {
	a.who, a.did = append(a.who, who), append(a.did, did)
	return nil
}

// What the server does to a check on its own is in the audit log, with the
// reason; also when nobody can be told.
func TestBell_WhatTheServerDidIsAudited(t *testing.T) {
	tenant, check := shared.NewID(), shared.NewID()
	a := &auditLog{}
	b := NewBell(oneCheck{}, &bell{}, admins{}, logger.NewNop())
	b.SetAudit(a)
	for _, n := range []News{{What: StandsStill, Why: aicheckdom.HeldNoAccess}, {What: Finished}, {What: SlowNow}, {What: TrialWaits}, {What: StandsStill, Why: aicheckdom.HeldPerson}} {
		b.Tell(t.Context(), tenant, check, n)
	}
	require.Len(t, a.did, 2, "a pause of a person is audited where they press")
	require.Equal(t, auditdom.ActionAICheckPaused, a.did[0].Action)
	require.Equal(t, "no_access", a.did[0].Metadata["reason"])
	require.Equal(t, auditdom.ActionAICheckFinished, a.did[1].Action)
	for i := range a.did {
		require.Equal(t, check.String(), a.did[i].ResourceID)
		require.Equal(t, tenant.String(), a.who[i].TenantID)
		require.Equal(t, "system", a.who[i].ActorEmail)
	}
}
