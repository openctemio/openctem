package tenantai

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// assistantRepo adds the assistant settings store to the settings fake.
type assistantRepo struct {
	*fakeRepo
	mu    sync.Mutex
	asst  map[shared.ID]assistant.Settings
	saves int
	// racing: another change lands between the read and the write.
	racing bool
}

func (r *assistantRepo) GetAssistant(_ context.Context, tid shared.ID) (assistant.Settings, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.asst[tid]; ok {
		return s, nil
	}
	return assistant.DefaultSettings(), nil
}

func (r *assistantRepo) SaveAssistant(_ context.Context, tid shared.ID, before, s assistant.Settings) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.racing {
		return false, nil
	}
	r.asst[tid] = s
	r.saves++
	return true, nil
}

func newAssistantHarness(t *testing.T) (*Service, *assistantRepo, *stepUpGate, *notifier, shared.ID) {
	t.Helper()
	repo := &assistantRepo{fakeRepo: newFakeRepo(), asst: map[shared.ID]assistant.Settings{}}
	svc := NewService(repo, nil, nil, nil, nil, nil)
	gate, note := &stepUpGate{}, &notifier{}
	svc.SetStepUpGate(gate)
	svc.SetLooseningNotifier(note)
	tid := shared.NewID()
	on := tenant.AISettings{}
	on.SetOptIn(true, "admin", time.Now())
	repo.rows[tid] = on
	return svc, repo, gate, note, tid
}

func TestAssistantSettings_DefaultOff(t *testing.T) {
	svc, _, _, _, tid := newAssistantHarness(t)
	s, err := svc.Assistant(context.Background(), tid.String())
	require.NoError(t, err)
	require.False(t, s.Enabled, "the assistant ships off")
	require.Equal(t, aidom.DataClassInternal, s.Ceiling)
	require.False(t, s.KeepPrompts)
}

func TestAssistantSettings_LooseningNeedsStepUp(t *testing.T) {
	svc, repo, gate, note, tid := newAssistantHarness(t)
	ctx := context.Background()
	on := assistant.DefaultSettings()
	on.Enabled = true

	gate.err = errStepUp
	_, err := svc.SaveAssistant(ctx, tid.String(), on, actx, ailimit.MayLoosen)
	require.ErrorIs(t, err, errStepUp)
	require.Zero(t, repo.saves, "a refused loosening writes nothing")

	gate.err = nil
	_, err = svc.SaveAssistant(ctx, tid.String(), on, auditapp.AuditContext{}, ailimit.MayLoosen)
	require.ErrorIs(t, err, ErrNoActor, "no signed-in person, no loosening")

	v, err := svc.SaveAssistant(ctx, tid.String(), on, actx, ailimit.MayLoosen)
	require.NoError(t, err)
	require.Equal(t, []string{assistant.LoosenEnabled}, v.Loosened)
	require.Equal(t, actx.ActorID, v.UpdatedBy)
	require.Equal(t, []string{"settings.ai_assistant_widened"}, note.codes)

	// Tightening is one click: the gate is not asked.
	gate.err, gate.calls = errStepUp, 0
	off := on
	off.Enabled, off.RetentionDays, off.HourlyLimit = false, 7, 5
	v, err = svc.SaveAssistant(ctx, tid.String(), off, actx, ailimit.MayLoosen)
	require.NoError(t, err)
	require.Empty(t, v.Loosened)
	require.Zero(t, gate.calls)

	// Each loosening kind asks for the step-up.
	for name, change := range map[string]func(*assistant.Settings){
		"keep prompts":     func(s *assistant.Settings) { s.KeepPrompts = true },
		"longer retention": func(s *assistant.Settings) { s.RetentionDays = 90 },
		"higher limit":     func(s *assistant.Settings) { s.HourlyLimit = 50 },
		"unlimited":        func(s *assistant.Settings) { s.DailyLimit = 0 },
		"ceiling raised":   func(s *assistant.Settings) { s.Ceiling = aidom.DataClassInternal },
	} {
		cur, _ := repo.GetAssistant(ctx, tid)
		cur.Ceiling = aidom.DataClassPublic
		repo.asst[tid] = cur
		next := cur
		change(&next)
		gate.calls = 0
		_, err := svc.SaveAssistant(ctx, tid.String(), next, actx, ailimit.MayLoosen)
		require.ErrorIs(t, err, errStepUp, name)
		require.Equal(t, 1, gate.calls, name)
	}
}

func TestAssistantSettings_RestrictedNeedsOwnProvider(t *testing.T) {
	svc, repo, _, _, tid := newAssistantHarness(t)
	ctx := context.Background()
	s := assistant.DefaultSettings()
	s.Ceiling = aidom.DataClassRestricted

	_, err := svc.SaveAssistant(ctx, tid.String(), s, actx, ailimit.MayLoosen)
	require.ErrorIs(t, err, ErrRestrictedNeedsOwnProvider, "restricted data never goes to the platform's model")
	require.Zero(t, repo.saves)

	own := repo.rows[tid]
	own.Mode = tenant.AIModeBYOK
	repo.rows[tid] = own
	v, err := svc.SaveAssistant(ctx, tid.String(), s, actx, ailimit.MayLoosen)
	require.NoError(t, err)
	require.Equal(t, aidom.DataClassRestricted, v.Ceiling)
}

func TestAssistantSettings_Validation(t *testing.T) {
	svc, repo, _, _, tid := newAssistantHarness(t)
	ctx := context.Background()
	for _, bad := range []assistant.Settings{
		{Ceiling: "secret", RetentionDays: 30},
		{Ceiling: aidom.DataClassInternal, RetentionDays: 0},
		{Ceiling: aidom.DataClassInternal, RetentionDays: 366},
		{Ceiling: aidom.DataClassInternal, RetentionDays: 30, HourlyLimit: -1},
	} {
		_, err := svc.SaveAssistant(ctx, tid.String(), bad, actx, ailimit.MayLoosen)
		require.ErrorIs(t, err, shared.ErrValidation, "%+v", bad)
	}
	require.Zero(t, repo.saves)
	_, err := svc.SaveAssistant(ctx, "not-an-id", assistant.DefaultSettings(), actx, ailimit.MayLoosen)
	require.ErrorIs(t, err, shared.ErrValidation)
}
