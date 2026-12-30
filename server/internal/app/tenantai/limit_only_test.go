package tenantai

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// limitRepo keeps the automatic triage policy as well; moved is a change that
// lands between the read and the write.
type limitRepo struct {
	*stepUpRepo
	asst  assistantRepo
	moved bool
	saved tenant.AutoTriagePolicy
}

func (r *limitRepo) SaveAutoTriagePolicy(_ context.Context, _ shared.ID, _ string, p tenant.AutoTriagePolicy) (bool, error) {
	if r.moved {
		return false, nil
	}
	r.saved = p
	r.triageWrites++
	return true, nil
}

func (r *limitRepo) GetAssistant(ctx context.Context, tid shared.ID) (assistant.Settings, error) {
	return r.asst.GetAssistant(ctx, tid)
}

func (r *limitRepo) SaveAssistant(ctx context.Context, tid shared.ID, before, next assistant.Settings) (bool, error) {
	return r.asst.SaveAssistant(ctx, tid, before, next)
}

func newLimitHarness(t *testing.T) (*Service, *limitRepo, string) {
	t.Helper()
	base := newUseCaseRepo()
	tid := shared.NewID()
	on := tenant.AISettings{AutoTriageEnabled: true, AutoTriageSeverities: []string{"critical", "high"}, AutoTriageDelaySeconds: 60, AutoTriageBy: "first"}
	on.SetOptIn(true, "admin", time.Now())
	base.rows[tid] = on
	base.uc[tid] = aidom.UseCasePolicy{aidom.UseCaseTriage: {Mode: aidom.UseCaseAutoApply, Ceiling: aidom.DataClassInternal, MinConfidence: .9}}
	own := assistant.DefaultSettings()
	own.Enabled = true
	repo := &limitRepo{
		stepUpRepo: &stepUpRepo{autonomyRepo: &autonomyRepo{useCaseRepo: base, stored: &aidom.Autonomy{PerHour: intp(10), PerDay: intp(500)}}},
		asst:       assistantRepo{asst: map[shared.ID]assistant.Settings{tid: own}},
	}
	svc := NewService(repo, nil, nil, nil, nil, nil)
	// A loosening by somebody who may not is refused before the code is asked for,
	// and a tightening never asks for one: this gate fails every request.
	svc.SetStepUpGate(&stepUpGate{err: errStepUp})
	svc.SetAIUsers(func(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil })
	return svc, repo, tid.String()
}

func TestTightenOnly(t *testing.T) {
	ctx := context.Background()
	who := auditapp.AuditContext{ActorID: shared.NewID().String()}
	own := assistant.DefaultSettings()
	own.Enabled = true
	asst := func(change func(*assistant.Settings)) assistant.Settings {
		s := own
		change(&s)
		return s
	}
	type save func(*Service, string) error
	triage := func(on bool, delay int, sev ...string) save {
		return func(s *Service, tid string) error {
			_, err := s.SaveAutoTriage(ctx, tid, tenant.AutoTriagePolicy{Enabled: on, Severities: sev, DelaySeconds: delay}, who, ailimit.TightenOnly)
			return err
		}
	}
	useCase := func(mode, ceiling string, conf float64) save {
		return func(s *Service, tid string) error {
			_, err := s.SaveUseCase(ctx, tid, "triage", UseCaseInput{Mode: mode, Ceiling: ceiling, MinConfidence: conf}, who, ailimit.TightenOnly)
			return err
		}
	}
	autonomy := func(paused bool, hour, day *int) save {
		return func(s *Service, tid string) error {
			_, err := s.SaveAutonomy(ctx, tid, AutonomyInput{Paused: paused, PerHour: hour, PerDay: day}, who, ailimit.TightenOnly)
			return err
		}
	}
	assist := func(in assistant.Settings) save {
		return func(s *Service, tid string) error {
			_, err := s.SaveAssistant(ctx, tid, in, who, ailimit.TightenOnly)
			return err
		}
	}
	for name, c := range map[string]struct {
		run save
		ok  bool
	}{
		"triage off":                        {triage(false, 60, "critical", "high"), true},
		"triage fewer":                      {triage(true, 60, "critical"), true},
		"triage wider":                      {triage(true, 60, "critical", "high", "low"), false},
		"triage off, wider when it is on":   {triage(false, 60, "critical", "high", "low"), false},
		"triage delay":                      {triage(true, 0, "critical", "high"), false},
		"use case off":                      {useCase("off", "internal", .9), true},
		"use case off, ceiling higher":      {useCase("off", "restricted", .9), false},
		"use case suggests, less sure":      {useCase("suggest", "internal", .6), false},
		"changes paused":                    {autonomy(true, intp(10), intp(500)), true},
		"changes fewer":                     {autonomy(false, intp(1), intp(500)), true},
		"changes fewer a day, more an hour": {autonomy(false, intp(11), intp(5)), false},
		"changes without limit":             {autonomy(true, nil, intp(500)), false},
		"assistant off":                     {assist(asst(func(s *assistant.Settings) { s.Enabled = false })), true},
		"assistant without limit":           {assist(asst(func(s *assistant.Settings) { s.HourlyLimit = 0 })), false},
		"assistant off, kept longer":        {assist(asst(func(s *assistant.Settings) { s.Enabled, s.RetentionDays = false, 90 })), false},
	} {
		t.Run(name, func(t *testing.T) {
			svc, repo, tid := newLimitHarness(t)
			err := c.run(svc, tid)
			writes := repo.writes() + repo.asst.saves
			if c.ok {
				require.NoError(t, err)
				require.Equal(t, 1, writes)
				return
			}
			require.ErrorIs(t, err, ailimitapp.ErrLoosening)
			require.Zero(t, writes, "something was stored")
		})
	}
}

// Automatic triage goes on counting by who it counted by.
func TestTightenOnly_NeverTheResponsible(t *testing.T) {
	svc, repo, tid := newLimitHarness(t)
	_, err := svc.SaveAutoTriage(context.Background(), tid, tenant.AutoTriagePolicy{Enabled: true, Severities: []string{"critical"}, DelaySeconds: 60},
		auditapp.AuditContext{ActorID: shared.NewID().String()}, ailimit.TightenOnly)
	require.NoError(t, err)
	require.Equal(t, "first", repo.saved.By)
}

// A setting that changed after it was compared is not written over.
func TestAISettings_ChangedMeanwhile(t *testing.T) {
	ctx, who := context.Background(), auditapp.AuditContext{ActorID: shared.NewID().String()}
	svc, repo, tid := newLimitHarness(t)
	repo.moved, repo.racing, repo.asst.racing = true, true, true
	_, err := svc.SaveAutoTriage(ctx, tid, tenant.AutoTriagePolicy{Severities: []string{"critical"}, DelaySeconds: 60}, who, ailimit.TightenOnly)
	require.ErrorIs(t, err, shared.ErrConflict)
	_, err = svc.SaveUseCase(ctx, tid, "triage", UseCaseInput{Mode: "off", Ceiling: "internal", MinConfidence: .9}, who, ailimit.TightenOnly)
	require.ErrorIs(t, err, shared.ErrConflict)
	in := assistant.DefaultSettings()
	_, err = svc.SaveAssistant(ctx, tid, in, who, ailimit.TightenOnly)
	require.ErrorIs(t, err, shared.ErrConflict)
	require.Zero(t, repo.writes()+repo.asst.saves)
}
