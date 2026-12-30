package tenantai

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// topRepo has the use cases and the assistant of an organization in one store.
type topRepo struct {
	*useCaseRepo
	asst map[shared.ID]assistant.Settings
}

func (r *topRepo) GetAssistant(_ context.Context, tid shared.ID) (assistant.Settings, error) {
	if s, ok := r.asst[tid]; ok {
		return s, nil
	}
	return assistant.DefaultSettings(), nil
}

func (r *topRepo) SaveAssistant(ctx context.Context, tid shared.ID, before, s assistant.Settings) (bool, error) {
	if now, _ := r.GetAssistant(ctx, tid); !reflect.DeepEqual(now, before) {
		return false, nil
	}
	r.asst[tid] = s
	return true, nil
}

type topHarness struct {
	t    *testing.T
	svc  *Service
	repo *topRepo
	gate *stepUpGate
	mark *fakeMark
	tid  shared.ID
}

func newTopHarness(t *testing.T) *topHarness {
	repo := &topRepo{useCaseRepo: newUseCaseRepo(), asst: map[shared.ID]assistant.Settings{}}
	h := &topHarness{t: t, repo: repo, gate: &stepUpGate{}, tid: shared.NewID(),
		mark: &fakeMark{}, svc: NewService(repo, nil, nil, nil, nil, logger.NewNop())}
	h.svc.SetStepUpGate(h.gate)
	h.svc.SetInternalModel(h.mark)
	h.settings(func(a *tenant.AISettings) { a.SetOptIn(true, "admin", time.Now()) })
	return h
}

func (h *topHarness) settings(f func(*tenant.AISettings)) {
	a := h.repo.rows[h.tid]
	f(&a)
	h.repo.rows[h.tid] = a
}

func (h *topHarness) own() {
	h.settings(func(a *tenant.AISettings) {
		a.Mode, a.Provider, a.BaseURL, a.ModelOverride = tenant.AIModeBYOK, "openai_compatible", "https://ai.example.org/v1", "m1"
	})
}

// choose sets restricted for the assistant and for every use case (the AI check and
// the AI agents) and requires the same answer from all.
func (h *topHarness) choose() error {
	h.t.Helper()
	ctx := context.Background()
	set, err := h.svc.Assistant(ctx, h.tid.String())
	require.NoError(h.t, err)
	set.Ceiling = aidom.DataClassRestricted
	_, first := h.svc.SaveAssistant(ctx, h.tid.String(), set, actx, ailimit.MayLoosen)
	for _, uc := range aidom.UseCases() {
		_, err := h.svc.SaveUseCase(ctx, h.tid.String(), string(uc), UseCaseInput{Mode: "suggest", Ceiling: "restricted", MinConfidence: 0.85}, actx, ailimit.MayLoosen)
		require.Equal(h.t, first, err, "%s and the assistant follow one rule", uc)
	}
	return first
}

// sent is the class every place sends to the connection in use, the same for all.
func (h *topHarness) sent() aidom.DataClass {
	h.t.Helper()
	ctx := context.Background()
	set, err := h.svc.Assistant(ctx, h.tid.String())
	require.NoError(h.t, err)
	conn, err := h.svc.connection(ctx, h.tid)
	require.NoError(h.t, err)
	for _, uc := range aidom.UseCases() {
		got, err := h.svc.UseCaseSetting(ctx, h.tid, uc, conn)
		require.NoError(h.t, err)
		require.Equal(h.t, set.Ceiling, got.Ceiling, "%s and the assistant follow one rule", uc)
	}
	return set.Ceiling
}

func (h *topHarness) view(uc aidom.UseCase) UseCaseView {
	h.t.Helper()
	list, err := h.svc.UseCases(context.Background(), h.tid.String())
	require.NoError(h.t, err)
	for _, v := range list {
		if v.UseCase == uc {
			return v
		}
	}
	h.t.Fatal("no such use case")
	return UseCaseView{}
}

func TestTopLevel_WhereItIsOffered(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(h *topHarness)
		want error
	}{
		"own provider":              {func(h *topHarness) { h.own() }, nil},
		"platform model, no mark":   {func(*topHarness) {}, ErrRestrictedNotOffered},
		"platform model, marked":    {func(h *topHarness) { h.mark.m.Mark = "mark-1" }, nil},
		"platform mark, unreadable": {func(h *topHarness) { h.mark.m.Mark, h.mark.err = "mark-1", errors.New("down") }, ErrRestrictedNotOffered},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTopHarness(t)
			tc.set(h)
			require.ErrorIs(t, h.choose(), tc.want)
			offered, err := h.svc.RestrictedOffered(context.Background(), h.tid.String())
			require.NoError(t, err)
			require.Equal(t, tc.want == nil, offered)
			require.Equal(t, offered, h.view(aidom.UseCaseTriage).RestrictedOffered)
			want := aidom.DataClassInternal
			if offered {
				want = aidom.DataClassRestricted
			}
			require.Equal(t, want, h.sent())
		})
	}
}

// Another provider, address, model or mark: internal, until restricted is chosen
// again with a recent sign-in.
func TestTopLevel_EndsWithTheConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		before, change func(h *topHarness)
		want           aidom.DataClass
	}{
		"own, another provider": {(*topHarness).own, func(h *topHarness) { h.settings(func(a *tenant.AISettings) { a.Provider = "openai" }) }, aidom.DataClassInternal},
		"own, another address":  {(*topHarness).own, func(h *topHarness) { h.settings(func(a *tenant.AISettings) { a.BaseURL = "https://b.example.org" }) }, aidom.DataClassInternal},
		"own, another model":    {(*topHarness).own, func(h *topHarness) { h.settings(func(a *tenant.AISettings) { a.ModelOverride = "m2" }) }, aidom.DataClassInternal},
		"own, only the key":     {(*topHarness).own, func(h *topHarness) { h.settings(func(a *tenant.AISettings) { a.APIKey = "other" }) }, aidom.DataClassRestricted},
		"marked again":          {func(h *topHarness) { h.mark.m.Mark = "mark-1" }, func(h *topHarness) { h.mark.m.Mark = "mark-2" }, aidom.DataClassInternal},
		"mark removed":          {func(h *topHarness) { h.mark.m.Mark = "mark-1" }, func(h *topHarness) { h.mark.m.Mark = "" }, aidom.DataClassInternal},
		"mark unreadable":       {func(h *topHarness) { h.mark.m.Mark = "mark-1" }, func(h *topHarness) { h.mark.err = errors.New("down") }, aidom.DataClassInternal},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTopHarness(t)
			tc.before(h)
			require.NoError(t, h.choose())
			require.Equal(t, aidom.DataClassRestricted, h.sent())
			tc.change(h)
			require.Equal(t, tc.want, h.sent())
			v := h.view(aidom.UseCaseTriage)
			require.Equal(t, tc.want == aidom.DataClassInternal, v.RestrictedEnded)

			if tc.want == aidom.DataClassRestricted || !v.RestrictedOffered {
				return
			}
			h.gate.err = errStepUp
			require.ErrorIs(t, h.choose(), errStepUp, "choosing it again is a decision of its own")
			h.gate.err = nil
			require.NoError(t, h.choose())
			require.Equal(t, aidom.DataClassRestricted, h.sent())
		})
	}
}

// Restricted stored for the platform's model from before the mark was needed: no
// place sends it, the page says so, and it comes back only by a new choice.
func TestTopLevel_StoredForThePlatformWithoutAMark(t *testing.T) {
	ctx := context.Background()
	h := newTopHarness(t)
	for _, uc := range aidom.UseCases() {
		set := aidom.DefaultUseCaseSetting()
		set.Ceiling = aidom.DataClassRestricted
		ok, err := h.repo.SaveUseCase(ctx, h.tid, uc, aidom.DefaultUseCaseSetting(), set)
		require.NoError(t, err)
		require.True(t, ok)
	}
	asst := assistant.DefaultSettings()
	asst.Ceiling = aidom.DataClassRestricted
	h.repo.asst[h.tid] = asst

	says := func() {
		t.Helper()
		require.Equal(t, aidom.DataClassInternal, h.sent())
		for _, uc := range aidom.UseCases() {
			require.True(t, h.view(uc).RestrictedEnded, uc)
		}
		got, err := h.svc.Assistant(ctx, h.tid.String())
		require.NoError(t, err)
		require.True(t, got.RestrictedEnded)
	}
	says()
	require.ErrorIs(t, h.choose(), ErrRestrictedNotOffered)

	// The mark alone brings nothing back.
	h.mark.m.Mark = "mark-1"
	says()
	h.gate.err = errStepUp
	require.ErrorIs(t, h.choose(), errStepUp)
	h.gate.err = nil
	require.NoError(t, h.choose())
	require.Equal(t, aidom.DataClassRestricted, h.sent())
	require.False(t, h.view(aidom.UseCaseTriage).RestrictedEnded)
}

// Another organization with the same settings has its own choice.
func TestTopLevel_TenantIsolation(t *testing.T) {
	h := newTopHarness(t)
	h.own()
	require.NoError(t, h.choose())
	other := *h
	other.tid = shared.NewID()
	h.repo.rows[other.tid] = h.repo.rows[h.tid]
	require.Equal(t, aidom.DataClassInternal, other.sent())
	require.Equal(t, aidom.DataClassRestricted, h.sent())
}

// Restricted that ended with the connection. What is in force is internal, so
// saving goes on without a code and for somebody who may only lower limits; the
// change replaces what is stored, and the ended choice does not come back.
func TestTopLevel_SavedAfterItEnded(t *testing.T) {
	ctx := context.Background()
	for name, may := range map[string]ailimit.Authority{"administrator": ailimit.MayLoosen, "may only lower limits": ailimit.TightenOnly} {
		t.Run(name, func(t *testing.T) {
			h := newTopHarness(t)
			h.own()
			require.NoError(t, h.choose())
			h.settings(func(a *tenant.AISettings) { a.ModelOverride = "m2" })
			h.gate.err = errStepUp

			set, err := h.svc.Assistant(ctx, h.tid.String())
			require.NoError(t, err)
			require.True(t, set.RestrictedEnded)
			higher := set
			higher.Ceiling = aidom.DataClassRestricted
			_, err = h.svc.SaveAssistant(ctx, h.tid.String(), higher, actx, may)
			require.ErrorIs(t, err, map[ailimit.Authority]error{ailimit.MayLoosen: errStepUp, ailimit.TightenOnly: ailimitapp.ErrLoosening}[may])

			set.RetentionDays--
			saved, err := h.svc.SaveAssistant(ctx, h.tid.String(), set, actx, may)
			require.NoError(t, err)
			require.Empty(t, saved.Loosened)
			require.False(t, saved.RestrictedEnded)
			for _, uc := range aidom.UseCases() {
				v, err := h.svc.SaveUseCase(ctx, h.tid.String(), string(uc), UseCaseInput{Mode: "off", Ceiling: "internal", MinConfidence: 0.85}, actx, may)
				require.NoError(t, err, uc)
				require.Empty(t, v.Loosened, uc)
			}
			h.settings(func(a *tenant.AISettings) { a.ModelOverride = "m1" })
			require.Equal(t, aidom.DataClassInternal, h.sent(), "back at the first model")
		})
	}
}

// Restricted in force: somebody who may only lower limits can still turn things off
// and lower them, and the choice stays or is cleared with its class.
func TestTopLevel_LoweredByWhoMayOnlyLower(t *testing.T) {
	ctx := context.Background()
	h := newTopHarness(t)
	h.own()
	require.NoError(t, h.choose())
	h.gate.err = errStepUp
	set, err := h.svc.Assistant(ctx, h.tid.String())
	require.NoError(t, err)
	set.RetentionDays--
	_, err = h.svc.SaveAssistant(ctx, h.tid.String(), set, actx, ailimit.TightenOnly)
	require.NoError(t, err)
	for _, c := range []struct {
		ceiling aidom.DataClass
		chosen  bool
	}{{aidom.DataClassRestricted, true}, {aidom.DataClassInternal, false}} {
		_, err = h.svc.SaveUseCase(ctx, h.tid.String(), "triage", UseCaseInput{Mode: "off", Ceiling: string(c.ceiling), MinConfidence: 0.85}, actx, ailimit.TightenOnly)
		require.NoError(t, err)
		require.Equal(t, c.chosen, h.repo.uc[h.tid].For(aidom.UseCaseTriage).RestrictedFor != nil)
	}
}
