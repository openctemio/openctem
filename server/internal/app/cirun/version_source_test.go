package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// settingsRepo stores the CI settings only; any other repository call
// panics.
type settingsRepo struct {
	cirun.Repository
	require  bool
	reopenOn *bool
	paused   []cirun.ReopenPause
	resumed  []string
	released []durablejob.Job
}

func (r *settingsRepo) ReopenOnDecision(context.Context, shared.ID) (bool, error) {
	return r.reopenOn == nil || *r.reopenOn, nil
}
func (r *settingsRepo) SetReopenOnDecision(_ context.Context, _ shared.ID, on bool) error {
	r.reopenOn = &on
	return nil
}
func (r *settingsRepo) ReopenPauses(context.Context, shared.ID) ([]cirun.ReopenPause, error) {
	return r.paused, nil
}
func (r *settingsRepo) ResumeReopen(_ context.Context, tenant, user, owner shared.ID, release func(shared.ID) durablejob.Job) (bool, int, error) {
	r.resumed = append(r.resumed, user.String()+" by "+owner.String())
	for i, p := range r.paused {
		if p.UserID == user {
			r.paused = append(r.paused[:i], r.paused[i+1:]...)
			r.released = append(r.released, release(shared.NewID()))
			return true, p.Held, nil
		}
	}
	return false, 0, nil
}

func (r *settingsRepo) CIRequireOIDC(context.Context, shared.ID) (bool, error) { return r.require, nil }
func (r *settingsRepo) SetCIRequireOIDC(_ context.Context, _ shared.ID, v bool) error {
	r.require = v
	return nil
}

// The CI runner release line is resolved per use: a release learned while
// the server runs (the release feed) reaches the settings answer, and so the
// console's pipeline snippets, without a restart.
func TestVersionSource_ResolvedPerUse(t *testing.T) {
	latest := "v0.4.0"
	s := NewService(Deps{Repo: &settingsRepo{}}, Config{
		Versions:      cirun.StatusPolicy{LatestVersion: "v0.0.1"},
		VersionSource: func() cirun.StatusPolicy { return cirun.StatusPolicy{LatestVersion: latest, MinVersion: "v0.4.0"} },
	}, logger.NewNop())
	tenant := shared.NewID()

	got, err := s.GetSettings(context.Background(), tenant)
	if err != nil || got.RunnerRelease != "v0.4.0" {
		t.Fatalf("settings = %+v, %v; want runner_release v0.4.0 (the source wins over the fixed policy)", got, err)
	}
	latest = "v0.5.2"
	if got, _ := s.GetSettings(context.Background(), tenant); got.RunnerRelease != "v0.5.2" {
		t.Fatalf("after the feed moved: runner_release %q, want v0.5.2", got.RunnerRelease)
	}
	if v := s.versions(); v.MinVersion != "v0.4.0" {
		t.Fatalf("min %q", v.MinVersion)
	}
}

// Without a source the fixed policy applies (tests and callers that pin it).
func TestVersionSource_FixedPolicy(t *testing.T) {
	s := NewService(Deps{Repo: &settingsRepo{}}, Config{Versions: cirun.StatusPolicy{LatestVersion: "v0.3.1"}}, logger.NewNop())
	if got, _ := s.GetSettings(context.Background(), shared.NewID()); got.RunnerRelease != "v0.3.1" {
		t.Fatalf("runner_release %q", got.RunnerRelease)
	}
}

// runner_release is read-only: an update cannot set it, it does not count as
// a change, and the answer carries the effective release.
func TestUpdateSettings_RunnerReleaseReadOnly(t *testing.T) {
	repo := &settingsRepo{require: true}
	on := true
	s := NewService(Deps{Repo: repo}, Config{
		VersionSource: func() cirun.StatusPolicy { return cirun.StatusPolicy{LatestVersion: "v0.4.0"} },
	}, logger.NewNop())
	got, err := s.UpdateSettings(context.Background(), shared.NewID(),
		SettingsUpdate{RequireOIDC: &on}, Actor{})
	if err != nil {
		t.Fatal(err)
	}
	if got.RunnerRelease != "v0.4.0" || !got.RequireOIDC || !repo.require {
		t.Fatalf("update = %+v (stored %t)", got, repo.require)
	}
}

// The re-judge switch and the circuit breaker's paused people: GET shows
// both; any CI writer turns the switch; only an owner resumes a paused
// person, which releases their held reopens as release jobs naming that
// person; an empty change is refused.
func TestUpdateSettings_ReopenSwitchAndOwnerOnlyResume(t *testing.T) {
	paused := shared.NewID()
	repo := &settingsRepo{paused: []cirun.ReopenPause{{UserID: paused, Reopens: 20, Held: 3}}}
	s := NewService(Deps{Repo: repo}, Config{}, logger.NewNop())
	ctx, tenant := context.Background(), shared.NewID()

	got, err := s.GetSettings(ctx, tenant)
	if err != nil || !got.ReopenOnDecision || len(got.ReopenPaused) != 1 || got.ReopenPaused[0].Held != 3 {
		t.Fatalf("settings = %+v, %v; want the switch on by default and one paused person", got, err)
	}

	if _, err := s.UpdateSettings(ctx, tenant, SettingsUpdate{}, Actor{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("empty change: %v, want a validation error", err)
	}

	admin := Actor{UserID: shared.NewID().String()}
	if _, err := s.UpdateSettings(ctx, tenant, SettingsUpdate{ResumeReopenUserIDs: []shared.ID{paused}}, admin); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("an administrator resumed: %v, want forbidden", err)
	}
	if len(repo.resumed) != 0 {
		t.Fatalf("a refused resume reached the store: %v", repo.resumed)
	}

	off := false
	got, err = s.UpdateSettings(ctx, tenant, SettingsUpdate{ReopenOnDecision: &off}, admin)
	if err != nil || got.ReopenOnDecision {
		t.Fatalf("switch off: %+v, %v", got, err)
	}

	owner := shared.NewID()
	got, err = s.UpdateSettings(ctx, tenant, SettingsUpdate{ResumeReopenUserIDs: []shared.ID{paused}},
		Actor{UserID: owner.String(), Owner: true})
	if err != nil || len(got.ReopenPaused) != 0 {
		t.Fatalf("owner resume: %+v, %v", got, err)
	}
	if len(repo.resumed) != 1 || repo.resumed[0] != paused.String()+" by "+owner.String() || len(repo.released) != 1 {
		t.Fatalf("resume = %v released %d", repo.resumed, len(repo.released))
	}
	// The release job names the resumed person, carries the release and the
	// held run, and is the tenant's.
	req, err := ParseRejudgeJob(durablejob.Claimed{Job: repo.released[0]})
	if err != nil || !req.Released || req.Cause != RejudgeCauseRelease || req.ActorID == nil || *req.ActorID != paused ||
		req.TenantID != tenant || repo.released[0].TenantID != tenant {
		t.Fatalf("release job = %+v, %v", req, err)
	}
}
