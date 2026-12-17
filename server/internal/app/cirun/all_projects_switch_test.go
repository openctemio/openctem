package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Switching an existing GitLab connection to every project of its instance
// turns on the new-group notice (a later edit may turn it off) and keeps the
// other rules as the request sends them: protected refs only is never forced;
// gitlab.com is refused; switching back needs a list.
func TestUpdateTrustConfigSwitchToAllProjects(t *testing.T) {
	tenant := shared.NewID()
	repo := &keysRepo{}
	svc := NewService(Deps{Repo: repo, Audit: &recordingAuditor{}}, Config{}, nil)
	ctx := context.Background()
	c, err := svc.CreateTrustConfig(ctx, tenant, TrustConfigInput{Name: "gl", Provider: "gitlab",
		Issuer: "https://gitlab.example.com", Rules: cirun.Rules{Owners: []string{"acme"}}}, Actor{})
	if err != nil {
		t.Fatal(err)
	}
	on := TrustConfigInput{Name: "gl", Issuer: c.Issuer,
		Rules: cirun.Rules{Owners: []string{"acme"}, AllRepositories: true}}
	got, err := svc.UpdateTrustConfig(ctx, tenant, c.ID, on, Actor{})
	if err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if !got.Rules.AllRepositories || got.Rules.RequireProtectedRef || !got.Rules.NotifyNewGroups || got.Rules.HoldsNewRepositories() {
		t.Fatalf("switch on: %+v", got.Rules)
	}
	if len(got.Rules.Owners) != 1 || got.Rules.Owners[0] != "acme" {
		t.Fatalf("approved owners lost: %v", got.Rules.Owners)
	}

	// Already on: an edit may turn the defaults off.
	edit := on
	edit.Rules.NotifyNewGroups, edit.Rules.RequireProtectedRef = false, false
	if got, err = svc.UpdateTrustConfig(ctx, tenant, c.ID, edit, Actor{}); err != nil || got.Rules.NotifyNewGroups || got.Rules.RequireProtectedRef {
		t.Fatalf("edit of an all-projects connection = %+v %v", got, err)
	}

	// Switching back keeps the listed (approved) owners.
	off := TrustConfigInput{Name: "gl", Issuer: c.Issuer, Rules: cirun.Rules{Owners: []string{"acme"}}}
	if got, err = svc.UpdateTrustConfig(ctx, tenant, c.ID, off, Actor{}); err != nil || got.Rules.AllRepositories {
		t.Fatalf("switch off = %+v %v", got, err)
	}
	// Off with nothing listed is refused.
	if _, err := svc.UpdateTrustConfig(ctx, tenant, c.ID, TrustConfigInput{Name: "gl", Issuer: c.Issuer}, Actor{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no owners and not all projects: %v", err)
	}

	// Another tenant cannot switch it.
	if _, err := svc.UpdateTrustConfig(ctx, shared.NewID(), c.ID, on, Actor{}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant switch: %v", err)
	}
}

// A new all-projects connection keeps what the request sends: every branch
// unless protected refs only is asked for, new projects accepted unless
// holding them is asked for. Only the new-group notice is set.
func TestCreateTrustConfigAllProjectsKeepsRequest(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		in   cirun.Rules
		prot bool
		hold bool
	}{
		{"defaults", cirun.Rules{AllRepositories: true}, false, false},
		{"protected asked", cirun.Rules{AllRepositories: true, RequireProtectedRef: true}, true, false},
		{"hold asked", cirun.Rules{AllRepositories: true, NewRepositories: "HOLD "}, false, true},
		{"accept named", cirun.Rules{AllRepositories: true, NewRepositories: cirun.NewRepositoriesAccept}, false, false},
	} {
		svc := NewService(Deps{Repo: &keysRepo{}, Audit: &recordingAuditor{}}, Config{}, nil)
		got, err := svc.CreateTrustConfig(ctx, shared.NewID(), TrustConfigInput{Name: "gl", Provider: "gitlab",
			Issuer: "https://gitlab.example.com", Rules: c.in}, Actor{})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.Rules.RequireProtectedRef != c.prot || got.Rules.HoldsNewRepositories() != c.hold || !got.Rules.NotifyNewGroups {
			t.Errorf("%s: %+v", c.name, got.Rules)
		}
	}
	svc := NewService(Deps{Repo: &keysRepo{}, Audit: &recordingAuditor{}}, Config{}, nil)
	if _, err := svc.CreateTrustConfig(ctx, shared.NewID(), TrustConfigInput{Name: "gl", Provider: "gitlab",
		Issuer: "https://gitlab.example.com", Rules: cirun.Rules{AllRepositories: true, NewRepositories: "maybe"}}, Actor{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("unknown new_repositories: %v", err)
	}
}

func TestUpdateTrustConfigAllProjectsRefusedOnGitlabCom(t *testing.T) {
	tenant := shared.NewID()
	repo := &keysRepo{}
	svc := NewService(Deps{Repo: repo, Audit: &recordingAuditor{}}, Config{}, nil)
	ctx := context.Background()
	c, err := svc.CreateTrustConfig(ctx, tenant, TrustConfigInput{Name: "com", Provider: "gitlab",
		Rules: cirun.Rules{Owners: []string{"acme"}}}, Actor{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpdateTrustConfig(ctx, tenant, c.ID, TrustConfigInput{Name: "com", Issuer: c.Issuer,
		Rules: cirun.Rules{Owners: []string{"acme"}, AllRepositories: true}}, Actor{})
	if err == nil || repo.stored.Rules.AllRepositories {
		t.Fatalf("all projects on gitlab.com accepted: %v", err)
	}
}
