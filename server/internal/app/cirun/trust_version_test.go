package cirun

// Optimistic concurrency on trust configuration changes: a change made from
// a version that is no longer the stored one is refused (409 on the API)
// instead of silently undoing the other change.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// versionRepo stores one configuration and, like the database, refuses an
// update whose UpdatedAt is not the stored version.
type versionRepo struct {
	keysRepo
	// beforeUpdate runs inside UpdateTrustConfig before the version check:
	// a change landing between the service's read and its write.
	beforeUpdate func()
}

func (r *versionRepo) UpdateTrustConfig(_ context.Context, c *cirun.TrustConfig) error {
	if r.beforeUpdate != nil {
		f := r.beforeUpdate
		r.beforeUpdate = nil
		f()
	}
	if r.stored == nil || r.stored.TenantID != c.TenantID || r.stored.ID != c.ID {
		return cirun.ErrTrustConfigNotFound
	}
	if !r.stored.UpdatedAt.Equal(c.UpdatedAt) {
		return cirun.ErrTrustConfigChanged
	}
	cp := *c
	cp.UpdatedAt = r.stored.UpdatedAt.Add(time.Microsecond)
	r.stored = &cp
	c.UpdatedAt = cp.UpdatedAt
	return nil
}

func (r *versionRepo) TokenRefusal(_ context.Context, tenantID, _ shared.ID) (*cirun.TokenRefusal, error) {
	if r.stored == nil || r.stored.TenantID != tenantID {
		return nil, shared.ErrNotFound
	}
	return &cirun.TokenRefusal{Repository: "acme/api", Ref: "release/1", Issuer: r.stored.Issuer,
		Configs: []cirun.RefusalConfig{{ID: r.stored.ID.String(), Code: cirun.RefuseRef}}}, nil
}

func (r *versionRepo) DropOwnerPins(context.Context, shared.ID, shared.ID, cirun.OwnerPinKeep) (int64, error) {
	return 0, nil
}

func (r *versionRepo) RevokeTrustConfigPipelines(context.Context, shared.ID, shared.ID, time.Time) (int64, error) {
	return 0, nil
}

func newVersionFixture(t *testing.T) (*Service, *versionRepo, *cirun.TrustConfig, shared.ID) {
	t.Helper()
	tenant := shared.NewID()
	repo := &versionRepo{}
	svc := NewService(Deps{Repo: repo, Audit: &recordingAuditor{}}, Config{}, nil)
	c, err := svc.CreateTrustConfig(context.Background(), tenant, TrustConfigInput{Name: "gl", Provider: "gitlab",
		Issuer: "https://gitlab.example.com", Rules: cirun.Rules{Owners: []string{"acme"}}}, Actor{})
	if err != nil {
		t.Fatal(err)
	}
	return svc, repo, c, tenant
}

func TestUpdateTrustConfigRefusesStaleVersion(t *testing.T) {
	svc, repo, c, tenant := newVersionFixture(t)
	ctx := context.Background()
	opened := c.UpdatedAt

	// Someone else saves first (from the version both opened).
	other := TrustConfigInput{Name: "gl", Issuer: c.Issuer, Rules: cirun.Rules{Owners: []string{"acme", "labs"}},
		ExpectedUpdatedAt: &opened}
	if _, err := svc.UpdateTrustConfig(ctx, tenant, c.ID, other, Actor{}); err != nil {
		t.Fatalf("first save: %v", err)
	}
	// This save was made from the old version: refused, nothing changes.
	mine := TrustConfigInput{Name: "renamed", Issuer: c.Issuer, Rules: cirun.Rules{Owners: []string{"acme"}},
		ExpectedUpdatedAt: &opened}
	_, err := svc.UpdateTrustConfig(ctx, tenant, c.ID, mine, Actor{})
	if !errors.Is(err, cirun.ErrTrustConfigChanged) || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale save: %v, want ErrTrustConfigChanged (a conflict)", err)
	}
	if repo.stored.Name != "gl" || len(repo.stored.Rules.Owners) != 2 {
		t.Fatalf("stale save changed the configuration: %+v", repo.stored)
	}
	// From the current version it applies.
	now := repo.stored.UpdatedAt
	mine.ExpectedUpdatedAt = &now
	got, err := svc.UpdateTrustConfig(ctx, tenant, c.ID, mine, Actor{})
	if err != nil || got.Name != "renamed" {
		t.Fatalf("current save: %+v %v", got, err)
	}
	if !got.UpdatedAt.After(now) {
		t.Fatalf("version did not move: %v -> %v", now, got.UpdatedAt)
	}
}

// Another tenant's caller learns nothing: not found, never "changed", even
// with a matching version.
func TestUpdateTrustConfigVersionCrossTenant(t *testing.T) {
	svc, repo, c, _ := newVersionFixture(t)
	v := c.UpdatedAt
	_, err := svc.UpdateTrustConfig(context.Background(), shared.NewID(), c.ID, TrustConfigInput{Name: "x", Issuer: c.Issuer,
		Rules: cirun.Rules{Owners: []string{"evil"}}, ExpectedUpdatedAt: &v}, Actor{})
	if !errors.Is(err, shared.ErrNotFound) || errors.Is(err, cirun.ErrTrustConfigChanged) {
		t.Fatalf("cross-tenant: %v, want not found", err)
	}
	if repo.stored.Name != "gl" {
		t.Fatal("cross-tenant change applied")
	}
}

// A one-click "allow" computes the rules from the version it read: a change
// landing before its write makes it fail rather than drop that change.
func TestAllowDoesNotUndoConcurrentChange(t *testing.T) {
	svc, repo, c, tenant := newVersionFixture(t)
	repo.beforeUpdate = func() {
		cp := *repo.stored
		cp.Rules.Environments = []string{"production"}
		cp.UpdatedAt = cp.UpdatedAt.Add(time.Second)
		repo.stored = &cp
	}
	_, _, _, err := svc.AllowInTrustConfig(context.Background(), tenant, c.ID, shared.NewID(), Actor{})
	if !errors.Is(err, cirun.ErrTrustConfigChanged) {
		t.Fatalf("allow after a concurrent change: %v, want ErrTrustConfigChanged", err)
	}
	if got := repo.stored.Rules; len(got.Environments) != 1 || len(got.Refs) != 0 {
		t.Fatalf("concurrent change lost or allow applied: %+v", got)
	}
}
