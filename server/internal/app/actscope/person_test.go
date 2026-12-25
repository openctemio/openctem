package actscope

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type callerKey struct{}

// callerEnforcer acts for the caller of the context before the stored person,
// as the real one does.
type callerEnforcer struct{ sees map[string]shared.ID }

func (callerEnforcer) HasActor(ctx context.Context) bool { return ctx.Value(callerKey{}) != nil }

func (e callerEnforcer) CanActOnAssets(ctx context.Context, _ shared.ID, person *shared.ID, _ []shared.ID) (func(shared.ID) bool, bool, error) {
	who, _ := ctx.Value(callerKey{}).(string)
	if who == "" && person != nil {
		who = person.String()
	}
	if who == "admin" {
		return func(shared.ID) bool { return true }, true, nil
	}
	return func(id shared.ID) bool { return e.sees[who] == id }, false, ctx.Err()
}

// A question about a stored person is never answered with the access of the
// caller who asks it.
func TestCheckPerson_IgnoresTheCaller(t *testing.T) {
	tenant, person, theirs, other := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	c := New(callerEnforcer{sees: map[string]shared.ID{person.String(): theirs}}, tenantAssets{}, tenantTargets{}, tenantRoots{})
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerKey{}, "admin"))

	if r, err := c.RestrictedPerson(ctx, tenant, person); err != nil || !r {
		t.Fatalf("restricted = %v, %v", r, err)
	}
	d, err := c.CheckPerson(ctx, person, Input{TenantID: tenant, AssetIDs: []shared.ID{theirs, other}})
	if err != nil || d.RefusedAssets[theirs] || !d.RefusedAssets[other] {
		t.Fatalf("decision %+v, %v", d, err)
	}
	if _, err := c.CheckPerson(ctx, shared.ID{}, Input{TenantID: tenant}); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("nobody: %v", err)
	}
	cancel()
	if _, err := c.CheckPerson(ctx, person, Input{TenantID: tenant}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled request goes on: %v", err)
	}
}
