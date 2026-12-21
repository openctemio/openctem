package findingimport

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeGroups struct {
	tenant, group shared.ID
	members       map[shared.ID]bool
}

func (f fakeGroups) FilterGroupAssetIDs(_ context.Context, tenantID, groupID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	if tenantID != f.tenant || groupID != f.group {
		return nil, nil
	}
	var out []shared.ID
	for _, id := range ids {
		if f.members[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

func (f fakeGroups) GroupInTenant(_ context.Context, tenantID, groupID shared.ID) (bool, error) {
	return tenantID == f.tenant && groupID == f.group, nil
}

// The worker takes an import key's access and limits from the key itself,
// never from the stored envelope, and an import key never closes findings
// nor requests false positives.
func TestCurrentKey_ImportKeyLimitsComeFromTheKey(t *testing.T) {
	ctx := context.Background()
	tid := shared.NewID()
	gid := shared.NewID()
	key := keyWith(t, tid, false, "findings:write", "assets:write", "assets:import", "findings:read")
	key.SetImportAccess(&gid, "ctis")

	s := &Service{}
	s.SetRights(fakeKeys{key: key}, fakePerms{held: true})
	env := &Envelope{
		CanApprove: true, CoverageAll: true, CoverageVerify: true, CoverageIDs: []string{shared.NewID().String()},
		// A forged envelope claiming no limit is overwritten.
		Caller: Caller{APIKey: true, APIKeyID: key.ID().String(), ImportOnly: false, ImportGroupID: ""},
	}
	if err := s.currentKey(ctx, tid, env); err != nil {
		t.Fatal(err)
	}
	if !env.Caller.ImportOnly || env.Caller.ImportGroupID != gid.String() || env.Caller.APIKeyName != "ci" {
		t.Fatalf("caller = %+v, want the key's import access, group and name", env.Caller)
	}
	if env.CanApprove || env.CoverageAll || env.CoverageVerify || len(env.CoverageIDs) != 0 {
		t.Fatalf("an import key must not close or approve: %+v", env)
	}

	// A read key's envelope claiming import access is reset.
	read := keyWith(t, tid, false, "findings:read")
	s.SetRights(fakeKeys{key: read}, fakePerms{held: true})
	env = &Envelope{Caller: Caller{APIKey: true, APIKeyID: read.ID().String(), ImportOnly: true, ImportGroupID: gid.String()}}
	if err := s.currentKey(ctx, tid, env); err != nil {
		t.Fatal(err)
	}
	if env.Caller.ImportOnly || env.Caller.ImportGroupID != "" {
		t.Fatalf("read key caller = %+v, want no import access", env.Caller)
	}
}

func TestWithImportKeys_ScopeOfAnImportKey(t *testing.T) {
	ctx := context.Background()
	tid, gid := shared.NewID(), shared.NewID()
	in, out := shared.NewID(), shared.NewID()
	groups := fakeGroups{tenant: tid, group: gid, members: map[shared.ID]bool{in: true}}
	baseCalled := false
	base := func(context.Context, shared.ID, Caller) (ingest.ActorScope, ingest.ActorScope, error) {
		baseCalled = true
		return nil, nil, nil
	}
	resolve := WithImportKeys(base, groups)

	t.Run("no group: unrestricted import, closes nothing", func(t *testing.T) {
		actor, coverage, err := resolve(ctx, tid, Caller{APIKey: true, ImportOnly: true})
		if err != nil || actor != nil || coverage == nil {
			t.Fatalf("actor=%v coverage=%v err=%v", actor, coverage, err)
		}
		if got, _ := coverage.AssetsInScope(ctx, []shared.ID{in, out}); len(got) != 0 {
			t.Fatalf("coverage admits %v, want nothing", got)
		}
	})
	t.Run("group: only its assets", func(t *testing.T) {
		actor, _, err := resolve(ctx, tid, Caller{APIKey: true, ImportOnly: true, ImportGroupID: gid.String()})
		if err != nil || actor == nil {
			t.Fatalf("actor=%v err=%v", actor, err)
		}
		got, err := actor.AssetsInScope(ctx, []shared.ID{in, out})
		if err != nil || len(got) != 1 || got[0] != in {
			t.Fatalf("admitted %v (%v), want only the group's asset", got, err)
		}
	})
	t.Run("group of another tenant or gone: refused", func(t *testing.T) {
		_, _, err := resolve(ctx, shared.NewID(), Caller{APIKey: true, ImportOnly: true, ImportGroupID: gid.String()})
		if !errors.Is(err, ErrImportGroupGone) || !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("err = %v, want ErrImportGroupGone", err)
		}
		_, _, err = resolve(ctx, tid, Caller{APIKey: true, ImportOnly: true, ImportGroupID: "not-a-uuid"})
		if !errors.Is(err, ErrImportGroupGone) {
			t.Fatalf("bad group id: err = %v", err)
		}
	})
	t.Run("group limit without a filter fails closed", func(t *testing.T) {
		_, _, err := WithImportKeys(base, nil)(ctx, tid, Caller{ImportOnly: true, ImportGroupID: gid.String()})
		if err == nil {
			t.Fatal("want an error")
		}
	})
	t.Run("other callers use the data scope", func(t *testing.T) {
		baseCalled = false
		if _, _, err := resolve(ctx, tid, Caller{APIKey: true}); err != nil || !baseCalled {
			t.Fatalf("base not used (err %v)", err)
		}
	})
}
