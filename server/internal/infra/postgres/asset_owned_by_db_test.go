package postgres

// owned_by=me on the asset list (server/docs/specs/assets-i-own.md) against
// a migrated database: only the acting person's primary and secondary
// owner rows count (not a group's, not stakeholder or informed); the same
// filter means whoever reads it; another organization's ownership never
// matches; a private program's asset stays hidden; a removed owner no
// longer sees the asset; the total agrees with the rows. Requires
// DATABASE_URL.

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

func TestAssetListOwnedByMe(t *testing.T) {
	fx := seedPrivateProgram(t)
	ctx := context.Background()
	db, tenant := fx.db, fx.tenant
	repo := NewAssetRepository(fx.pdb)

	addAsset := func(tid shared.ID, name string) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, id.String(), tid.String(), name)
		return id
	}
	own := func(assetID, user shared.ID, kind string) {
		t.Helper()
		mustExec(t, db, `INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, $3)`, assetID.String(), user.String(), kind)
	}

	// A = the administrator: primary on own, secondary on shared1, primary
	// on the private program's asset, informed on one more, and a group of
	// A's owns another. B = the program member owns one asset.
	a, b := fx.admin, fx.member
	informed := addAsset(tenant, "informed.own"+fx.suffix+".example")
	byGroup := addAsset(tenant, "group.own"+fx.suffix+".example")
	bOwns := addAsset(tenant, "b.own"+fx.suffix+".example")
	own(fx.own, a, "primary")
	own(fx.shared1, a, "secondary")
	own(fx.hidden, a, "primary")
	own(informed, a, "informed")
	own(bOwns, b, "primary")
	group := shared.NewID()
	mustExec(t, db, `INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'owners', $3)`, group.String(), tenant.String(), "ob-"+group.String()[:8])
	mustExec(t, db, `INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, group.String(), a.String())
	mustExec(t, db, `INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`, byGroup.String(), group.String())
	// A also owns an asset in another organization.
	mustExec(t, db, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, a.String(), fx.other.String())
	own(fx.foreign, a, "primary")

	enf := datascope.New(NewDataScopeRepository(fx.pdb), func(context.Context) datascope.Caller { return datascope.Caller{} }, nil)
	list := func(user shared.ID, isAdmin bool) ([]shared.ID, int64) {
		t.Helper()
		sc, err := enf.ResolveFor(ctx, tenant, datascope.Caller{UserID: user.String(), IsAdmin: isAdmin})
		if err != nil || sc == nil {
			t.Fatalf("scope: %+v %v", sc, err)
		}
		actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user, IsAdmin: isAdmin, Scope: sc})
		if err != nil {
			t.Fatal(err)
		}
		spec, err := filterspec.ParseValues(url.Values{"owned_by": {"me"}}, assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			t.Fatalf("owned_by=me: %v", err)
		}
		w, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		res, err := repo.ListWhere(ctx, asset.WhereQuery{Where: w, PerPage: 50})
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]shared.ID, 0, len(res.Data))
		for _, x := range res.Data {
			ids = append(ids, x.ID())
		}
		slices.SortFunc(ids, func(x, y shared.ID) int { return strings.Compare(x.String(), y.String()) })
		return ids, res.Total
	}
	want := func(v ...shared.ID) []shared.ID {
		slices.SortFunc(v, func(x, y shared.ID) int { return strings.Compare(x.String(), y.String()) })
		return v
	}

	// R1, R2: own and shared1 only. Not informed, not the group's, not the
	// hidden program asset, not the other organization's.
	got, total := list(a, true)
	if !slices.Equal(got, want(fx.own, fx.shared1)) || total != 2 {
		t.Fatalf("A's assets = %v (total %d), want own and shared1", got, total)
	}

	// R9: the same filter read by B means B.
	got, total = list(b, false)
	if !slices.Equal(got, want(bOwns)) || total != 1 {
		t.Fatalf("B's assets = %v (total %d), want only B's", got, total)
	}

	// Ownership removed: the asset leaves A's list and count.
	mustExec(t, db, `DELETE FROM asset_owners WHERE asset_id = $1 AND user_id = $2`, fx.own.String(), a.String())
	got, total = list(a, true)
	if !slices.Equal(got, want(fx.shared1)) || total != 1 {
		t.Fatalf("after removal A's assets = %v (total %d), want shared1", got, total)
	}
}
