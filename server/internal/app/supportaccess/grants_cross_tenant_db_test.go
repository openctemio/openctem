package supportaccess_test

import (
	"context"
	"errors"
	"testing"

	dom "github.com/openctemio/openctem/server/pkg/domain/supportaccess"
)

// The organization's support-access pages (GET /organization/support-access/
// grants and /active, DELETE /grants/{id}) take the tenant from the caller's
// token. Another organization must see none of this organization's grants,
// not even through the banner list every member reads, and cannot revoke one
// by id. Requires DATABASE_URL.
func TestSupportAccessGrants_OtherTenantSeesAndRevokesNothing_DB(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	g := f.grant(t, f.support, nil, 4)

	if own, err := f.svc.ListGrants(ctx, f.tenant); err != nil || len(own) != 1 {
		t.Fatalf("own list: %d grants, %v", len(own), err)
	}
	if active, err := f.svc.ActiveGrants(ctx, f.tenant); err != nil || len(active) != 1 {
		t.Fatalf("own active: %d grants, %v", len(active), err)
	}

	list, err := f.svc.ListGrants(ctx, f.other)
	if err != nil {
		t.Fatalf("other list: %v", err)
	}
	for _, x := range list {
		if x.ID == g.ID || x.TenantID == f.tenant {
			t.Fatalf("another organization lists this grant: %+v", x)
		}
	}
	active, err := f.svc.ActiveGrants(ctx, f.other)
	if err != nil {
		t.Fatalf("other active: %v", err)
	}
	for _, x := range active {
		if x.ID == g.ID || x.TenantID == f.tenant {
			t.Fatalf("another organization's banner shows this grant: %+v", x)
		}
	}

	// Revoking by id from the other organization is "not found" and leaves
	// the grant live.
	if _, err := f.svc.RevokeGrant(ctx, f.other, g.ID, f.owner, "owner@example.com", client); !errors.Is(err, dom.ErrGrantNotFound) {
		t.Fatalf("revoke from another organization: %v", err)
	}
	if active, _ := f.svc.ActiveGrants(ctx, f.tenant); len(active) != 1 {
		t.Fatalf("grant no longer active after a foreign revoke: %d", len(active))
	}
}
