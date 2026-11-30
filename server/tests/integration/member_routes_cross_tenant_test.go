package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The member routes that take a membership id (PATCH /tenants/{t}/members/
// {id}, suspend, reactivate, and /organization/members/{id}/access-report,
// offboard and erase) resolve it inside the caller's tenant. The owner of
// another organization who knows the id gets not found from every one of
// them (the handler's 404), and the membership is left as it was.
func TestMemberRoutes_MembershipOfAnotherOrganizationIsNotFound(t *testing.T) {
	f := newLifecycleFixture(t)
	ctx := context.Background()
	foreignOwner := createTestUser(t, f.db, "xt-owner-"+shared.NewID().String()+"@example.com", "XT owner")
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, foreignOwner.String())
	})
	createTestMembership(t, f.db, f.otherTID, foreignOwner, "owner")
	other := audit.AuditContext{TenantID: f.otherTID.String(), ActorID: foreignOwner.String(), ActorEmail: "xt-owner@example.com"}
	id := f.mshipID.String()

	notFound := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s with another organization's membership id: want not found, got %v", what, err)
		}
	}
	_, err := f.svc.GetMemberAccessReport(ctx, id, other)
	notFound("access report", err)
	_, err = f.svc.UpdateMemberRole(ctx, id, tenant.UpdateMemberRoleInput{Role: "admin"}, other)
	notFound("role change", err)
	notFound("suspend", f.svc.SuspendMember(ctx, id, other))
	notFound("reactivate", f.svc.ReactivateMember(ctx, id, other))
	_, err = f.svc.OffboardMember(ctx, id, tenant.OffboardMemberInput{UnassignFindings: true}, other)
	notFound("offboard", err)
	notFound("erase", f.svc.EraseMemberPersonalData(ctx, id, other))

	tid := f.tenantID.String()
	if got := f.str(t, `SELECT status FROM tenant_members WHERE id = $1 AND tenant_id = $2`, id, tid); got != "active" {
		t.Fatalf("membership status changed to %q by another organization", got)
	}
	if got := f.str(t, `SELECT role FROM tenant_members WHERE id = $1 AND tenant_id = $2`, id, tid); got != "member" {
		t.Fatalf("membership role changed to %q by another organization", got)
	}
	if got := f.count(t, `SELECT count(*) FROM api_keys WHERE id = $1 AND status = 'active'`, f.keyID.String()); got != 1 {
		t.Fatalf("the member's key was revoked by another organization")
	}
}
