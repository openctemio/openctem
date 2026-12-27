package adminapproval_test

// An approval lapses when the person who asked or the person who approved is
// no longer an active platform owner at the moment it is used, for every
// protected action. A lapsed approval is not spent: the answer is the normal
// "approval required".

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

func TestApprovalLapsesWhenAnOwnerIsGone_DB(t *testing.T) {
	ctx := context.Background()
	target := "email:lapse@example.com"
	setup := func(t *testing.T) (h *harness, req, approver *admin.AdminUser) {
		t.Helper()
		h = newHarness(t)
		req = h.addAdmin(admin.AdminRoleSuperAdmin, true, false)
		approver = h.addAdmin(admin.AdminRoleSuperAdmin, true, false)
		h.addAdmin(admin.AdminRoleSuperAdmin, true, false) // a third owner keeps approvals on
		a, err := h.svc.Request(ctx, req, admin.ApprovalGrantSuperAdmin, target, "need a lead", client)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.svc.Approve(ctx, approver, a.ID, "", client); err != nil {
			t.Fatal(err)
		}
		return h, req, approver
	}
	use := func(h *harness, req *admin.AdminUser) error {
		_, err := h.svc.Require(ctx, h.reload(req.ID().String()), admin.ApprovalGrantSuperAdmin, target, "", client)
		return err
	}
	stillSpendable := func(t *testing.T, h *harness) {
		t.Helper()
		var n int
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_approvals WHERE consumed_at IS NULL AND decision = 'approved'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("the lapsed approval was spent or lost: %d %v", n, err)
		}
	}
	for _, c := range []struct {
		name   string
		ending string // SQL that ends the approver's or requester's standing
		who    func(req, approver *admin.AdminUser) string
	}{
		{"approver deactivated", `UPDATE admin_users SET is_active = false WHERE id = $1`, func(_, a *admin.AdminUser) string { return a.ID().String() }},
		{"approver demoted", `UPDATE admin_users SET role = 'readonly' WHERE id = $1`, func(_, a *admin.AdminUser) string { return a.ID().String() }},
		{"approver made an emergency account", `UPDATE admin_users SET is_break_glass = true WHERE id = $1`, func(_, a *admin.AdminUser) string { return a.ID().String() }},
		{"requester deactivated", `UPDATE admin_users SET is_active = false WHERE id = $1`, func(r, _ *admin.AdminUser) string { return r.ID().String() }},
		{"requester demoted", `UPDATE admin_users SET role = 'readonly' WHERE id = $1`, func(r, _ *admin.AdminUser) string { return r.ID().String() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, req, approver := setup(t)
			// Intact: the approval is good (checked on a copy of the same state below).
			if _, err := h.db.ExecContext(context.Background(), c.ending, c.who(req, approver)); err != nil {
				t.Fatal(err)
			}
			requireApproval(t, use(h, req))
			stillSpendable(t, h)
		})
	}
	t.Run("both still owners", func(t *testing.T) {
		h, req, _ := setup(t)
		if err := use(h, req); err != nil {
			t.Fatalf("a good approval was refused: %v", err)
		}
		requireApproval(t, use(h, req)) // single use
	})
	t.Run("an approver who comes back", func(t *testing.T) {
		h, req, approver := setup(t)
		if _, err := h.db.ExecContext(context.Background(), `UPDATE admin_users SET is_active = false WHERE id = $1`, approver.ID().String()); err != nil {
			t.Fatal(err)
		}
		requireApproval(t, use(h, req))
		if _, err := h.db.ExecContext(context.Background(), `UPDATE admin_users SET is_active = true WHERE id = $1`, approver.ID().String()); err != nil {
			t.Fatal(err)
		}
		if err := use(h, req); err != nil {
			t.Fatalf("approval within its 24 hours after the approver is back: %v", err)
		}
	})
}
