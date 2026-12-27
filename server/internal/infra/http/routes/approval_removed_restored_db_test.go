package routes

// An approval counts only while both the person who asked and the person who
// approved are active platform owners when it is spent. Over the real console
// routes and a migrated database: the approver is deactivated through the
// roster route (a protected change with an approval of its own), the first
// approval then does not work and is not spent, and after the approver is
// reactivated (again with an approval) it works once.

import (
	"context"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestApproval_RemovedAndRestored_DB(t *testing.T) {
	var svc *adminapproval.Service
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, console *adminconsole.Service) {
		withRosterReason(hs, db, console)
		svc = adminapproval.NewService(postgres.NewAdminApprovalRepository(db), postgres.NewAdminRepository(db),
			postgres.NewAuditLogRepository(db), logger.NewNop())
		hs.AdminConsole.WithApprovals(svc)
		hs.AdminUser.WithApprovals(svc)
	})
	ctx := context.Background()
	// A is signed in. B (the approver) and C (who approves the roster changes)
	// are active owners the test approves for in process, so the console's
	// sign-in limiter is not used up.
	a := h.newAdmin(admin.AdminRoleSuperAdmin)
	a.verify()
	a.autoStepUp = true
	b := h.rosterTarget(admin.AdminRoleSuperAdmin)
	c := h.rosterTarget(admin.AdminRoleSuperAdmin)
	target := h.rosterTarget(admin.AdminRoleOpsAdmin)
	t.Cleanup(func() {
		h.exec(`DELETE FROM admin_approvals WHERE requested_by = $1`, a.a.ID().String())
	})

	ask := func(action admin.ApprovalAction, subject string, approver *admin.AdminUser) shared.ID {
		t.Helper()
		ap, err := svc.Request(ctx, a.a, action, subject, "ticket 42", adminconsole.ClientInfo{})
		if err != nil {
			t.Fatalf("request %s: %v", action, err)
		}
		if _, err := svc.Approve(ctx, approver, ap.ID, "", adminconsole.ClientInfo{}); err != nil {
			t.Fatalf("approve %s: %v", action, err)
		}
		return ap.ID
	}
	reset := func() (int, string) {
		return a.do(http.MethodPost, "/api/v1/admin/users/"+target.ID().String()+"/reset-credentials",
			map[string]string{"reason": "lost phone, ticket 42"}, true)
	}
	setActive := func(active bool) func() (int, string) {
		return func() (int, string) {
			return a.do(http.MethodPatch, "/api/v1/admin/users/"+b.ID().String(),
				map[string]any{"is_active": active, "reason": "roster change, ticket 43"}, true)
		}
	}
	spent := func(id shared.ID) bool {
		var n int
		if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM admin_approvals WHERE id = $1 AND consumed_at IS NOT NULL`, id.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	required := func(what string, call func() (int, string)) {
		t.Helper()
		if code, body := call(); code != http.StatusPreconditionRequired {
			t.Fatalf("%s: %d %s, want 428", what, code, body)
		}
	}

	// B approves A's action.
	required("without an approval", reset)
	first := ask(admin.ApprovalResetCredentials, "admin:"+target.ID().String(), b)

	// B is deactivated, which needs C's approval.
	required("deactivating the approver without an approval", setActive(false))
	ask(admin.ApprovalRevokeSuperAdmin, "admin:"+b.ID().String(), c)
	if code, body := setActive(false)(); code != http.StatusOK {
		t.Fatalf("deactivate the approver: %d %s", code, body)
	}

	// The approval does not count, and it is not spent.
	required("with the approver gone", reset)
	if spent(first) {
		t.Fatal("a lapsed approval was spent")
	}

	// Restoring B needs C's approval too; until then nothing changes.
	required("restoring the approver without an approval", setActive(true))
	required("with the approver still gone", reset)
	ask(admin.ApprovalGrantSuperAdmin, "admin:"+b.ID().String(), c)
	if code, body := setActive(true)(); code != http.StatusOK {
		t.Fatalf("restore the approver: %d %s", code, body)
	}

	// The first approval works, once.
	if code, body := reset(); code != http.StatusNoContent {
		t.Fatalf("with the approver back: %d %s", code, body)
	}
	if !spent(first) {
		t.Fatal("the approval was not spent")
	}
	required("a second try on the same approval", reset)
}
