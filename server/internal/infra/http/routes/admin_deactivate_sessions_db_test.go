package routes

// Deactivating a platform administrator ends their console sessions in the
// same act, over the real console routes and a migrated database: none is
// left to list, and activating the administrator again brings none back.

import (
	"context"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

func (c *consoleAdmin) openSessions() (n int) {
	c.h.t.Helper()
	if err := c.h.db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM admin_sessions WHERE admin_id = $1`, c.a.ID().String()).Scan(&n); err != nil {
		c.h.t.Fatal(err)
	}
	return n
}

func TestAdminDeactivationEndsSessions_DB(t *testing.T) {
	h := newChainHarness(t, withRosterReason)
	owner := h.newAdmin(admin.AdminRoleSuperAdmin)
	owner.verify()
	owner.autoStepUp = true
	target := h.newAdmin(admin.AdminRoleOpsAdmin)
	target.verify()

	const me = "/api/v1/admin/auth/validate"
	update := func(body map[string]any) {
		t.Helper()
		if code, b := owner.do(http.MethodPatch, "/api/v1/admin/users/"+target.a.ID().String(), body, true); code != http.StatusOK {
			t.Fatalf("update %v: %d %s", body, code, b)
		}
	}
	if code, b := target.do(http.MethodGet, me, nil, false); code != http.StatusOK {
		t.Fatalf("signed in: %d %s", code, b)
	}

	update(map[string]any{"name": "Renamed"})
	if target.openSessions() == 0 {
		t.Fatal("a change that keeps the administrator active keeps their sessions")
	}

	update(map[string]any{"is_active": false})
	if n := target.openSessions(); n != 0 {
		t.Errorf("%d sessions left after the deactivation, want none", n)
	}
	if owner.openSessions() == 0 {
		t.Error("another administrator's session ended")
	}

	update(map[string]any{"is_active": true})
	if code, b := target.do(http.MethodGet, me, nil, false); code != http.StatusUnauthorized {
		t.Errorf("the session from before the deactivation answers %d %s, want 401", code, b)
	}
}
