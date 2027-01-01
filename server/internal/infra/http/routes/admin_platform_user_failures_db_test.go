package routes

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// The console's user page: the failures that still count, and when and why
// the last counted one happened
// (docs/specs/sign-in-with-the-right-password.md, R14).
func TestAdminPlatformUser_FailedSignIns_DB(t *testing.T) {
	h := newPlatformUsersHarness(t)
	uid, _ := h.supportUser(h.organization(0))
	path := "/api/v1/admin/platform-users/" + uid
	type answer struct {
		Locked   bool       `json:"locked"`
		Until    *time.Time `json:"locked_until"`
		Failed   int        `json:"failed_logins"`
		LastAt   *time.Time `json:"last_failed_login_at"`
		LastWhy  string     `json:"last_failed_login_reason"`
		Verified bool       `json:"email_verified"`
	}

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	if code, _ := reader.do(http.MethodGet, path, nil, false); code != http.StatusForbidden {
		t.Fatalf("a read-only administrator read the account: %d", code)
	}

	c := h.newAdmin(admin.AdminRoleOpsAdmin)
	c.verify()
	get := func() (a answer) {
		t.Helper()
		code, body := c.do(http.MethodGet, path, nil, false)
		if code != http.StatusOK {
			t.Fatalf("%d %s", code, body)
		}
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}

	h.exec(`UPDATE users SET failed_login_attempts = 30, locked_until = now() + interval '20 minutes',
		last_failed_login_at = now() - interval '10 minutes', last_failed_login_reason = 'wrong_code' WHERE id = $1`, uid)
	if a := get(); !a.Locked || a.Until == nil || a.Failed != 30 || a.LastAt == nil || a.LastWhy != "wrong_code" {
		t.Fatalf("a locked account: %+v", a)
	}

	// A day after the lock ended one run of the shared count (20) has gone.
	h.exec(`UPDATE users SET locked_until = now() - interval '25 hours', last_failed_login_at = now() - interval '26 hours' WHERE id = $1`, uid)
	if a := get(); a.Locked || a.Failed != 10 {
		t.Fatalf("a day later: %+v, want 10 failures that still count", a)
	}
}
