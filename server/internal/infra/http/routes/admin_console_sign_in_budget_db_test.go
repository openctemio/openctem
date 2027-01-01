package routes

import (
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// Correct console sign-ins from one address do not use up its sign-in limit;
// wrong ones still do.
func TestConsoleSignInBudget_CorrectSignInsDoNotCount_DB(t *testing.T) {
	h := newChainHarness(t)
	a := h.newAdmin(admin.AdminRoleReadonly)
	login := func(password string) int {
		code, _ := a.do(http.MethodPost, "/api/v1/admin/auth/login",
			map[string]string{"email": a.a.Email(), "password": password}, true)
		return code
	}
	for i := range 50 {
		if code := login(chainPassword); code != http.StatusOK {
			t.Fatalf("correct sign-in %d from one address: %d, want 200", i+1, code)
		}
	}
	refused := false
	for range 8 {
		if login("not-the-password") == http.StatusTooManyRequests {
			refused = true
			break
		}
	}
	if !refused {
		t.Fatal("wrong passwords from one address were never limited")
	}
}
