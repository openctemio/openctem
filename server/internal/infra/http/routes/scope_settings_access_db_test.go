package routes

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scangov"
)

// The scope settings decide for the whole organization what joins the scope
// by itself, so a limited member who may approve does not change them.
func TestScopeSettings_NeedFullAccess_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	mode.mode = scangov.ModeOff
	for u, want := range map[policyUser]string{w.limited: "none", w.full: "all", w.admin: "all"} {
		var got struct {
			Access string `json:"change_access"`
		}
		w.answer(t, u, http.MethodGet, "/api/v1/scope/settings", "", &got)
		if got.Access != want {
			t.Errorf("change_access = %q, want %q", got.Access, want)
		}
	}
	code, body := w.do(w.limited, http.MethodPut, "/api/v1/scope/settings", `{"address_auto_add":"auto_strong"}`)
	if code != http.StatusForbidden || !strings.Contains(body, "SCOPE_SETTINGS_NEED_FULL_ACCESS") {
		t.Fatalf("limited member = %d %s", code, body)
	}
}
