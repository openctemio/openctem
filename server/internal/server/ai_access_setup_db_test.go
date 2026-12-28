package server

import (
	"encoding/json"
	"net/http"
	"testing"

	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
)

// The AI setup says how far who asks may use AI, on its own route and with the
// session: the page offers AI by it. The handler the server really builds has to know
// the list; without it the field is left out and nothing says so.
func TestAIAccess_SetupSaysHowFarYouMay_DB(t *testing.T) {
	h := newXOStack(t)
	says := func(token, want string) {
		t.Helper()
		var setup struct {
			YourRole *string `json:"your_role"`
		}
		var session struct {
			AIConfig struct {
				YourRole *string `json:"your_role"`
			} `json:"ai_config"`
		}
		for path, out := range map[string]any{"/api/v1/findings/ai-triage/config": &setup, "/api/v1/me/bootstrap": &session} {
			code, body := h.call(token, http.MethodGet, path, nil)
			if err := json.Unmarshal([]byte(body), out); err != nil || code != http.StatusOK {
				t.Fatalf("%s: %d %v %.300s", path, code, err, body)
			}
		}
		for where, got := range map[string]*string{"the setup": setup.YourRole, "the session": session.AIConfig.YourRole} {
			if got == nil {
				t.Errorf("%s does not say it", where)
			} else if *got != want {
				t.Errorf("%s says %q, want %q", where, *got, want)
			}
		}
	}
	says(h.tokenA, "none")
	h.useAI(h.tenantA, h.userA, aiaccessdom.Use, h.userA)
	says(h.tokenA, "use")
	says(h.tokenB, "none")
	h.useAI(h.tenantA, h.userA, aiaccessdom.Work, h.userA)
	says(h.tokenA, "work")
	h.useAI(h.tenantA, h.userA, aiaccessdom.None, h.userA)
	says(h.tokenA, "none")
}
