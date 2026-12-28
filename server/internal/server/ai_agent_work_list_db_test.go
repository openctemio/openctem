package server

// Work for one's own AI agent and the list of who can use AI
// (docs/specs/agent-work.md, docs/specs/ai-access-list.md): who is not on the
// list gives nothing and has nothing taken, whatever their role allows.

import (
	"net/http"
	"strings"
	"testing"

	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
)

func TestAIAgentWork_OnlyForWhoCanUseAI(t *testing.T) {
	r := newWorkRig(t)
	beside := r.ready("member")
	for _, role := range []string{"member", "admin", "owner"} {
		t.Run(role, func(t *testing.T) {
			a, f := r.ready(role), r.finding()
			work := r.give1(a, kindCheck, nil, f).WorkID
			others := r.give1(beside, kindCheck, nil, r.finding()).WorkID
			// Without the list wired into the server this sweep is an error.
			r.mustSweep()
			r.wantWaiting(work)

			r.useAI(r.tenantA, r.userA, aiaccessdom.None, a.id)
			t.Run("gives nothing", func(t *testing.T) {
				free := r.finding()
				code, out := r.giveRaw(a, a.client, kindCheck, nil, free)
				if code != http.StatusForbidden || !strings.Contains(out, "AI_ACCESS_REQUIRED") {
					t.Errorf("give: %d %.300s; want 403 AI_ACCESS_REQUIRED", code, out)
				}
				if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE finding_id = $1`, free); n != 0 {
					t.Errorf("%d pieces of work were made", n)
				}
			})
			t.Run("the agent reaches nothing", func(t *testing.T) {
				if code, out := r.appCall(a.mcpPerson, "get_finding", map[string]any{"finding_id": f}); code != http.StatusForbidden {
					t.Errorf("the agent's call: %d %.300s; want 403", code, out)
				}
			})
			// Held work ends. The helpers report to the test as a whole.
			r.mustSweep()
			r.wantStopped(work, "no_access")
			r.wantAudit(work, "no_access")
			r.wantWaiting(others)

			r.useAI(r.tenantA, r.userA, aiaccessdom.Use, a.id)
			t.Run("again with the list", func(t *testing.T) {
				if g := r.give1(a, kindCheck, nil, r.finding()); g.Outcome != outcomeMade {
					t.Errorf("%+v", g)
				}
			})
		})
	}
}
