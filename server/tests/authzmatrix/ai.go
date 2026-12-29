//go:build authzmatrix

package authzmatrix

// Who can use AI is a list beside the roles (docs/specs/ai-access-list.md):
// a route behind it needs the permission of the role and its person on the
// list, owners and administrators included. The matrix proves both:
//   - with nobody on the list, every member is refused on these routes with
//     403 AI_ACCESS_REQUIRED;
//   - then every member is put on the list, so role and data scope are
//     tested behind the gate as on any other route.

import "testing"

const codeAIAccessRequired = "AI_ACCESS_REQUIRED"

// aiRoutes are the routes behind the list. POST /api/v1/mcp is behind it too,
// but takes a credential of its own (TestMCPRoute_NeedsAIAccess).
var aiRoutes = map[string]bool{
	"POST /api/v1/agent-work":                              true,
	"POST /api/v1/assistant/conversations":                 true,
	"POST /api/v1/assistant/conversations/{id}/messages":   true,
	"POST /api/v1/findings/ai-checks":                      true,
	"PATCH /api/v1/findings/ai-checks/{id}":                true,
	"POST /api/v1/findings/ai-checks/{id}/claim":           true,
	"POST /api/v1/findings/ai-checks/{id}/reactivate":      true,
	"POST /api/v1/findings/ai-checks/{id}/run":             true,
	"POST /api/v1/findings/ai-checks/{id}/start":           true,
	"POST /api/v1/findings/ai-checks/{id}/trial/additions": true,
	"POST /api/v1/findings/ai-triage":                      true,
	"POST /api/v1/findings/ai-triage/bulk":                 true,
	"POST /api/v1/findings/{id}/ai-triage":                 true,
	"POST /api/v1/findings/{id}/ai/analyze":                true,
}

// proveAIGate runs while nobody is on the list. Every principal tries every
// route behind it. The two owners try every other write too: an owner passes
// every role gate, so a route behind the list that aiRoutes does not name
// fails here.
func (w *world) proveAIGate(t *testing.T, routes []route, m *matrixRun) {
	t.Helper()
	var gated, rest []route
	for _, r := range routes {
		if aiRoutes[r.key()] {
			gated = append(gated, r)
		} else {
			rest = append(rest, r)
		}
	}
	if len(gated) != len(aiRoutes) {
		t.Fatalf("aiRoutes names %d routes, the router has %d of them", len(aiRoutes), len(gated))
	}
	m.run(t, gated, append([]*principal(nil), w.order...), true)
	var owners []*principal
	for _, ten := range w.tenants {
		owners = append(owners, ten.owner)
	}
	m.run(t, rest, owners, true)

	// Every route must have refused somebody for the list: a route that
	// answers before the gate would otherwise pass unproven.
	refused := map[string]bool{}
	for _, r := range m.results {
		if r.Code == codeAIAccessRequired && r.Outcome == outOK {
			refused[r.Method+" "+r.Path] = true
		}
	}
	for key := range aiRoutes {
		if !refused[key] {
			t.Errorf("%s: nobody was refused with %s", key, codeAIAccessRequired)
		}
	}
}

// useAI puts every member of every organization on its list, as an owner does.
func (w *world) useAI(t *testing.T) {
	t.Helper()
	for _, ten := range w.tenants {
		var people []*principal
		var entries []map[string]any
		for _, p := range w.order {
			if p.Kind == kindUser && p.T == ten {
				people = append(people, p)
				entries = append(entries, map[string]any{"kind": "person", "id": p.userID})
			}
		}
		must(t, ten.Name+": who can use AI", 200)(w.as(t, ten.owner, "PATCH", "/api/v1/organization/settings/ai/access",
			map[string]any{"role": "use", "entries": entries}))
		for _, p := range people {
			p.ai = true
		}
	}
}
