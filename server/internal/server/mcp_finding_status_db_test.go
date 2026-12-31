package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// Confirming a finding and starting work on it through an application does
// what the console does for the same person, and names the application.
func TestMCP_UpdateFindingsEqualsTheConsole(t *testing.T) {
	r := newMCPRequestRig(t)
	for _, role := range []string{"fixer", "member", "viewer"} {
		for _, move := range []struct {
			from, to string
			asks     bool
		}{{"new", "confirmed", false}, {"confirmed", "in_progress", false}, {"new", "confirmed", true}, {"confirmed", "in_progress", true}} {
			name := role + " " + move.to
			if move.asks {
				name += " asking first"
			}
			t.Run(name, func(t *testing.T) {
				p := r.person(r.tenantA, r.slugA, role, mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
				seed := func() string {
					id := r.seedFinding(r.tenantA, r.assetIn)
					r.exec(`UPDATE findings SET status = $2, assigned_to = $3 WHERE id = $1`, id, move.from, p.id.String())
					return id
				}
				web, app := seed(), seed()
				code, body := r.call(p.web, http.MethodPatch, "/api/v1/findings/"+web+"/status", map[string]any{"status": move.to})
				args := map[string]any{"finding_ids": []string{app}, "status": move.to}
				var out string
				if move.asks {
					r.asking(p)
					asked := r.act(p, "update_findings", args)
					if r.statusOf(app) != move.from {
						t.Fatalf("moved before the person confirmed: %.400s", asked)
					}
					out = r.confirmed(p, "update_findings", args)
				} else if out = r.act(p, "update_findings", args); confirmationID(out) != "" {
					t.Fatalf("asked, though nobody switched asking on: %.400s", out)
				}
				if got, want := r.statusOf(app), r.statusOf(web); got != want {
					t.Fatalf("through the application %s, in the console %s (%d %.300s): %.600s", got, want, code, body, out)
				}
				if r.statusOf(app) == move.from {
					if role == "member" {
						t.Fatalf("a member may do this: %d %.400s", code, body)
					}
					return
				}
				const moved = `SELECT concat_ws('|', activity_type, changes->>'new_status', actor_id, via_id IS NOT NULL) FROM finding_activities
					WHERE finding_id = $1 AND changes->>'new_status' = $2 ORDER BY created_at DESC LIMIT 1`
				byApp, byHand := r.one(moved, app, move.to), r.one(moved, web, move.to)
				if byApp != strings.TrimSuffix(byHand, "f")+"t" || !strings.Contains(byApp, p.id.String()) {
					t.Errorf("history: by the application %s, by hand %s", byApp, byHand)
				}
			})
		}
	}
}

// Without the press nothing moves; another organization's finding and one out
// of sight answer like one that does not exist; a finding that moved
// meanwhile stays; a connection made for something else cannot do it.
func TestMCP_UpdateFindingsStaysInItsLimits(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	args := func(id string) map[string]any {
		return map[string]any{"finding_ids": []string{id}, "status": "in_progress"}
	}
	absent := r.uid()
	missing := r.act(p, "update_findings", args(absent))
	for name, id := range map[string]string{"out of sight": r.findingOut, "another organization": r.findingB} {
		was := r.statusOf(id)
		if out := r.act(p, "update_findings", args(id)); strings.ReplaceAll(out, id, absent) != missing || !strings.Contains(out, "not_found") || r.statusOf(id) != was {
			t.Errorf("%s: %.500s", name, out)
		}
	}
	id := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, id)
	r.asking(p)
	conf := confirmationID(r.act(p, "update_findings", args(id)))
	if out := r.act(p, "update_findings", withConfirmation(args(id), conf)); !strings.Contains(out, `"code":"waiting"`) || r.statusOf(id) != "confirmed" {
		t.Errorf("without the press: %.500s", out)
	}
	if code, body := r.decide(p, conf, "approve"); code >= 300 {
		t.Fatalf("%d %s", code, body)
	}
	r.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, id)
	if out := r.act(p, "update_findings", withConfirmation(args(id), conf)); !strings.Contains(out, "conflict") || r.statusOf(id) != "resolved" {
		t.Errorf("closed meanwhile: %.500s", out)
	}
	old := r.person(r.tenantA, r.slugA, "member", workScopes...)
	mine := r.seedFinding(r.tenantA, r.assetIn)
	r.exec(`UPDATE findings SET status = 'confirmed', assigned_to = $2 WHERE id = $1`, mine, old.id.String())
	if out := r.act(old, "update_findings", args(mine)); strings.Contains(out, "confirmation_id") || !strings.Contains(out, "mcp:write") || r.statusOf(mine) != "confirmed" {
		t.Errorf("a connection for everyday work: %.500s", out)
	}
}
