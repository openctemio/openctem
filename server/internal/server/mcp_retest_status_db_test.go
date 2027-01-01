package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// What became of 50 checks: one of another organization, one of a finding out
// of the person's sight and one that does not exist answer alike, the others
// say how they ended, and asking changes nothing.
func TestMCP_StatusOfRetests(t *testing.T) {
	r := newMCPRequestRig(t)
	r.membersVerify()
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	t.Cleanup(func() {
		r.exec(`DELETE FROM finding_retests WHERE tenant_id IN ($1, $2)`, r.tenantA.String(), r.tenantB.String())
	})

	stored := func(tenant, finding, outcome, code string) string {
		id := r.uid()
		r.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, status, outcome, reason_code, reason, prior_status, template_id, target, deadline_at, created_at, completed_at)
			VALUES ($1, $2, $3, 'manual', 'completed', $4, $5, 'sensor words', 'confirmed', 'exposed-panel', 'https://secret-target.example.com', now(), now(), now())`,
			id, tenant, finding, outcome, code)
		return id
	}
	mine := r.retestable(r.assetIn)
	a, text := r.askRetest(p, mine)
	if len(a.Started) != 1 || !strings.Contains(text, "get_status") {
		t.Fatalf("%.600s", text)
	}
	running := a.Started[0].RetestID
	tid := r.tenantA.String()
	fixed := stored(tid, mine, "confirmed_fixed", "not_matched")
	still := stored(tid, mine, "still_vulnerable", "matched")
	late := stored(tid, mine, "inconclusive", "no_result")
	foreign := stored(r.tenantB.String(), r.findingB, "still_vulnerable", "matched")
	hidden := stored(tid, r.findingOut, "still_vulnerable", "matched")
	unknown := r.uid()

	ids := []string{running, fixed, still, late, foreign, hidden, unknown}
	for len(ids) < 50 {
		ids = append(ids, stored(tid, mine, "still_vulnerable", "matched"))
	}
	ask := func(ids ...string) (map[string]map[string]any, map[string]any, string) {
		_, body := r.appCall(p, "get_status", map[string]any{"kind": "retest", "ids": ids})
		text := toolText(t, body)
		var out map[string]any
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("%.600s: %v", text, err)
		}
		rows, by := out["retests"].([]any), map[string]map[string]any{}
		for _, row := range rows {
			one := row.(map[string]any)
			by[one["id"].(string)] = one
		}
		return by, out, text
	}
	rows, out, text := ask(ids...)
	if len(rows) != 50 || out["left_running"] != 1.0 || out["poll_after_seconds"] != 60.0 {
		t.Fatalf("%d rows: %.900s", len(rows), text)
	}
	for id, want := range map[string]string{running: "running", fixed: "fixed", still: "still_there", late: "could_not_check"} {
		if got := rows[id]; got["state"] != want || got["finding_id"] != mine || got["finding_status"] != "confirmed" || (got["finished_at"] == nil) != (id == running) {
			t.Errorf("%s: %v", want, got)
		}
	}
	for name, id := range map[string]string{"foreign": foreign, "hidden": hidden, "unknown": unknown} {
		if got := rows[id]; len(got) != 2 || got["state"] != "not_found" {
			t.Errorf("%s: %v", name, got)
		}
	}
	for _, never := range []string{"sensor words", "secret-target", r.findingB, r.findingOut} {
		if strings.Contains(text, never) {
			t.Errorf("sends %q", never)
		}
	}
	if _, out, text := ask(fixed, late); out["poll_after_seconds"] != nil || out["left_running"] != 0.0 {
		t.Errorf("nothing runs: %.600s", text)
	}
	if got := r.one(`SELECT status FROM finding_retests WHERE id = $1`, running); got != "pending" || r.statusOf(mine) != "confirmed" {
		t.Errorf("asking changed something: %s, %s", got, r.statusOf(mine))
	}
}
