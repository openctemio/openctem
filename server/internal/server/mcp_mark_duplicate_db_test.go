package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// foldedInto is the finding that id is a duplicate of, empty for none.
func (r *mcpPermRig) foldedInto(id string) string {
	r.t.Helper()
	return r.one(`SELECT COALESCE(duplicate_of::text, '') FROM findings WHERE id = $1`, id)
}

func (r *mcpPermRig) comment(finding, author, text string) {
	r.t.Helper()
	r.exec(`INSERT INTO finding_comments (finding_id, author_id, content, tenant_id) VALUES ($1, $2, $3, $4)`, finding, author, text, r.tenantA.String())
}

func duplicatePairs(pairs ...[2]string) map[string]any {
	list := []map[string]any{}
	for _, p := range pairs {
		list = append(list, map[string]any{"finding_id": p[0], "duplicate_of": p[1]})
	}
	return map[string]any{"pairs": list}
}

// Three pairs marked through an application where everything runs at once wait
// for one press, and then they are what the console makes of a pair: the same
// state, comments on the original, and a history with the person, and here the
// application as well.
func TestMCP_MarkDuplicateEqualsTheConsole(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	seed := func() string { return r.seedFinding(r.tenantA, r.assetIn) }
	webDup, webOriginal := seed(), seed()
	if code, body := r.call(p.web, http.MethodPost, "/api/v1/findings/"+webOriginal+"/duplicates", map[string]any{"finding_id": webDup}); code != http.StatusOK {
		t.Fatalf("the console: %d %.400s", code, body)
	}

	original, other := seed(), seed()
	dups := []string{seed(), seed(), seed()}
	r.comment(dups[0], p.id.String(), "said on the duplicate")
	args := duplicatePairs([2]string{dups[0], original}, [2]string{dups[1], original}, [2]string{dups[2], other})
	out := r.act(p, "mark_duplicate", args)
	id := confirmationID(out)
	if id == "" {
		t.Fatalf("it did not ask: %.800s", out)
	}
	for _, d := range dups {
		if r.foldedInto(d) != "" {
			t.Fatal("merged before the press")
		}
	}
	_, page := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+id, nil)
	for _, shown := range append([]string{original, other, `"into"`, `"moves"`}, dups...) {
		if !strings.Contains(page, shown) {
			t.Errorf("the page does not show %s: %.1500s", shown, page)
		}
	}
	if code, body := r.decide(p, id, "approve"); code >= 300 {
		t.Fatalf("pressed: %d %.600s", code, body)
	}
	var a struct {
		State  string   `json:"state"`
		Marked []string `json:"marked"`
	}
	out = r.act(p, "mark_duplicate", withConfirmation(args, id))
	if err := json.Unmarshal([]byte(out), &a); err != nil || a.State != "done" || len(a.Marked) != 3 {
		t.Errorf("%v %.600s", err, out)
	}
	for d, o := range map[string]string{dups[0]: original, dups[1]: original, dups[2]: other} {
		if r.foldedInto(d) != o {
			t.Errorf("%s is folded into %q, want %s", d, r.foldedInto(d), o)
		}
	}
	if n := r.one(`SELECT count(*)::text FROM finding_comments WHERE finding_id = $1 AND content = 'said on the duplicate'`, original); n != "1" {
		t.Errorf("%s comments moved to the original", n)
	}
	const state = `SELECT concat_ws('|', status, duplicate_count) FROM findings WHERE id = $1`
	if byApp, byHand := r.one(state, dups[2]), r.one(state, webDup); byApp != byHand {
		t.Errorf("by the application %s, by hand %s", byApp, byHand)
	}
	const history = `SELECT concat_ws('|', actor_type, actor_id, source) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'duplicate_marked'`
	if byApp, byHand := r.one(history, dups[2]), r.one(history, webDup); byApp != byHand || !strings.Contains(byApp, p.id.String()) {
		t.Errorf("history by the application %s, by hand %s", byApp, byHand)
	}
	const via = `SELECT (via_id IS NOT NULL)::text FROM finding_activities WHERE finding_id = $1 AND activity_type = 'duplicate_marked'`
	if r.one(via, dups[2]) != "true" || r.one(via, webDup) != "false" {
		t.Error("the history does not tell the application from the console")
	}
	if n := r.one(`SELECT count(*)::text FROM audit_logs WHERE action = 'finding.duplicate_marked' AND resource_id = $1 AND actor_id = $2`, dups[2], p.id.String()); n != "1" {
		t.Errorf("%s audit entries", n)
	}
}

// A finding out of sight or of another organization answers like one that does
// not exist, on either side, and the good pair beside it is not asked for.
// Without the right nothing is asked. A pair that stopped fitting after the
// question is not merged, and neither is the other one of the list.
func TestMCP_MarkDuplicateStaysInItsLimits(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	a, b, c, d := r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn), r.seedFinding(r.tenantA, r.assetIn)
	absent := r.uid()
	for _, turn := range []func(x string) [2]string{func(x string) [2]string { return [2]string{x, d} }, func(x string) [2]string { return [2]string{d, x} }} {
		missing := r.act(p, "mark_duplicate", duplicatePairs([2]string{a, b}, turn(absent)))
		if !strings.Contains(missing, "not_found") || confirmationID(missing) != "" {
			t.Fatalf("an absent finding: %.600s", missing)
		}
		for name, id := range map[string]string{"out of sight": r.findingOut, "another organization": r.findingB} {
			if out := r.act(p, "mark_duplicate", duplicatePairs([2]string{a, b}, turn(id))); strings.ReplaceAll(out, id, absent) != missing {
				t.Errorf("%s: %.600s", name, out)
			}
		}
	}

	viewer := r.person(r.tenantA, r.slugA, "viewer", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	if out := r.act(viewer, "mark_duplicate", duplicatePairs([2]string{a, b})); confirmationID(out) != "" {
		t.Errorf("without findings:triage: %.400s", out)
	}

	args := duplicatePairs([2]string{a, b}, [2]string{c, d})
	out := r.act(p, "mark_duplicate", args)
	id := confirmationID(out)
	if id == "" {
		t.Fatalf("it did not ask: %.600s", out)
	}
	r.exec(`UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, d)
	if code, body := r.decide(p, id, "approve"); code < 400 || code >= 500 {
		t.Errorf("pressed after one was closed: %d %.400s", code, body)
	}
	for _, x := range []string{a, b, c, d, r.findingOut, r.findingB} {
		if r.foldedInto(x) != "" {
			t.Errorf("%s was merged", x)
		}
	}
}

// Fifty pairs of findings with the longest titles and places, in characters of
// four bytes, are stored, shown whole and merged with one press.
func TestMCP_MarkDuplicateTakesFiftyLongPairs(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "member", mcpoauth.ScopeRead, mcpoauth.ScopeWrite)
	long := strings.Repeat("\U00020000", 200)
	seed := func() string {
		id := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET title = $2, file_path = $3 WHERE id = $1`, id, long, long)
		return id
	}
	pairs := [][2]string{}
	for range 50 {
		pairs = append(pairs, [2]string{seed(), seed()})
	}
	id := confirmationID(r.act(p, "mark_duplicate", duplicatePairs(pairs...)))
	if id == "" {
		t.Fatal("it did not ask")
	}
	t.Logf("stored %s bytes", r.one(`SELECT pg_column_size(summary_params::text::jsonb)::text FROM mcp_action_confirmations WHERE id = $1`, id))
	_, page := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+id, nil)
	for _, x := range pairs {
		if !strings.Contains(page, x[0]) || !strings.Contains(page, x[1]) {
			t.Fatalf("the page does not show %v", x)
		}
	}
	start := time.Now()
	if code, body := r.decide(p, id, "approve"); code >= 300 {
		t.Fatalf("pressed: %d %.600s", code, body)
	}
	t.Logf("50 merges took %s", time.Since(start))
	for _, x := range pairs {
		if got := r.foldedInto(x[0]); got != x[1] {
			t.Errorf("%s is folded into %q", x[0], got)
		}
	}
}
