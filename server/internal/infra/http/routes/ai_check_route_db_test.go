package routes

// An AI check of many findings through the real router and tables
// (docs/specs/ai-check-findings.md): who may start, read, judge, pause and
// decide, what a narrower reader gets, and what the trial never shows.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type sameAsBefore struct{}

func (sameAsBefore) Describe(_ context.Context, _ shared.ID, findings []shared.ID) ([]aicheck.Item, error) {
	out := make([]aicheck.Item, len(findings))
	for i, f := range findings {
		out[i] = aicheck.Item{Finding: f, Input: "one"}
	}
	return out, nil
}

type takesAll struct{ carried int }

func (d *takesAll) Try(_ context.Context, _ aicheckapp.Caller, o aicheckapp.Order) (aicheckapp.Came, error) {
	return aicheckapp.Came{Done: o.Findings}, nil
}

func (d *takesAll) Carry(_ context.Context, _ aicheckapp.Caller, o aicheckapp.Order) (aicheckapp.Came, error) {
	d.carried++
	return aicheckapp.Came{Done: o.Findings}, nil
}

type aiCheckHarness struct {
	*authzPolicyHarness
	decider *takesAll
}

func newAICheckHarness(t *testing.T) *aiCheckHarness {
	d := &takesAll{}
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) { aiCheckHandlers(hs, db, d) }
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	return &aiCheckHarness{authzPolicyHarness: newChangeAuditHarness(t), decider: d}
}

type groupStore = aicheck.Groups

// noRecord is the real store that cannot write the record of a decision while
// fails is set.
type noRecord struct {
	groupStore
	fails bool
}

func (n *noRecord) FinishDecision(ctx context.Context, tenant shared.ID, d aicheck.Decision, notDone []shared.ID) error {
	if n.fails {
		return errors.New("the database went away")
	}
	return n.groupStore.FinishDecision(ctx, tenant, d, notDone)
}

func aiCheckHandlers(hs *Handlers, db *postgres.DB, d aicheckapp.Decider) *noRecord {
	log := logger.NewNop()
	scope := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), APIKey: middleware.IsDelegatedCredential(ctx)}
	}, log)
	store := postgres.NewAIChecks(db)
	groups := &noRecord{groupStore: store}
	hs.AICheck = handler.NewAICheckHandler(aicheckapp.NewChecks(store, store, scope, func() {}),
		aicheckapp.NewResults(store, groups, sameAsBefore{}, d), scope, log)
	hs.AICheck.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	return groups
}

var checkPerms = []string{"findings:read", "findings:write", "findings:bulk_update", "findings:status", "ai_triage:read", "ai_triage:trigger"}

func (h *aiCheckHarness) person(org string, assets []string, perms ...string) policyUser {
	u := h.member(org, "viewer") // the custom role alone lets them ask and decide
	h.grantCustomRole(&u, org, perms...)
	for _, a := range assets {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, u.id, org, a)
	}
	return u
}

func (h *aiCheckHarness) into(body string, v any) {
	h.t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		h.t.Fatalf("%v: %s", err, body)
	}
}

const aiChecksPath = "/api/v1/findings/ai-checks"

func (h *aiCheckHarness) start(u policyUser, findings ...string) string {
	h.t.Helper()
	ids, _ := json.Marshal(findings)
	var out struct{ ID string }
	h.into(h.expect(u, http.MethodPost, aiChecksPath, `{"finding_ids":`+string(ids)+`,"level":"prepare","limit_tokens":1000000}`, http.StatusAccepted), &out)
	return out.ID
}

// answer writes what the worker would have: an answer for a finding.
func (h *aiCheckHarness) answer(check, finding, verdict string, trial bool) {
	h.exec(`UPDATE ai_check_findings SET kind = 'web', tool = 'nuclei', check_name = 'c', input = 'one', verdict = $3, reason_key = 'r', in_trial = $4, answered_at = now()
		WHERE check_id = $1 AND finding_id = $2`, check, finding, verdict, trial)
}

func TestAICheckRoutes_WhoMayDoWhat_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org, other := h.tenant(), h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	theirs, _ := h.scopedFinding(other)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	colleague := h.person(org, []string{a1, a2}, checkPerms...)
	admin, foreign := h.member(org, "admin"), h.member(other, "admin")

	// Each permission is needed.
	for _, without := range []string{"findings:write", "findings:bulk_update", "ai_triage:trigger"} {
		var some []string
		for _, p := range checkPerms {
			if p != without {
				some = append(some, p)
			}
		}
		h.expect(h.person(org, []string{a1}, some...), http.MethodPost, aiChecksPath, `{"finding_ids":["`+f1+`"],"limit_tokens":1000}`, http.StatusForbidden)
	}
	for name, body := range map[string]string{
		"a limit below zero": `{"finding_ids":["` + f1 + `"],"limit_tokens":-1}`, "nothing": `{"limit_tokens":1000}`, "no such level": `{"finding_ids":["` + f1 + `"],"level":"decide","limit_tokens":1000}`,
		"half of the hours": `{"finding_ids":["` + f1 + `"],"limit_tokens":1000,"hours":{"from":"19:00"}}`, "unknown field": `{"finding_ids":["` + f1 + `"],"limit_tokens":1000,"close":true}`,
	} {
		if code, out := h.do(starter, http.MethodPost, aiChecksPath, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}

	id := h.start(starter, f1, f2, theirs)
	var got struct{ Counts struct{ Total int } }
	h.into(h.expect(starter, http.MethodGet, aiChecksPath+"/"+id, "", http.StatusOK), &got)
	if got.Counts.Total != 2 {
		t.Fatalf("%+v", got)
	}
	if n := h.count(`SELECT count(*) FROM ai_check_findings WHERE finding_id = $1`, theirs); n != 0 {
		t.Fatal("a finding of another organization is in the check")
	}
	h.exec(`UPDATE ai_checks SET state = 'review' WHERE id = $1`, id)
	h.answer(id, f1, "real", true)
	h.answer(id, f2, "real", false)

	// Another organization's administrator and a colleague get 404 everywhere.
	base := aiChecksPath + "/" + id
	type call struct{ method, path, body string }
	all := []call{
		{http.MethodGet, "", ""}, {http.MethodPatch, "", `{"level":"advise"}`}, {http.MethodPost, "/start", ""}, {http.MethodPost, "/run", `{"kinds":["web"]}`},
		{http.MethodPost, "/suspend", ""}, {http.MethodPost, "/reactivate", ""}, {http.MethodPost, "/cancel", ""}, {http.MethodPost, "/visits", ""},
		{http.MethodGet, "/trial", ""}, {http.MethodPost, "/judgements/" + f1, `{"judgement":"real"}`}, {http.MethodPost, "/trial/additions", `{"kind":"web"}`}, {http.MethodGet, "/trial/summary", ""},
		{http.MethodGet, "/answer-groups", ""}, {http.MethodGet, "/answer-groups/x", ""}, {http.MethodGet, "/answers/" + f2, ""},
		{http.MethodPost, "/answer-groups/x/preview", `{"choice":"real"}`}, {http.MethodPost, "/answer-groups/x/apply", `{"choice":"real","token":"a.b.c"}`},
	}
	for _, c := range all {
		for _, u := range []policyUser{colleague, foreign} {
			if code, out := h.do(u, c.method, base+c.path, c.body); code != http.StatusNotFound {
				t.Errorf("%s %s: %d %s", c.method, c.path, code, out)
			}
		}
	}
	h.expect(foreign, http.MethodPost, base+"/claim", "", http.StatusNotFound)
	h.expect(foreign, http.MethodGet, "/api/v1/findings/"+f1+"/ai-check", "", http.StatusNotFound)
	h.expect(h.person(org, nil, checkPerms...), http.MethodGet, "/api/v1/findings/"+f1+"/ai-check", "", http.StatusNotFound) // outside the scope
	if body := h.expect(colleague, http.MethodGet, "/api/v1/findings/"+f1+"/ai-check", "", http.StatusOK); !strings.Contains(body, `"at_it":false`) {
		t.Errorf("%s", body)
	}
	h.expect(colleague, http.MethodPost, base+"/claim", "", http.StatusForbidden) // administrators only
	if body := h.expect(colleague, http.MethodGet, aiChecksPath, "", http.StatusOK); strings.Contains(body, id) {
		t.Fatal("a colleague's list names the check")
	}

	// An administrator reads, pauses and stops. Judging and going on stay with the
	// person who started it.
	if body := h.expect(admin, http.MethodGet, aiChecksPath, "", http.StatusOK); !strings.Contains(body, id) {
		t.Fatal(body)
	}
	h.expect(admin, http.MethodPost, base+"/judgements/"+f1, `{"judgement":"real"}`, http.StatusForbidden)
	h.expect(admin, http.MethodPost, base+"/suspend", "", http.StatusOK)
	h.expect(admin, http.MethodPost, base+"/suspend", "", http.StatusOK)
	h.expect(admin, http.MethodPost, base+"/reactivate", "", http.StatusForbidden)
	h.expect(admin, http.MethodPost, base+"/claim", "", http.StatusConflict) // the starter still has access
	h.expect(starter, http.MethodPost, base+"/reactivate", "", http.StatusOK)

	h.exec(`UPDATE ai_checks SET held = 'no_access', held_since = now() WHERE id = $1`, id)
	h.expect(admin, http.MethodPost, base+"/claim", "", http.StatusOK)
	h.expect(admin, http.MethodPost, base+"/judgements/"+f1, `{"judgement":"real"}`, http.StatusOK)

	h.expect(admin, http.MethodPost, base+"/cancel", "", http.StatusOK)
	h.expect(admin, http.MethodPost, base+"/cancel", "", http.StatusOK)
	was := map[string]int{}
	for _, r := range h.auditRows(org, "ai_check.") {
		was[r.action]++
	}
	want := map[string]int{"ai_check.created": 1, "ai_check.paused": 1, "ai_check.continued": 1, "ai_check.taken_over": 1, "ai_check.stopped": 1}
	if fmt.Sprint(was) != fmt.Sprint(want) {
		t.Fatalf("audit %v, want %v", was, want)
	}
}

// R46: only a person who may run the check counts as having opened it. Reading it
// again and again does not, nor does a person who may only read.
func TestAICheckRoutes_WhoCountsAsThere_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org, other := h.tenant(), h.tenant()
	f, a := h.scopedFinding(org)
	starter := h.person(org, []string{a}, checkPerms...)
	reader := h.person(org, []string{a}, "findings:read", "ai_triage:read")
	id := h.start(starter, f)
	base := aiChecksPath + "/" + id
	old := func() { h.exec(`UPDATE ai_checks SET seen_at = now() - interval '73 hours' WHERE id = $1`, id) }
	counted := func() bool {
		return h.count(`SELECT count(*) FROM ai_checks WHERE id = $1 AND seen_at > now() - interval '1 minute'`, id) == 1
	}
	old()
	for range 5 {
		h.expect(starter, http.MethodGet, base, "", http.StatusOK)
		h.expect(starter, http.MethodGet, base+"/answer-groups", "", http.StatusOK)
	}
	if counted() {
		t.Error("a page that reads by itself counts")
	}
	h.expect(reader, http.MethodPost, base+"/visits", "", http.StatusNotFound)
	h.expect(h.member(other, "admin"), http.MethodPost, base+"/visits", "", http.StatusNotFound)
	if counted() {
		t.Error("somebody who may not run it counts")
	}
	for name, u := range map[string]policyUser{"starter": starter, "administrator": h.member(org, "admin"), "owner": h.member(org, "owner")} {
		old()
		h.expect(u, http.MethodPost, base+"/visits", "", http.StatusNoContent)
		if !counted() {
			t.Errorf("%s: not counted", name)
		}
	}
	// Who started it and may only read now: they see it, and do not count.
	h.exec(`UPDATE ai_checks SET started_by = $2 WHERE id = $1`, id, reader.id)
	old()
	h.expect(reader, http.MethodPost, base+"/visits", "", http.StatusNoContent)
	if counted() {
		t.Error("a starter who may only read counts")
	}
}

// Nothing of the trial's answers is in a reply before the judgement, totals
// included.
func TestAICheckRoutes_TheTrialIsBlind_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	id := h.start(starter, f1, f2)
	h.exec(`UPDATE ai_checks SET state = 'review' WHERE id = $1`, id)
	h.answer(id, f1, "likely_false_positive", true)
	h.answer(id, f2, "likely_false_positive", true)
	base := aiChecksPath + "/" + id
	for _, p := range []string{"", "/trial", "/answer-groups", "/answers/" + f1, "/trial/summary"} {
		if _, body := h.do(starter, http.MethodGet, base+p, ""); strings.Contains(body, "likely_false_positive") {
			t.Errorf("GET %s tells the answer: %s", p, body)
		}
	}
	h.expect(starter, http.MethodGet, base+"/trial/summary", "", http.StatusConflict)
	h.expect(starter, http.MethodPost, base+"/run", `{"kinds":["web"]}`, http.StatusConflict)
	h.expect(starter, http.MethodPost, base+"/judgements/"+f1, `{"judgement":"yes"}`, http.StatusBadRequest)
	if body := h.expect(starter, http.MethodPost, base+"/judgements/"+f1, `{"judgement":"real"}`, http.StatusOK); !strings.Contains(body, "likely_false_positive") {
		t.Fatal(body)
	}
	h.expect(starter, http.MethodPost, base+"/judgements/"+f1, `{"judgement":"likely_false_positive"}`, http.StatusConflict)
	if body := h.expect(starter, http.MethodGet, base+"/trial", "", http.StatusOK); strings.Count(body, `"answer":"likely_false_positive"`) != 1 {
		t.Fatal(body)
	}
	h.expect(starter, http.MethodPost, base+"/judgements/"+f2, `{"judgement":"likely_false_positive"}`, http.StatusOK)
	h.expect(starter, http.MethodGet, base+"/trial/summary", "", http.StatusOK)
	h.expect(starter, http.MethodPost, base+"/run", `{"kinds":[]}`, http.StatusBadRequest)
	// Of two likely false positives one is real for the person: not this kind.
	h.expect(starter, http.MethodPost, base+"/run", `{"kinds":["web"]}`, http.StatusBadRequest)
	h.exec(`UPDATE ai_check_judgements SET judgement = 'likely_false_positive' WHERE check_id = $1`, id)
	h.expect(starter, http.MethodPost, base+"/run", `{"kinds":["web"]}`, http.StatusOK)
}

// A reader whose scope got narrower gets neither the finding nor its number.
func TestAICheckRoutes_NarrowerScope_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	id := h.start(starter, f1, f2)
	h.answer(id, f1, "real", false)
	h.answer(id, f2, "real", true)
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, starter.id, a2)
	base := aiChecksPath + "/" + id
	var got struct {
		Counts struct{ Total, Answered int }
	}
	h.into(h.expect(starter, http.MethodGet, base, "", http.StatusOK), &got)
	if got.Counts.Total != 1 || got.Counts.Answered != 1 {
		t.Fatalf("%+v", got)
	}
	for _, p := range []string{"/trial", "/answer-groups"} {
		if body := h.expect(starter, http.MethodGet, base+p, "", http.StatusOK); strings.Contains(body, f2) {
			t.Errorf("%s names the finding", p)
		}
	}
	h.expect(starter, http.MethodGet, base+"/answers/"+f2, "", http.StatusNotFound)
	h.expect(starter, http.MethodPost, base+"/judgements/"+f2, `{"judgement":"real"}`, http.StatusNotFound)
}

// Deciding a group: shown first, opened first, and only for what was shown.
func TestAICheckRoutes_Decide_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	starter := h.person(org, []string{a1}, checkPerms...)
	id := h.start(starter, f1)
	h.answer(id, f1, "real", false)
	base := aiChecksPath + "/" + id
	var groups struct {
		Data []struct {
			Key         string `json:"key"`
			AIGenerated bool   `json:"ai_generated"`
		} `json:"data"`
	}
	h.into(h.expect(starter, http.MethodGet, base+"/answer-groups", "", http.StatusOK), &groups)
	if len(groups.Data) != 1 || !groups.Data[0].AIGenerated {
		t.Fatalf("%+v", groups)
	}
	group := base + "/answer-groups/" + groups.Data[0].Key
	h.expect(starter, http.MethodPost, group+"/preview", `{"choice":"real"}`, http.StatusConflict) // not opened
	h.expect(starter, http.MethodGet, base+"/answers/"+f1, "", http.StatusOK)
	h.expect(starter, http.MethodPost, group+"/preview", `{"choice":"false_positive"}`, http.StatusBadRequest) // the answer is Real
	var p struct{ Token string }
	h.into(h.expect(starter, http.MethodPost, group+"/preview", `{"choice":"real"}`, http.StatusOK), &p)
	h.expect(starter, http.MethodPost, group+"/apply", `{"choice":"real","note":"another","token":"`+p.Token+`"}`, http.StatusConflict)
	h.expect(starter, http.MethodPatch, base, `{"level":"advise"}`, http.StatusOK)
	h.expect(starter, http.MethodPost, group+"/apply", `{"choice":"real","token":"`+p.Token+`"}`, http.StatusConflict)
	h.expect(starter, http.MethodPatch, base, `{"level":"prepare"}`, http.StatusOK)
	for range 2 {
		h.expect(starter, http.MethodPost, group+"/apply", `{"choice":"real","token":"`+p.Token+`"}`, http.StatusOK)
	}
	if h.decider.carried != 1 {
		t.Fatalf("carried out %d times", h.decider.carried)
	}
}

// Deciding a group through the real services: the statuses change once, the
// dismissal is recorded and can be undone, and the organization's approval and
// sign-in rules hold as they do for any dismissal of several findings.
func TestAICheckRoutes_DecideForReal_DB(t *testing.T) {
	var store *noRecord
	b := newBulkDismissHarnessWith(t, func(hs *Handlers, svc *finding.VulnerabilityService, vh *handler.VulnerabilityHandler, db *postgres.DB) {
		store = aiCheckHandlers(hs, db, aicheckapp.NewFindingsDecider(svc))
		hs.AICheck.SetFindings(vh)
	})
	h := &aiCheckHarness{authzPolicyHarness: b.authzPolicyHarness}
	org := b.org()
	admin := h.member(org, "admin")
	type preview struct {
		Token  string `json:"token"`
		Now    int    `json:"decide_now"`
		Second int    `json:"to_approval"`
		StepUp bool   `json:"step_up_required"`
	}
	// show opens the one group of a new check and previews the choice.
	show := func(ids []string, verdict, choice string) (string, preview) {
		t.Helper()
		id := h.start(admin, ids...)
		for _, f := range ids {
			h.answer(id, f, verdict, false)
		}
		base := aiChecksPath + "/" + id
		var groups struct {
			Data []struct{ Key string } `json:"data"`
		}
		h.into(h.expect(admin, http.MethodGet, base+"/answer-groups", "", http.StatusOK), &groups)
		group := base + "/answer-groups/" + groups.Data[0].Key
		var g struct {
			Sample []struct {
				ID string `json:"finding_id"`
			} `json:"sample"`
		}
		h.into(h.expect(admin, http.MethodGet, group, "", http.StatusOK), &g)
		for _, x := range g.Sample {
			h.expect(admin, http.MethodGet, base+"/answers/"+x.ID, "", http.StatusOK)
		}
		var p preview
		h.into(h.expect(admin, http.MethodPost, group+"/preview", `{"choice":"`+choice+`","note":"checked by hand","closure_reason":"detection_error"}`, http.StatusOK), &p)
		return group, p
	}
	order := func(choice, token string) string {
		return `{"choice":"` + choice + `","note":"checked by hand","closure_reason":"detection_error","token":"` + token + `"}`
	}
	all := func(ids []string, want string) {
		t.Helper()
		for _, f := range ids {
			if got := findingStatusOf(b.findingApprovalHarness, f); got != want {
				t.Fatalf("%s is %s, want %s", f, got, want)
			}
		}
	}

	setFPLevel(b.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	ids := b.findings(org, "low", 2)
	group, p := show(ids, "likely_false_positive", "false_positive")
	if p.Now != 2 || p.Second != 0 {
		t.Fatalf("%+v", p)
	}
	all(ids, "confirmed") // a preview changes nothing
	var out struct {
		Counts map[string]int `json:"counts"`
		Bulk   string         `json:"bulk_id"`
	}
	for range 2 {
		h.into(h.expect(admin, http.MethodPost, group+"/apply", order("false_positive", p.Token), http.StatusOK), &out)
	}
	all(ids, "false_positive")
	if n := h.count(`SELECT count(*) FROM finding_bulk_dismissals WHERE tenant_id = $1`, org); n != 1 || out.Bulk == "" {
		t.Fatalf("%d dismissals, %+v", n, out)
	}
	h.expect(admin, http.MethodPost, "/api/v1/findings/bulk-dismissals/"+out.Bulk+"/reopen", `{}`, http.StatusOK)
	for _, f := range ids {
		if findingStatusOf(b.findingApprovalHarness, f) == "false_positive" {
			t.Fatal("the undo did not reopen the finding")
		}
	}

	// A second person decides where the organization wants that.
	setFPLevel(b.findingApprovalHarness, org, `{"fp_approval":"all"}`)
	ids = b.findings(org, "low", 2)
	group, p = show(ids, "likely_false_positive", "false_positive")
	if p.Now != 0 || p.Second != 2 {
		t.Fatalf("%+v", p)
	}
	h.expect(admin, http.MethodPost, group+"/apply", order("false_positive", p.Token), http.StatusOK)
	all(ids, "confirmed")

	// A large one needs a recent sign-in.
	setFPLevel(b.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	ids = b.findings(org, "low", 60)
	group, p = show(ids, "likely_false_positive", "false_positive")
	if !p.StepUp {
		t.Fatalf("%+v", p)
	}
	b.stepUp.refuse.Store(true)
	if body := h.expect(admin, http.MethodPost, group+"/apply", order("false_positive", p.Token), http.StatusForbidden); !strings.Contains(body, "STEP_UP_REQUIRED") {
		t.Fatal(body)
	}
	all(ids, "confirmed")
	b.stepUp.refuse.Store(false)
	h.expect(admin, http.MethodPost, group+"/apply", order("false_positive", p.Token), http.StatusOK)
	all(ids, "false_positive")

	// The record of the decision fails once: one dismissal, and each audit entry once.
	audits := func(action string) int {
		return h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = $2`, org, action)
	}
	recordFails := func(group, body string) {
		t.Helper()
		store.fails = true
		h.expect(admin, http.MethodPost, group+"/apply", body, http.StatusInternalServerError)
		store.fails = false
	}
	ids = b.findings(org, "low", 2)
	group, p = show(ids, "likely_false_positive", "false_positive")
	bulk, decided := audits("finding.bulk_dismissed"), audits("ai_check.decided")
	dismissals := h.count(`SELECT count(*) FROM finding_bulk_dismissals WHERE tenant_id = $1`, org)
	recordFails(group, order("false_positive", p.Token))
	all(ids, "false_positive")
	h.into(h.expect(admin, http.MethodPost, group+"/apply", order("false_positive", p.Token), http.StatusOK), &out)
	if out.Counts["done"] != 2 || out.Bulk == "" || audits("finding.bulk_dismissed") != bulk+1 || audits("ai_check.decided") != decided+1 ||
		h.count(`SELECT count(*) FROM finding_bulk_dismissals WHERE tenant_id = $1`, org) != dismissals+1 {
		t.Fatalf("%+v, %d and %d audit entries more", out, audits("finding.bulk_dismissed")-bulk, audits("ai_check.decided")-decided)
	}

	ids = b.findings(org, "critical", 2)
	for _, f := range ids {
		h.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, f)
	}
	group, p = show(ids, "real", "real")
	decided = audits("ai_check.decided")
	recordFails(group, order("real", p.Token))
	all(ids, "confirmed")
	h.into(h.expect(admin, http.MethodPost, group+"/apply", order("real", p.Token), http.StatusOK), &out)
	if out.Counts["done"] != 2 || len(out.Counts) != 1 || audits("ai_check.decided") != decided+1 {
		t.Fatalf("%+v, %d audit entries more", out, audits("ai_check.decided")-decided)
	}

	// Real.
	ids = b.findings(org, "critical", 2)
	for _, f := range ids {
		h.exec(`UPDATE findings SET status = 'new' WHERE id = $1`, f)
	}
	group, p = show(ids, "real", "real")
	h.expect(admin, http.MethodPost, group+"/apply", order("real", p.Token), http.StatusOK)
	all(ids, "confirmed")
}

// The findings without an answer: named with the reason, and only those the
// reader may open.
func TestAICheckRoutes_Unanswered_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org, other := h.tenant(), h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	f3, a3 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2, a3}, checkPerms...)
	admin, foreign := h.member(org, "admin"), h.member(other, "admin")
	id := h.start(starter, f1, f2, f3)
	h.answer(id, f3, "real", false)
	h.exec(`UPDATE ai_check_findings SET left_out = 'no_code', kind = 'code' WHERE check_id = $1 AND finding_id = $2`, id, f1)
	h.exec(`WITH r AS (INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_by, requested_at, status, lane, error_message)
			VALUES (gen_random_uuid(), $2, $3, 'bulk', $4, now(), 'failed', 4, 'invalid_response') RETURNING id),
		q AS (INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, state, run_id) SELECT gen_random_uuid(), $1, $2, 'q', 1, 'failed', r.id FROM r RETURNING id)
		UPDATE ai_check_findings SET question_id = q.id, kind = 'web' FROM q WHERE check_id = $1 AND finding_id = $3`, id, org, f2, starter.id)

	type row struct {
		ID      string `json:"finding_id"`
		Outcome string `json:"outcome"`
		Reason  string `json:"reason"`
	}
	path := aiChecksPath + "/" + id + "/unanswered"
	list := func(u policyUser, query string) (map[string]row, int) {
		var out struct {
			Data  []row
			Total int
		}
		h.into(h.expect(u, http.MethodGet, path+query, "", http.StatusOK), &out)
		got := map[string]row{}
		for _, x := range out.Data {
			got[x.ID] = x
		}
		return got, out.Total
	}
	got, total := list(starter, "")
	if total != 2 || got[f1] != (row{f1, "left_out", "no_code"}) || got[f2] != (row{f2, "failed", "invalid_response"}) {
		t.Fatalf("%d %+v", total, got)
	}
	if got, total = list(starter, "?page=9"); total != 2 || len(got) != 0 {
		t.Fatalf("beyond the end: %d %+v", total, got)
	}
	if got, total = list(admin, "?reason=no_code"); total != 1 || got[f1].Reason != "no_code" {
		t.Fatalf("%d %+v", total, got)
	}
	if body := h.expect(starter, http.MethodGet, aiChecksPath+"/"+id, "", http.StatusOK); !strings.Contains(body, `"failed_reasons":{"invalid_response":1}`) || !strings.Contains(body, `"left_out_reasons":{"no_code":1}`) {
		t.Fatal(body)
	}
	h.expect(foreign, http.MethodGet, path, "", http.StatusNotFound)
	h.expect(h.person(org, []string{a1}, checkPerms...), http.MethodGet, path, "", http.StatusNotFound) // not their check

	// The starter loses an asset: its finding is not named and not counted.
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, starter.id, a2)
	if got, total = list(starter, ""); total != 1 || got[f1].ID != f1 {
		t.Fatalf("%d %+v", total, got)
	}
	// An asset out of scope: counted, not named.
	h.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f1)
	if got, total = list(starter, ""); total != 0 {
		t.Fatalf("%d %+v", total, got)
	}
}

// What the AI was not asked, because a value is hidden, is one filter away.
func TestAICheckRoutes_GroupsByReason_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f1, a1 := h.scopedFinding(org)
	f2, a2 := h.scopedFinding(org)
	starter := h.person(org, []string{a1, a2}, checkPerms...)
	id := h.start(starter, f1, f2)
	h.answer(id, f1, "cannot_tell", false)
	h.answer(id, f2, "cannot_tell", false)
	h.exec(`UPDATE ai_check_findings SET why = CASE WHEN finding_id = $2 THEN 'value_hidden' ELSE 'model' END WHERE check_id = $1`, id, f1)
	// Its count stands in the check from the start to the end, answered or not.
	counts := func() string { return h.expect(starter, http.MethodGet, aiChecksPath+"/"+id, "", http.StatusOK) }
	h.exec(`UPDATE ai_check_findings SET no_ground = 'value_hidden' WHERE check_id = $1 AND finding_id = $2`, id, f1)
	if body := counts(); !strings.Contains(body, `"value_hidden":1`) {
		t.Errorf("answered: %s", body)
	}
	h.exec(`UPDATE ai_checks SET state = 'done' WHERE id = $1`, id)
	if body := counts(); !strings.Contains(body, `"value_hidden":1`) {
		t.Errorf("done: %s", body)
	}
	base := aiChecksPath + "/" + id + "/answer-groups"
	for query, want := range map[string]int{"": 2, "?verdict=cannot_tell": 2, "?why=value_hidden": 1, "?verdict=cannot_tell&why=value_hidden": 1, "?verdict=real&why=value_hidden": 0} {
		if body := h.expect(starter, http.MethodGet, base+query, "", http.StatusOK); strings.Count(body, `"key":`) != want {
			t.Errorf("%s: want %d groups: %s", query, want, body)
		}
	}
	h.expect(starter, http.MethodGet, base+"?why=x", "", http.StatusBadRequest)
}

// The limit is typed on the screen that has the start button: "start" is
// offered without one, and the step itself refuses until there is one.
func TestAICheckRoutes_StartNeedsALimit_DB(t *testing.T) {
	h := newAICheckHarness(t)
	org := h.tenant()
	f, a := h.scopedFinding(org)
	starter := h.person(org, []string{a}, checkPerms...)
	var made struct{ ID string }
	h.into(h.expect(starter, http.MethodPost, aiChecksPath, `{"finding_ids":["`+f+`"]}`, http.StatusAccepted), &made)
	h.exec(`UPDATE ai_checks SET state = 'ready' WHERE id = $1`, made.ID)
	base := aiChecksPath + "/" + made.ID

	var got struct {
		State   string
		Actions []string
	}
	h.into(h.expect(starter, http.MethodGet, base, "", http.StatusOK), &got)
	if !slices.Contains(got.Actions, "start") {
		t.Errorf("start is not offered: %v", got.Actions)
	}
	refused := func() {
		t.Helper()
		if body := h.expect(starter, http.MethodPost, base+"/start", "", http.StatusConflict); !strings.Contains(body, "limit of tokens") {
			t.Error(body)
		}
	}
	refused() // no limit
	for _, limit := range []string{"0", "-1", "99999999999999999999"} {
		h.expect(starter, http.MethodPatch, base, `{"limit_tokens":`+limit+`}`, http.StatusBadRequest)
		refused()
	}
	h.expect(h.person(org, []string{a}, "findings:read", "ai_triage:read"), http.MethodPost, base+"/start", "", http.StatusForbidden)
	h.expect(starter, http.MethodPatch, base, `{"limit_tokens":1000}`, http.StatusOK)
	h.into(h.expect(starter, http.MethodPost, base+"/start", "", http.StatusOK), &got)
	if got.State != "trial" {
		t.Errorf("after the start: %s", got.State)
	}
}
