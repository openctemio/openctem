package server

// A person gives findings to the AI agent they connected themselves
// (docs/specs/agent-work.md): what may be given, that one agent at a time
// works on a finding, and what ends the work. Real router, OAuth tokens,
// services and database; everything goes in through the public routes.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	myAIAgentsPath  = "/api/v1/mcp-access/my-agents"
	aiAgentWorkPath = "/api/v1/agent-work"
	aiAgentStopPath = "/api/v1/mcp-access/work-items/"
	workScope       = "mcp:work.take"
	kindCheck       = "check"
	kindFixSteps    = "fix_steps"
	outcomeMade     = "made"
	outcomeOpen     = "already_open"
	outcomeBusy     = "busy"
	outcomeRefused  = "refused"
)

type workRig struct{ *mcpPermRig }

func newWorkRig(t *testing.T) *workRig { return &workRig{newMCPRequestRig(t)} }

// workAIAgent is a person with a connected application.
type workAIAgent struct {
	mcpPerson
	client, grant string
}

func (r *workRig) aiAgent(role string, scopes ...mcpoauth.Scope) workAIAgent {
	r.t.Helper()
	if len(scopes) == 0 {
		scopes = []mcpoauth.Scope{mcpoauth.ScopeFindingsRead}
	}
	return r.lastConnection(r.person(r.tenantA, r.slugA, role, scopes...))
}

func (r *workRig) lastConnection(p mcpPerson) workAIAgent {
	r.t.Helper()
	a := workAIAgent{mcpPerson: p}
	r.scan(`SELECT client_ref::text, id::text FROM mcp_oauth_grants WHERE user_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1`,
		[]any{p.id.String()}, &a.client, &a.grant)
	return a
}

func (r *workRig) scan(q string, args []any, dest ...any) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), q, args...).Scan(dest...); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
}

func (r *workRig) count(q string, args ...any) (n int) {
	r.t.Helper()
	r.scan(q, args, &n)
	return n
}

// agree ticks kinds on the page of the person's connection.
func (r *workRig) agree(a workAIAgent, kinds ...string) {
	r.t.Helper()
	if code, out := r.setKinds(a, kinds...); code != http.StatusOK {
		r.t.Fatalf("agree to %v: %d %.400s", kinds, code, out)
	}
}

func (r *workRig) setKinds(a workAIAgent, kinds ...string) (int, string) {
	if kinds == nil {
		kinds = []string{}
	}
	return r.call(a.web, http.MethodPut, myAIAgentsPath+"/"+a.client+"/kinds", map[string]any{"kinds": kinds})
}

// ready is a person whose agent may take both kinds.
func (r *workRig) ready(role string) workAIAgent {
	r.t.Helper()
	a := r.aiAgent(role)
	r.agree(a, kindCheck, kindFixSteps)
	return a
}

type gave struct {
	FindingID string `json:"finding_id"`
	Outcome   string `json:"outcome"`
	Code      string `json:"code"`
	WorkID    string `json:"work_id"`
	AIAgent   *struct {
		Name    string `json:"name"`
		BuiltIn bool   `json:"built_in"`
	} `json:"agent"`
	GivenBy *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"given_by"`
	Since               string `json:"since"`
	IndependentPossible bool   `json:"independent_possible"`
}

func (r *workRig) giveRaw(a workAIAgent, client, kind string, extra map[string]any, findings ...string) (int, string) {
	body := map[string]any{"client_ref": client, "kind": kind, "finding_ids": findings}
	for k, v := range extra {
		body[k] = v
	}
	return r.call(a.web, http.MethodPost, aiAgentWorkPath, body)
}

func (r *workRig) give(a workAIAgent, kind string, extra map[string]any, findings ...string) []gave {
	r.t.Helper()
	code, out := r.giveRaw(a, a.client, kind, extra, findings...)
	var ans struct {
		Items []gave `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &ans); code != http.StatusOK || err != nil || len(ans.Items) != len(findings) {
		r.t.Fatalf("give: %d %.500s", code, out)
	}
	return ans.Items
}

func (r *workRig) give1(a workAIAgent, kind string, extra map[string]any, finding string) gave {
	r.t.Helper()
	return r.give(a, kind, extra, finding)[0]
}

func (r *workRig) finding() string { return r.seedFinding(r.tenantA, r.assetIn) }

func (r *workRig) state(work string) (status, stop string, open bool) {
	r.t.Helper()
	r.scan(`SELECT r.status, COALESCE(h.stop_reason, ''), h.open FROM ai_runs r JOIN ai_run_handoffs h ON h.run_id = r.id AND h.tenant_id = r.tenant_id WHERE r.id = $1`,
		[]any{work}, &status, &stop, &open)
	return status, stop, open
}

func (r *workRig) wantStopped(work, reason string) {
	r.t.Helper()
	if status, stop, open := r.state(work); status != "canceled" || stop != reason || open {
		r.t.Errorf("work is %s, reason %q, open %v; want canceled, %s", status, stop, open, reason)
	}
}

func (r *workRig) wantWaiting(work string) {
	r.t.Helper()
	if status, stop, open := r.state(work); status != "queued" || stop != "" || !open {
		r.t.Errorf("work is %s, reason %q, open %v; want waiting", status, stop, open)
	}
}

type aiAgentRow struct {
	ClientRef    string `json:"client_ref"`
	Name         string `json:"name"`
	NeedsConsent bool   `json:"needs_consent"`
	OffReason    string `json:"off_reason"`
	OpenWork     int    `json:"open_work"`
	Kinds        []struct {
		Kind          string   `json:"kind"`
		Agreed        bool     `json:"agreed"`
		Declared      bool     `json:"declared"`
		May           bool     `json:"may"`
		TouchesTarget bool     `json:"touches_target"`
		CWEIDs        []string `json:"cwe_ids"`
	} `json:"kinds"`
}

func (r *workRig) myAIAgents(p mcpPerson) []aiAgentRow {
	r.t.Helper()
	code, out := r.call(p.web, http.MethodGet, myAIAgentsPath, nil)
	var ans struct {
		Items []aiAgentRow `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &ans); code != http.StatusOK || err != nil {
		r.t.Fatalf("my agents: %d %.400s", code, out)
	}
	return ans.Items
}

// may lists the kinds the person can give the agent now.
func (r *workRig) may(a workAIAgent) string {
	r.t.Helper()
	var out []string
	for _, x := range r.myAIAgents(a.mcpPerson) {
		for _, k := range x.Kinds {
			if x.ClientRef == a.client && k.May {
				out = append(out, k.Kind)
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (r *workRig) scopes(a workAIAgent) string {
	r.t.Helper()
	var s []string
	r.scan(`SELECT scopes FROM mcp_oauth_grants WHERE id = $1`, []any{a.grant}, pq.Array(&s))
	return strings.Join(s, " ")
}

// describe is the agent saying what it can do.
func (r *workRig) describe(a workAIAgent, skills ...map[string]any) string {
	r.t.Helper()
	if skills == nil {
		skills = []map[string]any{}
	}
	_, out := r.appCall(a.mcpPerson, "describe_agent", map[string]any{"version": "1.0", "skills": skills})
	return strings.ReplaceAll(out, `\"`, `"`)
}

func skill(kind string) map[string]any { return map[string]any{"kind": kind} }

func (r *workRig) mcpSettings(change map[string]any) {
	r.t.Helper()
	code, out := r.call(r.tokenA, http.MethodGet, "/api/v1/mcp-access/settings", nil)
	body := map[string]any{}
	if err := json.Unmarshal([]byte(out), &body); code != http.StatusOK || err != nil {
		r.t.Fatalf("read the policy: %d %.300s", code, out)
	}
	for k, v := range change {
		body[k] = v
	}
	if code, out := r.call(r.tokenA, http.MethodPut, "/api/v1/mcp-access/settings", body); code != http.StatusOK {
		r.t.Fatalf("change the policy: %d %.300s", code, out)
	}
}

func TestAIAgentWork_Give(t *testing.T) {
	r := newWorkRig(t)
	a, b := r.ready("member"), r.aiAgent("member")

	t.Run("one record, and the finding stays with its person", func(t *testing.T) {
		f := r.finding()
		r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f, b.id.String())
		var before, after string
		row := `SELECT md5((to_jsonb(f) - 'updated_at')::text) FROM findings f WHERE id = $1`
		r.scan(row, []any{f}, &before)
		g := r.give1(a, kindCheck, map[string]any{"note": "is the page public?"}, f)
		if g.Outcome != outcomeMade || g.WorkID == "" {
			t.Fatalf("%+v", g)
		}
		r.wantWaiting(g.WorkID)
		var executor, useCase, by, note, name string
		r.scan(`SELECT r.executor, r.use_case, r.triggered_by::text, h.note, h.ai_agent_name FROM ai_runs r JOIN ai_run_handoffs h ON h.run_id = r.id WHERE r.id = $1`,
			[]any{g.WorkID}, &executor, &useCase, &by, &note, &name)
		if executor != "external" || useCase != "triage" || by != a.id.String() || note != "is the page public?" || name != "xo client" {
			t.Errorf("stored as %s %s, given by %s, %q to %q", executor, useCase, by, note, name)
		}
		if r.scan(row, []any{f}, &after); before != after {
			t.Error("giving work changed the finding")
		}
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ai_work.given' AND actor_id = $2`, r.tenantA.String(), a.id.String()); n != 1 {
			t.Errorf("%d audit entries, want 1", n)
		}
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND (metadata::text LIKE '%page public%' OR COALESCE(message, '') LIKE '%page public%')`, r.tenantA.String()); n != 0 {
			t.Error("the note is in the audit log")
		}
	})

	t.Run("the same again is the open record", func(t *testing.T) {
		f := r.finding()
		first := r.give1(a, kindCheck, map[string]any{"note": "first"}, f)
		again := r.give1(a, kindCheck, map[string]any{"note": "second"}, f)
		if again.Outcome != outcomeOpen || again.WorkID != first.WorkID {
			t.Errorf("%+v, want the open record %s", again, first.WorkID)
		}
		if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE finding_id = $1 AND note = 'first'`, f); n != 1 {
			t.Errorf("%d records with the first note, want 1", n)
		}
	})

	t.Run("nobody else's agent", func(t *testing.T) {
		f := r.finding()
		if out := fmt.Sprint(r.myAIAgents(b.mcpPerson)); strings.Contains(out, a.client) {
			t.Error("another person's agent is in the list")
		}
		admin := workAIAgent{mcpPerson: mcpPerson{id: r.userA, web: r.tokenA}}
		r.useAI(r.tenantA, r.userA, aiaccessdom.Use, r.userA)
		for name, p := range map[string]workAIAgent{"a colleague": b, "the administrator": admin} {
			if code, out := r.giveRaw(p, a.client, kindCheck, nil, f); code != http.StatusConflict || !strings.Contains(out, "AGENT_NOT_CONNECTED") {
				t.Errorf("%s: %d %.300s", name, code, out)
			}
		}
		if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE finding_id = $1`, f); n != 0 {
			t.Errorf("%d records stored", n)
		}
	})

	t.Run("a finding one cannot open does not exist", func(t *testing.T) {
		var answers []string
		for name, f := range map[string]string{"outside the assets": r.findingOut, "other organization": r.findingB, "missing": shared.NewID().String()} {
			code, out := r.giveRaw(a, a.client, kindCheck, nil, f)
			if code != http.StatusNotFound || strings.Contains(out, f) {
				t.Errorf("%s: %d %.300s", name, code, out)
			}
			var e struct{ Code, Message string }
			_ = json.Unmarshal([]byte(out), &e)
			answers = append(answers, e.Code+e.Message)
		}
		if slices.Sort(answers); len(slices.Compact(answers)) != 1 {
			t.Errorf("the answers differ: %v", answers)
		}
	})

	t.Run("kinds of findings that stay with people", func(t *testing.T) {
		for _, source := range []string{"pentest", "bug_bounty", "red_team", "incident", "threat_intel"} {
			f := r.finding()
			r.exec(`UPDATE findings SET source = $2 WHERE id = $1`, f, source)
			if source == "pentest" {
				r.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, f, r.campaign)
				r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, r.tenantA.String(), r.campaign, a.id.String())
			}
			if g := r.give(a, kindCheck, nil, f, r.finding())[0]; g.Outcome != outcomeRefused || g.Code != "FINDING_KIND_NOT_ALLOWED" {
				t.Errorf("%s: %+v", source, g)
			}
		}
		closed := r.finding()
		r.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, closed)
		if g := r.give1(a, kindCheck, nil, closed); g.Code != "FINDING_CLOSED" {
			t.Errorf("closed: %+v", g)
		}
	})

	t.Run("bad input stores nothing", func(t *testing.T) {
		f := r.finding()
		many := make([]string, 201)
		for i := range many {
			many[i] = shared.NewID().String()
		}
		for name, c := range map[string]struct {
			kind     string
			extra    map[string]any
			findings []string
		}{
			"long note":         {kindCheck, map[string]any{"note": strings.Repeat("é", 501)}, []string{f}},
			"hidden characters": {kindCheck, map[string]any{"note": "look\u202ehere"}, []string{f}},
			"a secret":          {kindCheck, map[string]any{"note": "use AKIA" + "IOSFODNN7EXAMPLQ"}, []string{f}},
			"another kind":      {"scan", nil, []string{f}},
			"no finding":        {kindCheck, nil, []string{}},
			"201 findings":      {kindCheck, nil, many},
			"past day":          {kindCheck, map[string]any{"due_on": "2020-01-01"}, []string{f}},
		} {
			if code, out := r.giveRaw(a, a.client, c.kind, c.extra, c.findings...); code != http.StatusBadRequest {
				t.Errorf("%s: %d %.300s", name, code, out)
			}
		}
		if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE finding_id = $1`, f); n != 0 {
			t.Errorf("%d records stored", n)
		}
	})

	t.Run("200 at once, 3 of them out of sight", func(t *testing.T) {
		all := make([]string, 0, 200)
		for range 197 {
			all = append(all, r.finding())
		}
		all = append(all, r.findingOut, r.findingB, shared.NewID().String())
		made, hidden := 0, 0
		for _, g := range r.give(a, kindCheck, nil, all...) {
			switch {
			case g.Outcome == outcomeMade:
				made++
			case g.Outcome == outcomeRefused && g.Code == "NOT_FOUND" && slices.Contains(all[197:], g.FindingID):
				hidden++
			}
		}
		if made != 197 || hidden != 3 {
			t.Errorf("%d made, %d not found", made, hidden)
		}
		if n := r.count(`SELECT count(DISTINCT batch_id) FROM ai_run_handoffs WHERE finding_id = ANY($1::uuid[])`, pq.Array(all)); n != 1 {
			t.Errorf("%d batches, want 1", n)
		}
	})

	t.Run("without the right to ask AI", func(t *testing.T) {
		v := r.aiAgent("viewer")
		if code, out := r.giveRaw(v, v.client, kindCheck, nil, r.finding()); code != http.StatusForbidden {
			t.Errorf("a viewer gives work: %d %.300s", code, out)
		}
	})

	t.Run("an agent cannot give, agree or stop", func(t *testing.T) {
		f := r.finding()
		g := r.give1(a, kindCheck, nil, f)
		app := a
		app.web = a.app
		for name, code := range map[string]int{
			"give":  first(r.giveRaw(app, a.client, kindFixSteps, nil, f)),
			"agree": first(r.setKinds(app, kindCheck)),
			"stop":  first(r.call(a.app, http.MethodPost, aiAgentStopPath+g.WorkID+"/cancel", nil)),
			"list":  first(r.call(a.app, http.MethodGet, myAIAgentsPath, nil)),
		} {
			if code != http.StatusUnauthorized && code != http.StatusForbidden {
				t.Errorf("%s with the token of the agent: %d", name, code)
			}
		}
		r.wantWaiting(g.WorkID)
	})
}

func first(code int, _ string) int { return code }

func TestAIAgentWork_OneAtATime(t *testing.T) {
	r := newWorkRig(t)
	a, b, c := r.ready("member"), r.ready("member"), r.ready("member")
	longAgo := func(work string) {
		r.exec(`UPDATE ai_runs SET created_at = now() - interval '61 minutes' WHERE id = $1`, work)
	}

	t.Run("the second hears who is on it", func(t *testing.T) {
		f := r.finding()
		mine := r.give1(a, kindCheck, nil, f)
		g := r.give1(b, kindCheck, nil, f)
		if g.Outcome != outcomeBusy || g.AIAgent == nil || g.AIAgent.Name != "xo client" || g.AIAgent.BuiltIn || g.GivenBy == nil || g.GivenBy.ID != a.id.String() || g.Since == "" || !g.IndependentPossible {
			t.Errorf("%+v", g)
		}
		if g := r.give1(b, kindFixSteps, nil, f); g.Outcome != outcomeMade {
			t.Errorf("the other kind: %+v", g)
		}
		r.wantWaiting(mine.WorkID)
		// Somebody who cannot open the finding hears nothing.
		r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, c.id.String())
		code, out := r.giveRaw(c, c.client, kindCheck, nil, f)
		r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			c.id.String(), r.tenantA.String(), r.assetIn)
		if code != http.StatusNotFound || strings.Contains(out, "xo client") {
			t.Errorf("%d %.300s", code, out)
		}
	})

	t.Run("one independent look", func(t *testing.T) {
		f, alone := r.finding(), map[string]any{"independent": true}
		if g := r.give1(a, kindCheck, alone, f); g.Outcome != outcomeMade || r.count(`SELECT count(*) FROM ai_runs WHERE id = $1 AND independent`, g.WorkID) != 0 {
			t.Errorf("nobody on it: %+v, want a normal gift", g)
		}
		if g := r.give1(a, kindCheck, alone, f); g.Outcome != outcomeOpen {
			t.Errorf("the same application as the first: %+v", g)
		}
		if g := r.give1(b, kindCheck, alone, f); g.Outcome != outcomeMade || r.count(`SELECT count(*) FROM ai_runs WHERE id = $1 AND independent`, g.WorkID) != 1 {
			t.Errorf("independent: %+v", g)
		}
		if g := r.give1(c, kindCheck, alone, f); g.Outcome != outcomeBusy || g.IndependentPossible {
			t.Errorf("a second independent look: %+v", g)
		}
	})

	t.Run("20 people at the same moment", func(t *testing.T) {
		f := r.finding()
		people := []workAIAgent{a, b, c}
		for len(people) < 20 {
			people = append(people, r.ready("member"))
		}
		out := make([]string, len(people))
		var wg sync.WaitGroup
		for i, p := range people {
			wg.Go(func() { _, out[i] = r.giveRaw(p, p.client, kindCheck, nil, f) })
		}
		wg.Wait()
		made, busy := 0, 0
		for _, s := range out {
			made += strings.Count(s, `"outcome":"made"`)
			busy += strings.Count(s, `"outcome":"busy"`)
		}
		if n := r.count(`SELECT count(*) FROM ai_runs WHERE subject_id = $1`, f); made != 1 || busy != 19 || n != 1 {
			t.Errorf("%d made, %d busy, %d records", made, busy, n)
		}
	})

	t.Run("silent for an hour gives way", func(t *testing.T) {
		f := r.finding()
		old := r.give1(a, kindCheck, nil, f)
		longAgo(old.WorkID)
		// An agent that asked for its list a moment ago is alive.
		r.exec(`UPDATE mcp_connection_work SET last_work_call_at = now() WHERE person_id = $1`, a.id.String())
		if g := r.give1(b, kindCheck, nil, f); g.Outcome != outcomeBusy {
			t.Errorf("busy with other work: %+v", g)
		}
		r.exec(`UPDATE mcp_connection_work SET last_work_call_at = now() - interval '61 minutes' WHERE person_id = $1`, a.id.String())
		out := make([]string, 2)
		var wg sync.WaitGroup
		for i, p := range []workAIAgent{b, c} {
			wg.Go(func() { _, out[i] = r.giveRaw(p, p.client, kindCheck, nil, f) })
		}
		wg.Wait()
		if s := out[0] + out[1]; strings.Count(s, `"outcome":"made"`) != 1 || strings.Count(s, `"outcome":"busy"`) != 1 {
			t.Errorf("two at once: %s", s)
		}
		r.wantStopped(old.WorkID, "given_to_other")
		r.mustSweep()
		if n := r.count(`SELECT count(*) FROM ai_run_handoffs h JOIN ai_run_handoffs n ON n.run_id = h.replaced_by WHERE h.run_id = $1 AND n.open`, old.WorkID); n != 1 {
			t.Error("the old record does not name the new one")
		}
		if n := r.count(`SELECT count(*) FROM notifications WHERE audience_id = $1 AND notification_type = 'agent_work'`, a.id.String()); n != 1 {
			t.Errorf("%d notices to the first giver, want 1", n)
		}
	})

	t.Run("a built-in check is on it", func(t *testing.T) {
		q := postgres.NewAIWorkQueue(&postgres.DB{DB: r.db})
		f := r.finding()
		id := shared.MustIDFromString(f)
		if _, err := q.Ask(t.Context(), r.tenantA, r.member, []aitriage.QueueRequest{{Finding: id, Lane: aitriage.LanePress, Connection: "x"}}); err != nil {
			t.Fatal(err)
		}
		if g := r.give1(a, kindCheck, nil, f); g.Outcome != outcomeBusy || g.AIAgent == nil || !g.AIAgent.BuiltIn || !g.IndependentPossible {
			t.Errorf("%+v", g)
		}
		if g := r.give1(a, kindFixSteps, nil, f); g.Outcome != outcomeMade {
			t.Errorf("the other kind: %+v", g)
		}
	})

	t.Run("a built-in check does not start beside it", func(t *testing.T) {
		q := postgres.NewAIWorkQueue(&postgres.DB{DB: r.db})
		f := r.finding()
		id := shared.MustIDFromString(f)
		r.give1(a, kindCheck, nil, f)
		_, _ = q.Ask(t.Context(), r.tenantA, r.member, []aitriage.QueueRequest{{Finding: id, Lane: aitriage.LanePress, Connection: "x"}})
		if _, err := q.AskAutomatic(t.Context(), r.tenantA, id, "x", 0, shared.ID{}, ""); err != nil {
			t.Fatal(err)
		}
		if n := r.count(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1`, f); n != 0 {
			t.Errorf("%d built-in checks beside the agent's", n)
		}
	})

	t.Run("both at the same moment, 50 times", func(t *testing.T) {
		q := postgres.NewAIWorkQueue(&postgres.DB{DB: r.db})
		for range 50 {
			f := r.finding()
			id := shared.MustIDFromString(f)
			var wg sync.WaitGroup
			wg.Go(func() { r.giveRaw(a, a.client, kindCheck, nil, f) })
			wg.Go(func() {
				_, _ = q.Ask(context.Background(), r.tenantA, r.member, []aitriage.QueueRequest{{Finding: id, Lane: aitriage.LanePress, Connection: "x"}})
			})
			wg.Wait()
			if n := r.count(`SELECT (SELECT count(*) FROM ai_triage_results WHERE finding_id = $1) + (SELECT count(*) FROM ai_runs WHERE subject_id = $1)`, f); n != 1 {
				t.Fatalf("%d on one finding, want 1", n)
			}
		}
	})
}

// consentRequest stores a request of a's application, as GET /oauth/authorize
// does, and returns its id.
func (r *workRig) consentRequest(a workAIAgent, scopes ...string) string {
	r.t.Helper()
	id := r.uid()
	e, err := mcpoauth.NewEndpoints(r.cfg.App.URL)
	if err != nil {
		r.t.Fatal(err)
	}
	r.exec(`INSERT INTO mcp_oauth_requests (id, client_ref, redirect_uri, code_challenge, resource, scopes, expires_at)
		VALUES ($1, $2, 'http://127.0.0.1/cb', $3, $4, $5, now() + interval '10 minutes')`, id, a.client, strings.Repeat("a", 43), e.Resource, pq.Array(scopes))
	return id
}

// ticked lists the kinds the consent page shows with a tick.
func (r *workRig) ticked(a workAIAgent, request string) string {
	r.t.Helper()
	code, out := r.call(a.web, http.MethodGet, "/api/v1/oauth/requests/"+request, nil)
	var ans struct {
		Work *struct {
			Kinds []struct {
				Kind   string `json:"kind"`
				Ticked bool   `json:"ticked"`
			} `json:"kinds"`
		} `json:"work"`
	}
	if err := json.Unmarshal([]byte(out), &ans); code != http.StatusOK || err != nil || ans.Work == nil || len(ans.Work.Kinds) != 2 {
		r.t.Fatalf("consent page: %d %.500s", code, out)
	}
	var got []string
	for _, k := range ans.Work.Kinds {
		if k.Ticked {
			got = append(got, k.Kind)
		}
	}
	slices.Sort(got)
	return strings.Join(got, " ")
}

func (r *workRig) allow(a workAIAgent, request string, body map[string]any) string {
	r.t.Helper()
	if code, out := r.call(a.web, http.MethodPost, "/api/v1/oauth/requests/"+request+"/approve", body); code != http.StatusOK {
		r.t.Fatalf("allow: %d %.300s", code, out)
	}
	var s []string
	r.scan(`SELECT granted_scopes FROM mcp_oauth_requests WHERE id = $1`, []any{request}, pq.Array(&s))
	return strings.Join(s, " ")
}

func TestAIAgentWork_KindsAreAgreedByThePerson(t *testing.T) {
	r := newWorkRig(t)
	const read = "mcp:findings.read"

	t.Run("declaring switches nothing on", func(t *testing.T) {
		a := r.aiAgent("member")
		if out := r.describe(a, skill(kindCheck), skill("write_code")); !strings.Contains(out, `{"kind":"check","state":"needs_consent"}`) || !strings.Contains(out, `{"kind":"write_code","state":"unknown_kind"}`) {
			t.Fatalf("describe_agent: %.500s", out)
		}
		req := r.consentRequest(a, read)
		if got := r.ticked(a, req); got != kindCheck {
			t.Errorf("ticked %q, want the declared kind", got)
		}
		if r.may(a) != "" || strings.Contains(r.scopes(a), workScope) {
			t.Error("on before the person agreed")
		}
		if code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding()); code != http.StatusForbidden || !strings.Contains(out, "KIND_NOT_AGREED") {
			t.Errorf("give before agreeing: %d %.300s", code, out)
		}
		if code, out := r.call(a.web, http.MethodPost, "/api/v1/oauth/requests/"+req+"/deny", nil); code != http.StatusOK || r.may(a) != "" {
			t.Errorf("after refusing: %d %.200s, may take %q", code, out, r.may(a))
		}
	})

	t.Run("a tick on the consent page is the agreement", func(t *testing.T) {
		a := r.aiAgent("member")
		r.describe(a, skill(kindCheck), skill(kindFixSteps))
		if got := r.allow(a, r.consentRequest(a, read), map[string]any{"kinds": []string{kindCheck}}); got != read+" "+workScope {
			t.Errorf("granted %q", got)
		}
		if r.may(a) != kindCheck {
			t.Errorf("may take %q", r.may(a))
		}
		if code, out := r.giveRaw(a, a.client, kindFixSteps, nil, r.finding()); code != http.StatusForbidden || !strings.Contains(out, "KIND_NOT_AGREED") {
			t.Errorf("the other kind: %d %.300s", code, out)
		}
		// No tick: not granted, even when asked for.
		if got := r.allow(a, r.consentRequest(a, read, workScope), map[string]any{"kinds": []string{}}); got != read || r.may(a) != "" {
			t.Errorf("granted %q, may take %q", got, r.may(a))
		}
	})

	t.Run("a page that says nothing about work changes nothing", func(t *testing.T) {
		a := r.aiAgent("member")
		r.describe(a, skill(kindCheck))
		if got := r.allow(a, r.consentRequest(a, read, workScope), nil); got != read || r.may(a) != "" {
			t.Errorf("granted %q, may take %q", got, r.may(a))
		}
		r.agree(a, kindCheck)
		if got := r.allow(a, r.consentRequest(a, read), nil); got != read+" "+workScope || r.may(a) != kindCheck {
			t.Errorf("agreed before: granted %q, may take %q", got, r.may(a))
		}
	})

	t.Run("a connection from before", func(t *testing.T) {
		a := r.aiAgent("member")
		if x := r.myAIAgents(a.mcpPerson); len(x) != 1 || !x[0].NeedsConsent || x[0].OffReason != "" {
			t.Fatalf("%+v", x)
		}
		r.agree(a, kindFixSteps)
		if x := r.myAIAgents(a.mcpPerson); x[0].NeedsConsent || r.may(a) != kindFixSteps || r.scopes(a) != read+" "+workScope {
			t.Errorf("%+v, scopes %q", x, r.scopes(a))
		}
		if g := r.give1(a, kindFixSteps, nil, r.finding()); g.Outcome != outcomeMade || r.myAIAgents(a.mcpPerson)[0].OpenWork != 1 {
			t.Errorf("%+v", g)
		}
		if code, _ := r.setKinds(a, "scan"); code != http.StatusBadRequest {
			t.Errorf("a kind that does not exist: %d", code)
		}
		colleague := r.aiAgent("member")
		for name, web := range map[string]string{"a colleague": colleague.web, "the administrator": r.tokenA, "another organization": r.tokenB} {
			if code, _ := r.call(web, http.MethodPut, myAIAgentsPath+"/"+a.client+"/kinds", map[string]any{"kinds": []string{kindCheck}}); code != http.StatusNotFound {
				t.Errorf("%s agrees for somebody else: %d, want 404", name, code)
			}
		}
		if r.may(a) != kindFixSteps {
			t.Errorf("somebody else changed the kinds: %s", r.may(a))
		}
	})

	t.Run("a kind declared later waits for a tick", func(t *testing.T) {
		a := r.aiAgent("member")
		r.describe(a, skill(kindCheck))
		r.agree(a, kindCheck)
		for range 3 {
			if out := r.describe(a, skill(kindCheck), skill(kindFixSteps)); !strings.Contains(out, `{"kind":"check","state":"on"}`) || !strings.Contains(out, `{"kind":"fix_steps","state":"needs_consent"}`) {
				t.Fatalf("describe_agent: %.500s", out)
			}
		}
		req := r.consentRequest(a, read)
		if got := r.ticked(a, req); got != kindCheck {
			t.Errorf("ticked %q: the new kind must be unticked", got)
		}
		if r.allow(a, req, map[string]any{"kinds": []string{kindCheck}}); r.may(a) != kindCheck {
			t.Errorf("may take %q", r.may(a))
		}
		// Declared less: no longer offered.
		r.describe(a, skill(kindFixSteps))
		if r.may(a) != "" {
			t.Errorf("may take %q after the agent left it out", r.may(a))
		}
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND actor_id = $2 AND action = 'mcp_agent.described'`, r.tenantA.String(), a.id.String()); n != 3 {
			t.Errorf("%d audit entries for 3 different declarations", n)
		}
	})

	t.Run("the eleventh call of an hour", func(t *testing.T) {
		a := r.aiAgent("member")
		for i := range 10 {
			if out := r.describe(a, skill(kindCheck)); strings.Contains(out, "too_often") {
				t.Fatalf("call %d: %.300s", i+1, out)
			}
		}
		if out := r.describe(a, skill(kindFixSteps)); !strings.Contains(out, "too_often") {
			t.Errorf("call 11: %.300s", out)
		}
		if n := r.count(`SELECT count(*) FROM mcp_connection_work WHERE person_id = $1 AND declared ? 'check' AND NOT declared ? 'fix_steps'`, a.id.String()); n != 1 {
			t.Error("the refused call changed the declaration")
		}
	})

	t.Run("not declared counts as yes", func(t *testing.T) {
		a := r.aiAgent("member")
		r.describe(a, skill(kindCheck), map[string]any{"kind": kindFixSteps, "touches_target": false, "cwe_ids": []string{"CWE-79"}})
		for _, k := range r.myAIAgents(a.mcpPerson)[0].Kinds {
			if want := k.Kind == kindCheck; k.TouchesTarget != want || !k.Declared || k.Agreed || k.May {
				t.Errorf("%+v", k)
			}
			if k.Kind == kindFixSteps && !slices.Equal(k.CWEIDs, []string{"CWE-79"}) {
				t.Errorf("weakness classes %v", k.CWEIDs)
			}
		}
		if out := r.describe(a, map[string]any{"kind": kindCheck, "cwe_ids": []string{"<b>79"}}); !strings.Contains(out, "invalid_argument") {
			t.Errorf("a class that is none: %.300s", out)
		}
	})

	t.Run("only a person's connection", func(t *testing.T) {
		if out := r.rpc("tools/list", map[string]any{}, "findings:read"); strings.Contains(out, "describe_agent") {
			t.Error("offered to an API key")
		}
		if out := r.tool("describe_agent", map[string]any{"skills": []any{skill(kindCheck)}}, "findings:read"); !strings.Contains(out, "connection_required") {
			t.Errorf("an API key: %.300s", out)
		}
	})
}

func TestAIAgentWork_SwitchedOffByTheAdministrator(t *testing.T) {
	r := newWorkRig(t)
	r.exec(`INSERT INTO user_mfa (user_id, secret_encrypted, enabled, enabled_at) VALUES ($1, 'x', true, NOW()) ON CONFLICT DO NOTHING`, r.userA.String())
	refused := func(t *testing.T, a workAIAgent, want bool) {
		t.Helper()
		code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding())
		if got := code == http.StatusForbidden && strings.Contains(out, "AGENT_WORK_OFF"); got != want {
			t.Errorf("%d %.300s, want refused %v", code, out, want)
		}
		if got := r.may(a) == ""; got != want {
			t.Errorf("may take %q, want refused %v", r.may(a), want)
		}
	}

	t.Run("one application", func(t *testing.T) {
		a, b := r.ready("member"), r.ready("member")
		open := r.give1(a, kindCheck, nil, r.finding())
		r.mcpSettings(map[string]any{"no_work_clients": []string{a.client}})
		r.wantStopped(open.WorkID, "not_allowed")
		refused(t, a, true)
		refused(t, b, false)
		if x := r.myAIAgents(a.mcpPerson); x[0].OffReason != "application_off" {
			t.Errorf("%+v", x)
		}
		// A page that does not know the switch leaves it alone.
		code, out := r.call(r.tokenA, http.MethodPut, "/api/v1/mcp-access/settings", map[string]any{"enabled": true, "any_client": true, "api_keys_allowed": true})
		if code != http.StatusOK || !strings.Contains(out, a.client) {
			t.Errorf("%d %.400s", code, out)
		}
		refused(t, a, true)
		r.mcpSettings(map[string]any{"no_work_clients": []string{}})
		refused(t, a, false)
	})

	t.Run("applications nobody verified, all with one switch", func(t *testing.T) {
		r.mcpSettings(map[string]any{"any_client": true, "no_work_unverified": true})
		verified := r.ready("member")
		// The same application, registered twice.
		a := r.aiAgent("member")
		b := r.lastConnection(mcpPerson{id: a.id, web: a.web, app: r.connect(r.tenantA, a.id, mcpoauth.ScopeFindingsRead)})
		for _, x := range []workAIAgent{a, b} {
			r.exec(`UPDATE mcp_oauth_clients SET kind = 'dynamic', tenant_id = NULL WHERE id = $1`, x.client)
		}
		for _, x := range []workAIAgent{a, b} {
			if code, out := r.setKinds(x, kindCheck); code != http.StatusForbidden || !strings.Contains(out, "AGENT_WORK_OFF") {
				t.Errorf("agree: %d %.300s", code, out)
			}
			refused(t, x, true)
		}
		refused(t, verified, false)
		r.mcpSettings(map[string]any{"no_work_unverified": false})
		for _, x := range []workAIAgent{a, b} {
			r.agree(x, kindCheck)
			refused(t, x, false)
		}
	})

	t.Run("no AI applications at all", func(t *testing.T) {
		a := r.ready("member")
		open := r.give1(a, kindCheck, nil, r.finding())
		r.mcpSettings(map[string]any{"enabled": false})
		r.wantStopped(open.WorkID, "not_allowed")
		code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding())
		if code != http.StatusForbidden || !strings.Contains(out, "AGENT_WORK_OFF") {
			t.Errorf("%d %.300s", code, out)
		}
	})
}

func TestAIAgentWork_Stops(t *testing.T) {
	r := newWorkRig(t)
	stop := func(web, work string) (int, string) {
		return r.call(web, http.MethodPost, aiAgentStopPath+work+"/cancel", nil)
	}
	workOf := func(web, finding string) (int, string) {
		return r.call(web, http.MethodGet, "/api/v1/findings/"+finding+"/agent-work", nil)
	}

	t.Run("by the giver or an administrator, by nobody else", func(t *testing.T) {
		a, b := r.ready("member"), r.aiAgent("member")
		x, y := r.give1(a, kindCheck, nil, r.finding()), r.give1(a, kindCheck, nil, r.finding())
		if code, out := stop(b.web, x.WorkID); code != http.StatusNotFound {
			t.Errorf("a colleague: %d %.200s", code, out)
		}
		if code, out := stop(r.tokenB, x.WorkID); code != http.StatusNotFound {
			t.Errorf("another organization: %d %.200s", code, out)
		}
		r.wantWaiting(x.WorkID)
		for range 2 { // the second time changes nothing
			if code, out := stop(a.web, x.WorkID); code != http.StatusOK {
				t.Fatalf("the giver: %d %.200s", code, out)
			}
		}
		if code, out := stop(r.tokenA, y.WorkID); code != http.StatusOK {
			t.Errorf("the administrator: %d %.200s", code, out)
		}
		r.wantStopped(x.WorkID, "by_person")
		r.wantStopped(y.WorkID, "by_person")
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ai_work.stopped' AND resource_id = $2`, r.tenantA.String(), x.WorkID); n != 1 {
			t.Errorf("%d audit entries, want 1", n)
		}
	})

	t.Run("the finding shows it to who may open it", func(t *testing.T) {
		a, b := r.ready("member"), r.aiAgent("member")
		f := r.finding()
		g := r.give1(a, kindCheck, map[string]any{"note": "only for the agent"}, f)
		for name, web := range map[string]string{"giver": a.web, "colleague": b.web} {
			code, out := workOf(web, f)
			if code != http.StatusOK || !strings.Contains(out, g.WorkID) || !strings.Contains(out, `"state":"waiting"`) {
				t.Errorf("%s: %d %.400s", name, code, out)
			}
			if strings.Contains(out, "only for the agent") != (name == "giver") {
				t.Errorf("%s: the note", name)
			}
		}
		if code, _ := workOf(r.tokenB, f); code != http.StatusNotFound {
			t.Errorf("another organization: %d", code)
		}
		if code, _ := workOf(b.web, r.findingOut); code != http.StatusNotFound {
			t.Errorf("a finding out of sight: %d", code)
		}
	})

	t.Run("disconnecting ends it at once", func(t *testing.T) {
		a := r.ready("member")
		g := r.give1(a, kindCheck, nil, r.finding())
		// A second sign-in of the same application is still there.
		second := r.uid()
		r.exec(`INSERT INTO mcp_oauth_grants (id, tenant_id, user_id, client_ref, resource, scopes, expires_at, approved_at)
			SELECT $1, tenant_id, user_id, client_ref, resource, scopes, expires_at, approved_at FROM mcp_oauth_grants WHERE id = $2`, second, a.grant)
		drop := func(grant string) {
			if code, out := r.call(a.web, http.MethodDelete, "/api/v1/mcp-access/my-connections/"+grant, nil); code != http.StatusNoContent && code != http.StatusOK {
				t.Fatalf("disconnect: %d %.200s", code, out)
			}
		}
		drop(a.grant)
		r.wantWaiting(g.WorkID)
		drop(second)
		r.wantStopped(g.WorkID, "disconnected")
		if n := r.count(`SELECT count(*) FROM mcp_connection_work WHERE person_id = $1`, a.id.String()); n != 0 {
			t.Error("the agreement outlives the disconnect")
		}
	})

	t.Run("a sign-in that ran out does not", func(t *testing.T) {
		a := r.ready("member")
		g := r.give1(a, kindCheck, nil, r.finding())
		r.exec(`UPDATE mcp_oauth_grants SET expires_at = now() - interval '1 minute' WHERE id = $1`, a.grant)
		if code, _ := r.giveRaw(a, a.client, kindCheck, nil, r.finding()); code != http.StatusConflict {
			t.Errorf("give without a live connection: %d", code)
		}
		r.wantWaiting(g.WorkID)
	})

	t.Run("leaving the organization", func(t *testing.T) {
		a := r.ready("member")
		g := r.give1(a, kindCheck, nil, r.finding())
		r.exec(`UPDATE mcp_oauth_grants SET revoked_at = now(), revoked_reason = 'membership' WHERE id = $1`, a.grant)
		r.wantStopped(g.WorkID, "person_left")
	})

	t.Run("a kind unticked", func(t *testing.T) {
		a := r.ready("member")
		x, y := r.give1(a, kindCheck, nil, r.finding()), r.give1(a, kindFixSteps, nil, r.finding())
		r.agree(a, kindFixSteps)
		r.wantStopped(x.WorkID, "by_person")
		r.wantWaiting(y.WorkID)
		if r.agree(a); strings.Contains(r.scopes(a), workScope) {
			t.Error("no kind, but the scope is still there")
		}
		r.wantStopped(y.WorkID, "by_person")
	})

	t.Run("what the sweep finds", func(t *testing.T) {
		a, gone := r.ready("member"), r.ready("member")
		give := func(p workAIAgent) (finding, work string) {
			f := r.finding()
			return f, r.give1(p, kindCheck, nil, f).WorkID
		}
		closed, closedWork := give(a)
		hidden, hiddenWork := give(a)
		deleted, deletedWork := give(a)
		_, oldWork := give(a)
		_, freshWork := give(a)
		_, goneWork := give(gone)
		r.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, closed)
		r.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, hidden)
		r.exec(`DELETE FROM findings WHERE id = $1`, deleted)
		r.exec(`UPDATE ai_runs SET created_at = now() - interval '8 days' WHERE id = $1`, oldWork)
		r.exec(`DELETE FROM tenant_members WHERE user_id = $1`, gone.id.String())
		if err := r.sweepAIAgentWork(); err != nil {
			t.Fatal(err)
		}
		r.wantStopped(closedWork, "finding_closed")
		r.wantStopped(hiddenWork, "out_of_scope")
		r.wantStopped(deletedWork, "finding_deleted")
		r.wantStopped(goneWork, "person_left")
		r.wantWaiting(freshWork)
		if status, _, open := r.state(oldWork); status != "failed" || open {
			t.Errorf("after 7 days: %s, open %v", status, open)
		}
	})
}

// sweepAIAgentWork runs the job that ends work nobody can do any more.
func (r *workRig) sweepAIAgentWork() error {
	_, err := r.services.AIAgentWork.Sweep(context.Background())
	return err
}
