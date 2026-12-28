package server

// How work given to a connected AI agent ends, and the limits of it
// (docs/specs/agent-work.md): with every right it stands on, whether the agent
// ever asks or not, once in the audit log each time, and never while the agent
// is at it.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// onlyRights leaves a member with these permissions alone. They stay on the list
// of who can use AI, so that the missing permission is what counts.
func (r *workRig) onlyRights(a workAIAgent, perms ...string) {
	r.t.Helper()
	r.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2
		AND role_id NOT IN (SELECT id FROM roles WHERE ai_level IS NOT NULL)`, a.id.String(), r.tenantA.String())
	if len(perms) > 0 {
		role := r.uid()
		r.exec(`INSERT INTO roles (id, tenant_id, slug, name) VALUES ($1::uuid, $2, $3, $3)`, role, r.tenantA.String(), "r"+role)
		for _, p := range perms {
			r.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role, p)
		}
		r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, a.id.String(), r.tenantA.String(), role)
	}
	r.services.PermCache.Invalidate(context.Background(), r.tenantA.String(), a.id.String())
}

// blockEverywhere is the platform administrator blocking an application.
func (r *workRig) blockEverywhere(a workAIAgent) {
	r.t.Helper()
	if err := postgres.NewMCPOAuthRepository(&postgres.DB{DB: r.db}).
		SetClientBlockedForPlatform(context.Background(), shared.MustIDFromString(a.client), true, time.Now()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *workRig) mustSweep() {
	r.t.Helper()
	if err := r.sweepAIAgentWork(); err != nil {
		r.t.Fatal(err)
	}
}

// minuteLater lets a minute go by since the work ended: its own request has that
// long to write the entry about a stop.
func (r *workRig) minuteLater(work string) {
	r.t.Helper()
	r.exec(`UPDATE ai_runs SET completed_at = completed_at - interval '61 seconds' WHERE id = $1`, work)
}

// wantAudit wants one entry about the end of the work, with its cause.
func (r *workRig) wantAudit(work, reason string) {
	r.t.Helper()
	if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ai_work.stopped' AND resource_id = $2 AND metadata->>'reason' = $3`,
		r.tenantA.String(), work, reason); n != 1 {
		r.t.Errorf("%d audit entries with reason %s, want 1", n, reason)
	}
	if n := r.count(`SELECT count(*) FROM audit_logs WHERE action = 'ai_work.stopped' AND resource_id = $1`, work); n != 1 {
		r.t.Errorf("%d audit entries about the end, want 1", n)
	}
}

func TestAIAgentWork_EndsWithTheRightItStandsOn(t *testing.T) {
	r := newWorkRig(t)
	other := r.ready("member")

	// The agent never asks for work here: what it does or does not do must not
	// decide how long a finding stays taken.
	for _, c := range []struct {
		name string
		lose func(a workAIAgent)
	}{
		{"the finding is out of the person's sight", func(a workAIAgent) {
			r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, a.id.String())
		}},
		{"no more right to have an agent take work", func(a workAIAgent) { r.onlyRights(a, "findings:read", "ai_triage:trigger") }},
		{"no more right to read findings", func(a workAIAgent) { r.onlyRights(a, "ai_work:take", "ai_triage:trigger") }},
		{"no more right to start an AI check", func(a workAIAgent) { r.onlyRights(a, "findings:read", "ai_work:take") }},
		{"no role left", func(a workAIAgent) { r.onlyRights(a) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, f := r.ready("member"), r.finding()
			beside := r.give1(other, kindFixSteps, nil, f)
			work := r.give1(a, kindCheck, nil, f).WorkID
			r.mustSweep()
			r.wantWaiting(work)
			c.lose(a)
			r.mustSweep()
			r.wantStopped(work, "no_access")
			r.wantAudit(work, "no_access")
			r.wantWaiting(beside.WorkID)
			if g := r.give1(other, kindCheck, nil, f); g.Outcome != outcomeMade {
				t.Errorf("the finding is still taken: %+v", g)
			}
		})
	}

	t.Run("only what the person cannot open", func(t *testing.T) {
		a := r.ready("member")
		second := r.seedAsset(r.tenantA)
		r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			a.id.String(), r.tenantA.String(), second)
		stays, goes := r.give1(a, kindCheck, nil, r.finding()), r.give1(a, kindCheck, nil, r.seedFinding(r.tenantA, second))
		r.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, a.id.String(), second)
		r.mustSweep()
		r.wantWaiting(stays.WorkID)
		r.wantStopped(goes.WorkID, "no_access")
	})

	t.Run("a finding that became one of a pentest", func(t *testing.T) {
		x, y := r.finding(), r.finding()
		campaign, source := r.give1(other, kindCheck, nil, x), r.give1(other, kindCheck, nil, y)
		r.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, x, r.campaign)
		r.exec(`UPDATE findings SET source = 'incident' WHERE id = $1`, y)
		r.mustSweep()
		r.wantStopped(campaign.WorkID, "not_allowed")
		r.wantStopped(source.WorkID, "not_allowed")
	})

	t.Run("an application blocked for the whole platform", func(t *testing.T) {
		a := r.ready("member")
		work, kept := r.give1(a, kindCheck, nil, r.finding()), r.give1(other, kindCheck, nil, r.finding())
		r.blockEverywhere(a)
		// At once, without the sweep.
		r.wantStopped(work.WorkID, "not_allowed")
		r.wantWaiting(kept.WorkID)
		if code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding()); code != http.StatusConflict {
			t.Errorf("give to a blocked application: %d %.200s", code, out)
		}
		r.mustSweep()
		r.wantAudit(work.WorkID, "not_allowed")
	})

	t.Run("work left over with a blocked application", func(t *testing.T) {
		a := r.ready("member")
		work := r.give1(a, kindCheck, nil, r.finding())
		r.exec(`UPDATE mcp_oauth_clients SET blocked_at = now() WHERE id = $1`, a.client)
		r.mustSweep()
		r.wantStopped(work.WorkID, "not_allowed")
	})
}

// Seven days without an answer count from the last sign of the agent, not from
// the day the work was given.
func TestAIAgentWork_AgeCountsFromTheLastSign(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	seen, silent := r.give1(a, kindCheck, nil, r.finding()).WorkID, r.give1(a, kindCheck, nil, r.finding()).WorkID
	r.exec(`UPDATE ai_runs SET created_at = now() - interval '8 days' WHERE id = ANY($1::uuid[])`, "{"+seen+","+silent+"}")
	r.exec(`UPDATE ai_run_handoffs SET last_seen_at = now() - interval '2 hours' WHERE run_id = $1`, seen)
	r.exec(`UPDATE ai_run_handoffs SET last_seen_at = now() - interval '169 hours' WHERE run_id = $1`, silent)
	r.mustSweep()
	r.wantWaiting(seen)
	if status, stop, open := r.state(silent); status != "failed" || stop != "no_answer" || open {
		t.Errorf("seen 169 hours ago: %s %q open %v", status, stop, open)
	}
	r.wantAudit(silent, "no_answer")
}

// Whatever ends work leaves one audit entry with the cause.
func TestAIAgentWork_EveryEndIsInTheAuditLog(t *testing.T) {
	r := newWorkRig(t)
	other := r.ready("member")
	for _, e := range []struct {
		name, reason string
		end          func(a workAIAgent, finding, work string)
	}{
		{"the giver stops it", "by_person", func(a workAIAgent, _, work string) {
			if code, out := r.call(a.web, http.MethodPost, aiAgentStopPath+work+"/cancel", nil); code != http.StatusOK {
				t.Fatalf("stop: %d %.200s", code, out)
			}
		}},
		{"the tick is gone", "by_person", func(a workAIAgent, _, _ string) { r.agree(a) }},
		{"disconnected", "disconnected", func(a workAIAgent, _, _ string) {
			r.exec(`UPDATE mcp_oauth_grants SET revoked_at = now(), revoked_reason = 'user' WHERE id = $1`, a.grant)
		}},
		{"left", "person_left", func(a workAIAgent, _, _ string) {
			r.exec(`DELETE FROM tenant_members WHERE user_id = $1`, a.id.String())
		}},
		{"closed", "finding_closed", func(_ workAIAgent, f, _ string) {
			r.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, f)
		}},
		{"out of scope", "out_of_scope", func(_ workAIAgent, f, _ string) {
			r.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f)
		}},
		{"deleted", "finding_deleted", func(_ workAIAgent, f, _ string) {
			r.exec(`DELETE FROM findings WHERE id = $1`, f)
		}},
		{"given to another", "given_to_other", func(_ workAIAgent, f, work string) {
			r.exec(`UPDATE ai_runs SET created_at = now() - interval '61 minutes' WHERE id = $1`, work)
			if g := r.give1(other, kindCheck, nil, f); g.Outcome != outcomeMade {
				t.Fatalf("%+v", g)
			}
		}},
		{"switched off", "not_allowed", func(a workAIAgent, _, _ string) {
			r.mcpSettings(map[string]any{"no_work_clients": []string{a.client}})
		}},
	} {
		t.Run(e.name, func(t *testing.T) {
			a, f := r.ready("member"), r.finding()
			work := r.give1(a, kindCheck, map[string]any{"note": "words for the agent"}, f).WorkID
			e.end(a, f, work)
			r.minuteLater(work)
			r.mustSweep()
			r.mustSweep()
			r.wantStopped(work, e.reason)
			r.wantAudit(work, e.reason)
			if n := r.count(`SELECT count(*) FROM audit_logs WHERE resource_id = $1 AND (metadata::text || message) LIKE '%words for%'`, work); n != 0 {
				t.Error("the note is in the audit log")
			}
		})
	}
}

// schema runs statements as the role that owns the tables; the server's own may
// only read and write rows.
func (r *workRig) schema() func(q string) {
	r.t.Helper()
	owner := testdb.OpenMigrator(r.t)
	return func(q string) {
		r.t.Helper()
		if _, err := owner.ExecContext(context.Background(), q); err != nil {
			r.t.Fatalf("%v\n%s", err, q)
		}
	}
}

// refuse makes the database refuse new rows of table that meet when, until the
// returned function is called.
func (r *workRig) refuse(table, when string) (allow func()) {
	r.t.Helper()
	change := r.schema()
	name := "zz_refuse_" + strings.ReplaceAll(r.uid(), "-", "")
	change(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`)
	change(`CREATE TRIGGER ` + name + ` BEFORE INSERT ON ` + table + ` FOR EACH ROW WHEN (` + when + `) EXECUTE FUNCTION ` + name + `()`)
	gone := false
	allow = func() {
		if gone {
			return
		}
		gone = true
		change(`DROP FUNCTION IF EXISTS ` + name + `() CASCADE`)
	}
	r.t.Cleanup(allow)
	return allow
}

// An entry the audit log refuses is not lost, and holds back no other.
func TestAIAgentWork_ARefusedAuditEntryComesLater(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")

	t.Run("of a person who stops work", func(t *testing.T) {
		work := r.give1(a, kindCheck, nil, r.finding()).WorkID
		allow := r.refuse("audit_logs", `NEW.resource_id = '`+work+`'`)
		if code, out := r.call(a.web, http.MethodPost, aiAgentStopPath+work+"/cancel", nil); code != http.StatusOK {
			t.Fatalf("stop: %d %.200s", code, out)
		}
		r.wantStopped(work, "by_person")
		allow()
		r.minuteLater(work)
		r.mustSweep()
		r.mustSweep()
		r.wantAudit(work, "by_person")
	})

	t.Run("of an administrator who stops it", func(t *testing.T) {
		work := r.give1(a, kindCheck, nil, r.finding()).WorkID
		allow := r.refuse("audit_logs", `NEW.resource_id = '`+work+`'`)
		if code, out := r.call(r.tokenA, http.MethodPost, aiAgentStopPath+work+"/cancel", nil); code != http.StatusOK {
			t.Fatalf("stop: %d %.200s", code, out)
		}
		allow()
		r.minuteLater(work)
		r.mustSweep()
		r.wantAudit(work, "by_person")
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE resource_id = $1 AND actor_id = $2`, work, r.userA.String()); n != 1 {
			t.Error("the entry does not say who stopped it")
		}
	})

	t.Run("of a tick taken away", func(t *testing.T) {
		b := r.ready("member")
		work := r.give1(b, kindCheck, nil, r.finding()).WorkID
		r.agree(b)
		r.minuteLater(work)
		r.mustSweep()
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE resource_id = $1 AND actor_id = $2`, work, b.id.String()); n != 1 {
			t.Error("the entry does not say whose choice ended it")
		}
	})

	t.Run("of the sweep, with others behind it", func(t *testing.T) {
		// More than one part of the sweep is refused, all of it before the last.
		first := "00000000-0000-4000-8000-"
		r.exec(`WITH runs AS (
				INSERT INTO ai_runs (id, tenant_id, use_case, kind, subject_type, subject_id, executor, status, data_class, trigger, accountable)
				SELECT ($2::text || lpad(i::text, 12, '0'))::uuid, $1::uuid, 'triage', 'handoff_check.v1', 'finding', gen_random_uuid(), 'external', 'canceled', 'internal', 'on_demand', '[]'
				FROM generate_series(1, 230) i RETURNING id, subject_id)
			INSERT INTO ai_run_handoffs (run_id, tenant_id, person_id, client_ref, ai_agent_name, finding_id, kind, batch_id, open, stop_reason, audit_due)
			SELECT id, $1::uuid, $3::uuid, $4::uuid, 'x', subject_id, 'check', gen_random_uuid(), false, 'no_access', true FROM runs`,
			r.tenantA.String(), first, a.id.String(), a.client)
		t.Cleanup(func() { r.exec(`DELETE FROM ai_runs WHERE id::text LIKE $1`, first+"%") })
		allow := r.refuse("audit_logs", `NEW.resource_id LIKE '`+first+`%'`)
		f := r.finding()
		work := r.give1(a, kindCheck, nil, f).WorkID
		r.exec(`UPDATE findings SET status = 'resolved' WHERE id = $1`, f)
		if err := r.sweepAIAgentWork(); err == nil {
			t.Error("the sweep says nothing about entries it could not write")
		}
		r.wantAudit(work, "finding_closed")
		allow()
		r.mustSweep()
		if n := r.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $2 AND action = 'ai_work.stopped' AND resource_id LIKE $1`, first+"%", r.tenantA.String()); n != 230 {
			t.Errorf("%d of 230 entries after the refusal ended", n)
		}
	})
}

// Stopping writes its entry with a connection of its own. Many stops with few
// connections never wait for each other, and the entry is there once.
func TestAIAgentWork_ManyStopsWithFewConnections(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	most := r.db.Stats().MaxOpenConnections
	for range 3 {
		work := r.give1(a, kindCheck, nil, r.finding()).WorkID
		r.db.SetMaxOpenConns(2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					if err := r.services.AIAgentWork.Stop(context.Background(), r.tenantA, a.id, shared.MustIDFromString(work), false, mcpoauth.Actor{}); err != nil {
						t.Errorf("stop: %v", err)
					}
				})
			}
			wg.Wait()
		}()
		select {
		case <-done:
			r.db.SetMaxOpenConns(most)
		case <-time.After(10 * time.Second):
			r.db.SetMaxOpenConns(most)
			<-done
			t.Fatal("five stops wait for each other's connection")
		}
		r.wantStopped(work, "by_person")
		r.wantAudit(work, "by_person")
		r.minuteLater(work)
		r.mustSweep()
		r.wantAudit(work, "by_person")
	}
}

// A stop that cannot be stored says so, and the audit log does not claim it.
func TestAIAgentWork_AStopThatIsNotStored(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	work := r.give1(a, kindCheck, nil, r.finding()).WorkID
	change := r.schema()
	name := "zz_late_" + strings.ReplaceAll(r.uid(), "-", "")
	change(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`)
	t.Cleanup(func() { change(`DROP FUNCTION ` + name + `() CASCADE`) })
	change(`CREATE CONSTRAINT TRIGGER ` + name + ` AFTER UPDATE ON ai_run_handoffs DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW WHEN (NEW.run_id = '` + work + `') EXECUTE FUNCTION ` + name + `()`)
	if err := r.services.AIAgentWork.Stop(context.Background(), r.tenantA, a.id, shared.MustIDFromString(work), false, mcpoauth.Actor{}); err == nil {
		t.Error("a stop that was not stored is answered as one")
	}
	r.wantWaiting(work)
	if n := r.count(`SELECT count(*) FROM audit_logs WHERE action = 'ai_work.stopped' AND resource_id = $1`, work); n != 0 {
		t.Errorf("%d entries about a stop that did not happen", n)
	}
}

// The sweep leaves a stop alone while its entry is being written.
func TestAIAgentWork_TheSweepBesideAStop(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	work := r.give1(a, kindCheck, nil, r.finding()).WorkID
	change := r.schema()
	name := "zz_slow_" + strings.ReplaceAll(r.uid(), "-", "")
	change(`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$`)
	t.Cleanup(func() { change(`DROP FUNCTION ` + name + `() CASCADE`) })
	change(`CREATE TRIGGER ` + name + ` BEFORE INSERT ON audit_logs FOR EACH ROW WHEN (NEW.resource_id = '` + work + `') EXECUTE FUNCTION ` + name + `()`)
	done := make(chan error, 1)
	go func() {
		done <- r.services.AIAgentWork.Stop(context.Background(), r.tenantA, a.id, shared.MustIDFromString(work), false, mcpoauth.Actor{})
	}()
	for end := time.Now().Add(10 * time.Second); r.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep'`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no entry is being written")
		}
	}
	r.wantStopped(work, "by_person") // stored before its entry
	r.mustSweep()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.minuteLater(work)
	r.mustSweep()
	r.wantAudit(work, "by_person")
}

// One entry for each giving names the findings, twenty at most.
func TestAIAgentWork_TheEntryOfAGivingNamesTheFindings(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	findings := make([]string, 23)
	for i := range findings {
		findings[i] = r.finding()
	}
	r.give(a, kindCheck, nil, findings...)
	var named []string
	var count int
	r.scan(`SELECT ARRAY(SELECT jsonb_array_elements_text(metadata->'finding_ids')), (metadata->>'findings')::int FROM audit_logs
		WHERE tenant_id = $1 AND actor_id = $2 AND action = 'ai_work.given'`, []any{r.tenantA.String(), a.id.String()}, pq.Array(&named), &count)
	if count != 23 || !slices.Equal(named, findings[:20]) {
		t.Errorf("%d findings, names %v; want 23 and the first 20", count, named)
	}
}

// The notice about work that went to another agent is sent by the sweep, and
// again when it could not be sent.
func TestAIAgentWork_TheNoticeOfTheSweepIsNotLost(t *testing.T) {
	r := newWorkRig(t)
	a, b, f := r.ready("member"), r.ready("member"), r.finding()
	r.exec(`UPDATE ai_runs SET created_at = now() - interval '61 minutes' WHERE id = $1`, r.give1(a, kindCheck, nil, f).WorkID)
	notices := func() int {
		return r.count(`SELECT count(*) FROM notifications WHERE audience_id = $1 AND notification_type = 'agent_work'`, a.id.String())
	}
	if g := r.give1(b, kindCheck, nil, f); g.Outcome != outcomeMade {
		t.Fatalf("%+v", g)
	}
	if n := notices(); n != 0 {
		t.Errorf("%d notices sent in the request of somebody else", n)
	}
	allow := r.refuse("notifications", `NEW.audience_id = '`+a.id.String()+`'`)
	_ = r.sweepAIAgentWork()
	allow()
	r.mustSweep()
	r.mustSweep()
	if n := notices(); n != 1 {
		t.Errorf("%d notices after one that could not be sent, want 1", n)
	}
}

func TestAIAgentWork_AThousandAtMost(t *testing.T) {
	r := newWorkRig(t)
	// fill opens n pieces of work that are there already.
	fill := func(a workAIAgent, n int) {
		r.exec(`WITH runs AS (
				INSERT INTO ai_runs (tenant_id, use_case, kind, subject_type, subject_id, executor, status, data_class, trigger, accountable)
				SELECT $1::uuid, 'triage', 'handoff_check.v1', 'finding', gen_random_uuid(), 'external', 'queued', 'internal', 'on_demand', '[]'
				FROM generate_series(1, $4::int) RETURNING id, subject_id)
			INSERT INTO ai_run_handoffs (run_id, tenant_id, person_id, client_ref, ai_agent_name, finding_id, kind, batch_id)
			SELECT id, $1::uuid, $2::uuid, $3::uuid, 'x', subject_id, 'check', gen_random_uuid() FROM runs`,
			r.tenantA.String(), a.id.String(), a.client, n)
	}
	open := func(a workAIAgent) int {
		return r.count(`SELECT count(*) FROM ai_run_handoffs WHERE person_id = $1 AND open`, a.id.String())
	}

	t.Run("one after another", func(t *testing.T) {
		a := r.ready("member")
		fill(a, 998)
		if code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding(), r.finding(), r.finding()); code != http.StatusConflict ||
			!strings.Contains(out, "AGENT_WORK_LIMIT") || open(a) != 998 {
			t.Errorf("three for two places: %d %.200s, %d open", code, out, open(a))
		}
		r.give(a, kindCheck, nil, r.finding(), r.finding())
		if code, out := r.giveRaw(a, a.client, kindFixSteps, nil, r.finding()); code != http.StatusConflict ||
			!strings.Contains(out, "AGENT_WORK_LIMIT") || open(a) != 1000 {
			t.Errorf("the 1,001st: %d %.200s, %d open", code, out, open(a))
		}
		// Another agent has its own thousand.
		b := r.ready("member")
		if g := r.give1(b, kindCheck, nil, r.finding()); g.Outcome != outcomeMade {
			t.Errorf("%+v", g)
		}
	})

	t.Run("at the same moment", func(t *testing.T) {
		a := r.ready("member")
		fill(a, 995)
		findings := make([]string, 12)
		for i := range findings {
			findings[i] = r.finding()
		}
		codes := make([]int, len(findings))
		var wg sync.WaitGroup
		for i, f := range findings {
			wg.Go(func() { codes[i], _ = r.giveRaw(a, a.client, kindCheck, nil, f) })
		}
		wg.Wait()
		ok := 0
		for _, c := range codes {
			if c == http.StatusOK {
				ok++
			}
		}
		if ok != 5 || open(a) != 1000 {
			t.Errorf("%d given, %d open, want 5 and 1000", ok, open(a))
		}
	})
}

// With AI triage off for the organization nothing more is given or described;
// taking work back and reading what was given stay possible.
func TestAIAgentWork_FollowsTheModuleSwitch(t *testing.T) {
	r := newWorkRig(t)
	a := r.ready("member")
	f := r.finding()
	work := r.give1(a, kindCheck, nil, f).WorkID
	r.exec(`INSERT INTO tenant_feature_denies (tenant_id, feature, reason) VALUES ($1, 'ai_triage', 'it')`, r.tenantA.String())
	r.handlers.ModuleGate.Invalidate(r.tenantA.String())

	if code, out := r.giveRaw(a, a.client, kindCheck, nil, r.finding()); code != http.StatusForbidden || !strings.Contains(out, "MODULE") {
		t.Errorf("give: %d %.300s", code, out)
	}
	if out := r.describe(a, skill(kindCheck)); strings.Contains(out, "needs_consent") || strings.Contains(out, `"state":"on"`) {
		t.Errorf("describe_agent: %.300s", out)
	}
	if code, out := r.call(a.web, http.MethodGet, "/api/v1/findings/"+f+"/agent-work", nil); code != http.StatusOK || !strings.Contains(out, work) {
		t.Errorf("what was given: %d %.300s", code, out)
	}
	if code, out := r.call(a.web, http.MethodPost, aiAgentStopPath+work+"/cancel", nil); code != http.StatusOK {
		t.Errorf("stop: %d %.300s", code, out)
	}
	r.wantStopped(work, "by_person")
}
