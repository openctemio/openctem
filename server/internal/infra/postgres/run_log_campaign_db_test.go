package postgres

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"

	apprunlog "github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/runlog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// aboutPentestFindings makes a third of the jobs checks and validations of the
// findings of two pentest campaigns, in turns, and returns the ids of those of
// the first one.
func aboutPentestFindings(t *testing.T, f *runTasksFixture, campaigns [2]shared.ID) []string {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	asset := shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'pentested.example.net', 'subdomain')`, asset.String(), f.tenant.String())
	rows, err := f.db.QueryContext(f.ctx, `SELECT id FROM commands WHERE tenant_id = $1 ORDER BY created_at, id`, f.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var jobs, first []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(jobs); i += 3 {
		finding, campaign := shared.NewID().String(), campaigns[i/3%2]
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, 'pentest', 't', 'm', 'high', $1::text, 'in_review', $4)`, finding, f.tenant.String(), asset.String(), campaign.String())
		if i/6%2 == 0 {
			exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at, check_command_id)
				VALUES ($1, $2, $3, 'manual', 'confirmed', 'tpl', 'https://a.example.com', now() + interval '1 hour', $4)`,
				shared.NewID().String(), f.tenant.String(), finding, jobs[i])
		} else {
			exec(`UPDATE commands SET type = 'validate', payload = payload || jsonb_build_object('finding_id', $3::text) WHERE tenant_id = $1 AND id = $2`,
				f.tenant.String(), jobs[i], finding)
		}
		exec(`UPDATE scan_run_logs SET about_finding = true WHERE tenant_id = $1 AND command_id = $2`, f.tenant.String(), jobs[i])
		if campaign == campaigns[0] {
			first = append(first, jobs[i])
		}
	}
	return first
}

// Many questions of somebody outside a pentest campaign: each is answered as if
// the tasks about the campaign's findings did not exist, whatever its host. It
// only says that tasks are left out (Limited), when one ran in its window, and
// then its answer is never no.
func TestRunLog_ManyQuestionsLeaveOutHiddenTasks_DB(t *testing.T) {
	limited, open, onlyHidden := 0, 0, 0
	for seed := range uint64(6) {
		f := newRunTasksFixture(t)
		repo := NewRunLogRepository(&DB{DB: f.db})
		r, end := rand.New(rand.NewPCG(seed, 680)), time.Now().UTC().Truncate(time.Second)
		seedRandomRunLogs(t, f, repo, r, end, 40+int(seed)*15)
		campaigns, outside, member := [2]shared.ID{shared.NewID(), shared.NewID()}, shared.NewID(), shared.NewID()
		for i, c := range campaigns {
			if _, err := f.db.ExecContext(f.ctx, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, c.String(), f.tenant.String()); err != nil {
				t.Fatal(err)
			}
			for _, u := range []shared.ID{outside, member} {
				if u == outside && i == 0 {
					continue // on the second campaign only
				}
				if _, err := f.db.ExecContext(f.ctx, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@lookup.test', 'n') ON CONFLICT DO NOTHING`, u.String()); err != nil {
					t.Fatal(err)
				}
				if _, err := f.db.ExecContext(f.ctx, `INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`,
					f.tenant.String(), c.String(), u.String()); err != nil {
					t.Fatal(err)
				}
			}
		}
		hidden := aboutPentestFindings(t, f, campaigns)
		svc := apprunlog.NewService(repo, nil)
		ask := func(who *shared.ID) []apprunlog.LookupResult {
			t.Helper()
			qs := randomQuestions(rand.New(rand.NewPCG(seed, 1)), end, 120, true)
			for i := range qs {
				qs[i].CampaignReader = who
			}
			many, err := svc.LookupMany(f.ctx, f.tenant, qs)
			if err != nil {
				t.Fatal(err)
			}
			for i, q := range qs {
				one, err := svc.Lookup(f.ctx, f.tenant, q)
				if err != nil {
					t.Fatal(err)
				}
				one, got := firstMatch(one), firstMatch(many[i])
				if !reflect.DeepEqual(one, got) {
					t.Errorf("seed %d, %s from %s to %s:\n one %+v\nmany %+v", seed, q.Subject, q.From, q.To, one, got)
				}
				many[i] = got
			}
			return many
		}
		all, on, with := ask(nil), ask(&member), ask(&outside)
		if !reflect.DeepEqual(all, on) {
			t.Errorf("seed %d: a member of both campaigns gets other answers than somebody no campaign limits", seed)
		}
		for _, q := range []string{
			`DELETE FROM finding_retests WHERE tenant_id = $1 AND check_command_id = ANY($2::uuid[])`,
			`DELETE FROM scan_run_logs WHERE tenant_id = $1 AND command_id = ANY($2::uuid[])`,
			`DELETE FROM commands WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
		} {
			if _, err := f.db.ExecContext(f.ctx, q, f.tenant.String(), pq.Array(hidden)); err != nil {
				t.Fatal(err)
			}
		}
		for i, without := range ask(&outside) {
			got := with[i]
			if without.Limited {
				t.Errorf("seed %d, question %d: limited although nothing is left out", seed, i)
			}
			if got.Limited {
				limited++
				if got.Answer == apprunlog.AnswerNo {
					t.Errorf("seed %d, question %d: no, although tasks are left out", seed, i)
				}
				if without.Answer == apprunlog.AnswerNo {
					without.Answer = apprunlog.AnswerNotRecorded
				}
			} else {
				open++
			}
			if len(got.Matches) == 0 && len(all[i].Matches) > 0 {
				onlyHidden++
				if !got.Limited {
					t.Errorf("seed %d, question %d: a match is left out and nothing says so", seed, i)
				}
			}
			for _, m := range got.Matches {
				if slices.Contains(hidden, m.Task.CommandID.String()) {
					t.Errorf("seed %d, question %d: shows a task it leaves out", seed, i)
				}
			}
			got.Limited = false
			if !reflect.DeepEqual(got, without) {
				t.Errorf("seed %d, question %d:\n   with hidden tasks %+v\nwithout hidden tasks %+v", seed, i, got, without)
			}
		}
	}
	if limited < 20 || open < 20 || onlyHidden < 5 {
		t.Errorf("the questions show too little: %d limited, %d not, %d that only a hidden task answers", limited, open, onlyHidden)
	}
	t.Log(limited, open, onlyHidden)
}

// firstMatch is r with its first match only, which is what many questions read,
// and without the end of a job that still runs: that is now, at each read.
func firstMatch(r apprunlog.LookupResult) apprunlog.LookupResult {
	if len(r.Matches) > 0 {
		r.Matches = slices.Clone(r.Matches[:1])
		if r.Matches[0].JobStatus != "" {
			r.Matches[0].LastAt = time.Time{}
		}
	}
	return r
}

// The bound on what is read of the hidden tasks, and one that is only recorded.
func TestRunLog_Hidden_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	end := time.Now().UTC().Truncate(time.Second)
	seedRandomRunLogs(t, f, repo, rand.New(rand.NewPCG(3, 680)), end, 60)
	campaigns := [2]shared.ID{shared.NewID(), shared.NewID()}
	for _, c := range campaigns {
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, c.String(), f.tenant.String()); err != nil {
			t.Fatal(err)
		}
	}
	aboutPentestFindings(t, f, campaigns)
	nobody, from := shared.NewID(), end.AddDate(0, 0, -30)
	read := func(tenant shared.ID) (hidden []runlog.WindowJob, open int, more bool) {
		t.Helper()
		jobs, more, err := repo.Window(f.ctx, tenant, &nobody, from, end)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			if !j.Hidden {
				open++
				continue
			}
			if !j.ID.IsZero() || j.Tool != "" || j.Size != 0 {
				t.Errorf("a hidden job tells more than its times: %+v", j)
			}
			hidden = append(hidden, j)
		}
		return hidden, open, more
	}
	all, open, more := read(f.tenant)
	if more || len(all) < 10 || open < 10 {
		t.Fatal(len(all), open, more)
	}
	if none, open, _ := read(shared.NewID()); len(none) != 0 || open != 0 {
		t.Errorf("another organization: %d, %d", len(none), open)
	}
	// Fewer read than there are: one of the hidden ones covers the whole time.
	repo.windowJobs = 3
	some, open, more := read(f.tenant)
	if !more || open != 3 || len(some) != 4 || !slices.ContainsFunc(some, func(j runlog.WindowJob) bool {
		return j.Claimed.Equal(from) && j.Ended.Equal(end)
	}) {
		t.Errorf("%d hidden read of %d, %d others, more %v: %+v", len(some), len(all), open, more, some)
	}
}

// Some rows about a hidden finding name no command: a retest without a check and
// a validation without a finding. A reader still gets every other job, so that a
// job that was not recorded is never answered with no.
func TestRunLog_HiddenFindingWithoutACommand_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewRunLogRepository(&DB{DB: f.db})
	edge, run := f.sensor(t, f.tenant, "edge"), seedCounterRun(f.ctx, t, f.runs, f.tenant, f.scan)
	plain := f.command(t, f.tenant, run.ID, &edge, "completed", map[string]any{"scanner": "nuclei", "targets": []string{"app.example.com"}})
	unnamed := f.command(t, f.tenant, run.ID, &edge, "completed", map[string]any{"scanner": "nuclei", "targets": []string{"app.example.com"}})
	campaign, asset, finding := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	for _, x := range []struct {
		q    string
		args []any
	}{
		{`UPDATE commands SET type = 'validate' WHERE tenant_id = $1 AND id = $2`, []any{f.tenant.String(), unnamed.String()}},
		{`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, []any{campaign, f.tenant.String()}},
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'pentested.example.net', 'subdomain')`, []any{asset, f.tenant.String()}},
		{`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, 'pentest', 't', 'm', 'high', $1::text, 'in_review', $4)`, []any{finding, f.tenant.String(), asset, campaign}},
		{`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at)
			VALUES ($1, $2, $3, 'manual', 'confirmed', 'tpl', 'https://a.example.com', now() + interval '1 hour')`, []any{shared.NewID().String(), f.tenant.String(), finding}},
	} {
		if _, err := f.db.ExecContext(f.ctx, x.q, x.args...); err != nil {
			t.Fatal(err)
		}
	}
	nobody, from, to := shared.NewID(), time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	jobs, more, err := repo.Window(f.ctx, f.tenant, &nobody, from, to)
	if err != nil || more {
		t.Fatal(more, err)
	}
	for _, id := range []shared.ID{plain, unnamed} {
		if !slices.ContainsFunc(jobs, func(j runlog.WindowJob) bool { return j.ID == id }) {
			t.Errorf("job %s is left out of %d jobs", id, len(jobs))
		}
	}
	if slices.ContainsFunc(jobs, func(j runlog.WindowJob) bool { return j.Hidden }) {
		t.Errorf("something is hidden: %+v", jobs)
	}
	got, err := apprunlog.NewService(repo, nil).Lookup(f.ctx, f.tenant,
		apprunlog.LookupInput{Subject: "app.example.com", From: from, To: to, IncludeFindingTasks: true, CampaignReader: &nobody})
	if err != nil || got.Answer != apprunlog.AnswerLikely || got.Limited {
		t.Errorf("%s, limited %v, %v", got.Answer, got.Limited, err)
	}
}
