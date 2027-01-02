package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The task list reads the member rows a reader may see once. It must list,
// count, order and explain exactly what checking the rule per task did
// (refTaskListWhere, refUrgencyQuery), for every kind of reader. Skipped
// unless DATABASE_URL is set.
func TestRemediationTaskList_SameAsPerTaskScopeCheck_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping schema-level check")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}

	tenant := seedTestTenant(ctx, t, db)
	user := func() shared.ID {
		id := seedGroupsUser(ctx, t, db, "same.test")
		addTenantMember(ctx, t, db, tenant, id)
		return id
	}
	admin, few, half, owner, teamOwner, programOut, client, unlimited := user(), user(), user(), user(), user(), user(), user(), user()

	team := func(name string, members ...shared.ID) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, $3, $1::text)`, id.String(), tenant.String(), name)
		for _, m := range members {
			exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, id.String(), m.String())
		}
		return id
	}
	fixers := team("Fixers", teamOwner)
	hunters := team("Hunters", admin)

	camp := shared.NewID()
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'same')`, camp.String(), tenant.String())
	exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'client')`,
		tenant.String(), camp.String(), client.String())

	assets := make([]shared.ID, 8)
	for i := range assets {
		assets[i] = seedAsset(ctx, t, db, tenant)
	}
	sees := func(u shared.ID, list ...int) {
		for _, i := range list {
			exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
				u.String(), tenant.String(), assets[i].String())
		}
	}
	// Asset 2 belongs to a private program none of the readers is in: a
	// scope row for it shows nothing.
	program := shared.NewID()
	exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility, group_id)
		VALUES ($1, $2, 'p', repeat('a', 64), 'private', $3)`, program.String(), tenant.String(), hunters.String())
	exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, assets[2].String())
	exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		tenant.String(), assets[2].String(), program.String())
	sees(few, 0, 1)
	sees(half, 0, 1, 2, 3)
	sees(programOut, 2, 5)
	sees(client, 0, 1, 2, 3)

	repo := NewRemediationTaskRepository(&DB{DB: db})
	sources := []string{"external", "sast", "pentest"}
	severities := []string{"critical", "high", "medium", "low"}
	var findings []shared.ID
	for i := range 48 {
		status := "new"
		switch {
		case i%11 == 0:
			status = "resolved"
		case i%13 == 0:
			status = "draft"
		}
		f := seedFinding(ctx, t, db, tenant, assets[i%8], sources[i%3], severities[i%4], status)
		exec(`UPDATE findings SET title = 'finding ' || $2::text, file_path = 'src/file' || $2::text || '.go',
			cve_id = 'CVE-2030-' || $2::text,
			sla_deadline = now() + make_interval(days => $3), priority_class = $4, is_in_kev = $5,
			pentest_campaign_id = CASE WHEN source = 'pentest' THEN $6::uuid END
			WHERE id = $1`, f.String(), fmt.Sprint(1000+i), i%10-4, fmt.Sprintf("P%d", i%4), i%9 == 0, camp.String())
		findings = append(findings, f)
	}
	var tasks []shared.ID
	mk := func(title string, members ...shared.ID) shared.ID {
		t.Helper()
		id := shared.NewID()
		rec := &remediation.NewTaskRecord{
			Task: remediation.Task{ID: id, TenantID: tenant, Title: title},
			Action: remediation.Action{TenantID: tenant, Key: remediation.ManualActionKey(id), Kind: remediation.ActionKindManual,
				Title: title, Origin: remediation.ActionOriginManual},
			Members: members, Source: remediation.JoinSourceManual,
		}
		if err := repo.CreateTask(ctx, rec); err != nil {
			t.Fatalf("create task: %v", err)
		}
		tasks = append(tasks, id)
		return id
	}
	// Twelve tasks of four findings on different assets.
	for i := range 12 {
		mk(fmt.Sprintf("task %02d", i), findings[i], findings[i+12], findings[i+24], findings[i+36])
	}
	exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, tasks[5].String(), owner.String())
	exec(`UPDATE remediation_tasks SET assignee_group_id = $2 WHERE id = $1`, tasks[6].String(), fixers.String())
	exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, tasks[7].String(), few.String())
	exec(`UPDATE remediation_tasks SET deadline = now() - interval '1 day' WHERE id = ANY($1::uuid[])`,
		"{"+tasks[0].String()+","+tasks[3].String()+","+tasks[7].String()+"}")
	exec(`UPDATE remediation_tasks SET state = 'done' WHERE id = $1`, tasks[8].String())
	for _, i := range []int{9, 10} {
		exec(`UPDATE remediation_tasks SET state = 'canceled' WHERE id = $1`, tasks[i].String())
		exec(`UPDATE remediation_task_members SET left_at = now(), left_reason = 'canceled' WHERE task_id = $1`, tasks[i].String())
	}
	exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, assets[3].String())

	type reader struct {
		name  string
		user  shared.ID
		admin bool
		scope *shared.DataScope
	}
	limited := func(u shared.ID) *shared.DataScope { return &shared.DataScope{UserID: u, TenantID: tenant} }
	readers := []reader{
		{"administrator", admin, true, nil},
		{"few assets", few, false, limited(few)},
		{"half the assets", half, false, limited(half)},
		{"owner of a task only", owner, false, limited(owner)},
		{"owner through a team only", teamOwner, false, limited(teamOwner)},
		{"private program asset in scope", programOut, false, limited(programOut)},
		{"pentest client", client, false, limited(client)},
		{"pentest client with every asset", client, false, nil},
		{"every asset but private programs", unlimited, false, &shared.DataScope{UserID: unlimited, TenantID: tenant, Unrestricted: true}},
	}
	filters := map[string]remediation.TaskFilter{
		"all":                  {},
		"decide":               {View: remediation.TaskViewDecide},
		"doing":                {View: remediation.TaskViewDoing},
		"done":                 {View: remediation.TaskViewDone},
		"source sast":          {Sources: []string{"sast"}},
		"source pentest":       {Sources: []string{"pentest"}},
		"overdue":              {Overdue: true},
		"decide overdue sast":  {View: remediation.TaskViewDecide, Overdue: true, Sources: []string{"sast"}},
		"unassigned":           {Unassigned: true},
		"search title":         {Search: "task 0", SearchPlaces: true},
		"search file":          {Search: "file1013.go", SearchPlaces: true},
		"search cve":           {Search: "CVE-2030-102", SearchPlaces: true},
		"search asset":         {Search: "asset-" + assets[5].String(), SearchPlaces: true},
		"search hidden asset":  {Search: "asset-" + assets[2].String(), SearchPlaces: true},
		"finding of a task":    {FindingID: &findings[4]},
		"second page of three": {},
	}

	ids := func(q string, args []any, columns int) []string {
		t.Helper()
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("query: %v\n%s", err, q)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			values := make([]any, columns)
			for i := range values {
				values[i] = new(sql.NullString)
			}
			if err := rows.Scan(values...); err != nil {
				t.Fatalf("scan: %v", err)
			}
			parts := make([]string, 0, columns)
			for _, v := range values {
				parts = append(parts, v.(*sql.NullString).String)
			}
			out = append(out, strings.Join(parts, " "))
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows: %v", err)
		}
		return out
	}

	visible := map[string]int{}
	for _, r := range readers {
		viewer := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: r.user, Admin: r.admin})
		for name, f := range filters {
			f.Scope = r.scope
			page := pagination.New(1, 50)
			if name == "second page of three" {
				page = pagination.New(2, 3)
			}
			what := r.name + ", " + name

			where, args := refTaskListWhere(tenant, f, pentestVisibilityCond(viewer, "sf", "t.tenant_id"), taskClientCond(viewer))
			want := ids(`SELECT t.id`+taskFrom+` WHERE `+where+` ORDER BY t.risk_points DESC, t.deadline ASC NULLS LAST, t.id`, args, 1)
			total, err := repo.CountTasks(viewer, tenant, f)
			if err != nil {
				t.Fatalf("%s: count: %v", what, err)
			}
			if total != int64(len(want)) {
				t.Errorf("%s: counted %d, want %d", what, total, len(want))
			}
			if name == "all" {
				visible[r.name] = len(want)
			}
			byRisk := f
			byRisk.Sort = remediation.TaskSortRisk
			res, err := repo.ListTasks(viewer, tenant, byRisk, pagination.New(1, 50))
			if err != nil {
				t.Fatalf("%s: list: %v", what, err)
			}
			got := make([]string, 0, len(res.Data))
			for _, tk := range res.Data {
				got = append(got, tk.ID.String())
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s: by risk listed\n %v\nwant\n %v", what, got, want)
			}

			// Urgency order with the figures each row states its reason from.
			wrap := func(q string) string {
				i := strings.Index(q, "SELECT "+taskSelectCols)
				return q[:i] + "SELECT id, u_rank, u_exploited, u_blocked, u_public, u_deadline, u_open FROM (" +
					strings.Replace(q[i:], taskSelectCols, "t.id", 1) + ") page"
			}
			refQ, refArgs := refUrgencyQuery(viewer, tenant, f, page.Limit()+1, page.Offset())
			newQ, newArgs := urgencyQuery(viewer, tenant, f, page.Limit()+1, page.Offset())
			wantRows := ids(wrap(refQ), refArgs, 7)
			gotRows := ids(wrap(newQ), newArgs, 7)
			if strings.Join(gotRows, "\n") != strings.Join(wantRows, "\n") {
				t.Errorf("%s: by urgency\n%s\nwant\n%s", what, strings.Join(gotRows, "\n"), strings.Join(wantRows, "\n"))
			}
		}
	}
	// The readers really differ, so the comparison above says something.
	if visible["administrator"] != len(tasks) {
		t.Errorf("the administrator sees %d tasks, want %d", visible["administrator"], len(tasks))
	}
	for _, name := range []string{"few assets", "owner of a task only", "owner through a team only", "private program asset in scope"} {
		if visible[name] == 0 || visible[name] >= len(tasks) {
			t.Errorf("%s sees %d of %d tasks", name, visible[name], len(tasks))
		}
	}
}
