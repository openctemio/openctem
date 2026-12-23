package postgres

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// viaListFixture has one record of every filtered list per actor: the
// assistant (for two people), the built-in AI agent, an API key and a person;
// and a published pentest finding the assistant worked on, in a campaign with
// a tester and a client.
type viaListFixture struct {
	*labelFixture
	actors         map[string]context.Context
	labels         map[string]string // actor -> label id
	records        map[string]map[string]shared.ID
	pentest        map[string]shared.ID // record kind -> the record on the pentest finding
	tester, client shared.ID
}

const (
	viaPerson    = "person"
	viaAssistant = "assistant"
	viaSecond    = "assistant for another person"
	viaBuiltIn   = "built-in"
	viaKey       = "key"
)

func newViaListFixture(t *testing.T) *viaListFixture {
	t.Helper()
	f := &viaListFixture{labelFixture: newLabelFixture(t), labels: map[string]string{}, records: map[string]map[string]shared.ID{},
		pentest: map[string]shared.ID{}, tester: shared.NewID(), client: shared.NewID()}
	bg := context.Background()
	const app = "https://assistant.example/client.json"
	f.exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@it.test', 'u'), ($2::uuid, $2::text || '@it.test', 'u')`, f.tester.String(), f.client.String())
	t.Cleanup(func() {
		_, _ = f.db.DB.ExecContext(bg, `DELETE FROM users WHERE id IN ($1, $2)`, f.tester.String(), f.client.String())
	})
	f.actors = map[string]context.Context{
		viaPerson:    bg,
		viaAssistant: f.assistant(),
		// Renamed since, and connected by somebody else: the same agent.
		viaSecond:  vialabel.With(bg, vialabel.Connected(f.tenant, f.tester, app, "Desk Assistant 2")),
		viaBuiltIn: vialabel.With(bg, vialabel.AIAgent(f.tenant, nil, shared.NewID(), "Triage helper")),
		viaKey:     vialabel.With(bg, vialabel.APIKey(f.tenant, &f.person, shared.NewID().String(), "nightly import")),
	}
	campaign := shared.NewID()
	f.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign.String(), f.tenant.String())
	f.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester'), ($1, $2, $4, 'client')`,
		f.tenant.String(), campaign.String(), f.tester.String(), f.client.String())
	for actor, ctx := range f.actors {
		f.records[actor] = f.write(ctx, "dast", nil)
	}
	f.pentest = f.write(f.actors[viaAssistant], "pentest", campaign.String())
	for actor, r := range f.records {
		if actor == viaPerson {
			continue
		}
		var id string
		if err := f.db.DB.QueryRowContext(bg, `SELECT via_id FROM finding_activities WHERE id = $1`, r["activity"].String()).Scan(&id); err != nil {
			t.Fatal(err)
		}
		f.labels[actor] = id
	}
	return f
}

// write makes one record of each kind as the actor in ctx.
func (f *viaListFixture) write(ctx context.Context, source string, campaign any) map[string]shared.ID {
	f.t.Helper()
	tid := f.tenant.String()
	out := map[string]shared.ID{}
	for _, k := range []string{"finding", "activity", "approval", "comment", "run", "task", "scan", "scan_approval", "audit"} {
		out[k] = shared.NewID()
	}
	do := func(ctx context.Context, q string, args ...any) {
		f.t.Helper()
		if _, err := f.db.ExecContext(ctx, q, args...); err != nil {
			f.t.Fatalf("%.60s: %v", q, err)
		}
	}
	bg := context.Background()
	fid := out["finding"].String()
	do(bg, `INSERT INTO findings (id, tenant_id, source, severity, status, title, fingerprint, tool_name, message, pentest_campaign_id)
		VALUES ($1::uuid, $2, $3, 'low', 'confirmed', 'label', $1::text, 't', 'm', $4)`, fid, tid, source, campaign)
	do(ctx, insertActivitySQL, out["activity"].String(), tid, fid, f.person.String())
	do(ctx, `INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status)
		VALUES ($1, $2, $3, 'false_positive', 'reviewed', 'pending')`, out["approval"].String(), tid, fid)
	do(ctx, `INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, $4, 'c')`,
		out["comment"].String(), tid, fid, f.person.String())
	do(ctx, `INSERT INTO scan_runs (id, tenant_id, kind, trigger_type, status) VALUES ($1, $2, 'retest', 'manual', 'pending')`, out["run"].String(), tid)
	do(ctx, `INSERT INTO audit_logs (id, tenant_id, action, resource_type, resource_id, message) VALUES ($1, $2, 'finding.updated', 'finding', $3, 'm')`,
		out["audit"].String(), tid, fid)
	// The task itself is a person's; the actor worked on it.
	do(bg, `INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin) VALUES ($1::uuid, $2, 'manual:' || $1::text, 'manual', 't', 'manual')`, out["task"].String(), tid)
	do(bg, `INSERT INTO remediation_tasks (id, tenant_id, action_id, title) VALUES ($1, $2, $1, 't')`, out["task"].String(), tid)
	do(bg, `INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`, tid, out["task"].String(), fid)
	do(ctx, `INSERT INTO remediation_task_events (tenant_id, task_id, kind) VALUES ($1, $2, 'commented')`, tid, out["task"].String())
	do(bg, `INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets) VALUES ($1::uuid, $2, $1::text, 'single', 'zap', ARRAY['app.example.com'])`,
		out["scan"].String(), tid)
	def := scangov.Definition{Targets: []string{"app.example.com"}, ScanType: "single", ScannerName: "zap", Intensity: "intrusive"}
	ev := scangov.Evaluation{Mode: scangov.ModeOn, Required: true, Approvals: 1, Validity: scangov.ValidityRun}
	req := scangov.NewRequest(f.tenant, out["scan"], def, ev, "", "pentest", "", false, 14, time.Now().UTC())
	if err := NewScanApprovalRepository(f.db).Create(ctx, req); err != nil {
		f.t.Fatal(err)
	}
	out["scan_approval"] = req.ID
	return out
}

// lists reads every filtered list as the given viewer and returns the ids.
func (f *viaListFixture) lists(tenant shared.ID, via string, viewer shared.FindingViewer) map[string]map[shared.ID]bool {
	f.t.Helper()
	ctx, page := shared.WithFindingViewer(context.Background(), viewer), pagination.New(1, 100)
	out := map[string]map[shared.ID]bool{}
	add := func(kind string, total int64, ids []shared.ID, err error) {
		f.t.Helper()
		if err != nil {
			f.t.Fatalf("%s, via %q: %v", kind, via, err)
		}
		if total != int64(len(ids)) {
			f.t.Errorf("%s, via %q: total %d, %d rows", kind, via, total, len(ids))
		}
		out[kind] = map[shared.ID]bool{}
		for _, id := range ids {
			out[kind][id] = true
		}
	}

	logs, err := NewAuditRepository(f.db).List(ctx, audit.Filter{TenantID: &tenant, Via: via, ExcludeSystem: false}, page)
	ids := []shared.ID{}
	for _, l := range logs.Data {
		ids = append(ids, l.ID())
	}
	add("audit", logs.Total, ids, err)

	acts, err := NewFindingActivityRepository(f.db).ListByTenant(ctx, tenant, vulnerability.FindingActivityFilter{Via: via}, page)
	ids = nil
	for _, a := range acts.Data {
		ids = append(ids, a.ID())
	}
	add("activity", acts.Total, ids, err)

	af := vulnerability.ApprovalFilter{Via: via}
	if !viewer.Admin {
		af.PentestViewerID = &viewer.UserID
	}
	apps, err := NewFindingApprovalRepository(f.db).List(ctx, tenant, af, page, nil)
	ids = nil
	for _, a := range apps.Data {
		ids = append(ids, a.ID)
	}
	add("approval", apps.Total, ids, err)

	tasks, err := NewRemediationTaskRepository(f.db).ListTasks(ctx, tenant, remediation.TaskFilter{Via: via}, page)
	ids = nil
	for _, x := range tasks.Data {
		ids = append(ids, x.ID)
	}
	add("task", tasks.Total, ids, err)

	reqs, n, err := NewScanApprovalRepository(f.db).List(ctx, scangov.ListFilter{TenantID: tenant, Via: via, Limit: 100})
	ids = nil
	for _, q := range reqs {
		ids = append(ids, q.ID)
	}
	add("scan_approval", int64(n), ids, err)

	ids, err = f.bySpec(vulnerability.FindingFields, "findings", tenant, via, viewer)
	add("finding", int64(len(ids)), ids, err)
	ids, err = f.bySpec(scanrun.RunFields, "scan_runs", tenant, via, viewer)
	add("run", int64(len(ids)), ids, err)
	return out
}

func (f *viaListFixture) bySpec(reg *filterspec.Registry, table string, tenant shared.ID, via string, viewer shared.FindingViewer) ([]shared.ID, error) {
	spec, err := filterspec.ParseValues(url.Values{"via": {via}}, reg, filterspec.Options{})
	if err != nil {
		return nil, err
	}
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: viewer.UserID, IsAdmin: viewer.Admin})
	if err != nil {
		return nil, err
	}
	w, err := filterspec.Compile(spec, reg, actor)
	if err != nil {
		return nil, err
	}
	rows, err := f.db.QueryContext(context.Background(), `SELECT id FROM `+table+` WHERE `+w.SQL, w.Args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if id, err = shared.IDFromString(raw); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Every list filtered by an agent has that agent's records and no other: any
// means every AI agent and no key; a label stands for the agent, whatever its
// name was and whoever it acted for; another organization finds nothing.
func TestViaFilter_EveryList(t *testing.T) {
	f := newViaListFixture(t)
	admin := shared.FindingViewer{Admin: true}
	for name, c := range map[string]struct {
		tenant shared.ID
		via    string
		want   []string
	}{
		"any agent":                          {f.tenant, vialabel.FilterAny, []string{viaAssistant, viaSecond, viaBuiltIn}},
		"one agent":                          {f.tenant, f.labels[viaAssistant], []string{viaAssistant, viaSecond}},
		"one agent, by its other name":       {f.tenant, f.labels[viaSecond], []string{viaAssistant, viaSecond}},
		"built-in agent":                     {f.tenant, f.labels[viaBuiltIn], []string{viaBuiltIn}},
		"a key":                              {f.tenant, f.labels[viaKey], []string{viaKey}},
		"unknown label":                      {f.tenant, shared.NewID().String(), nil},
		"another organization's label":       {f.other, f.labels[viaAssistant], nil},
		"another organization, any AI agent": {f.other, vialabel.FilterAny, nil},
	} {
		got := f.lists(c.tenant, c.via, admin)
		for kind, ids := range got {
			want := map[shared.ID]bool{}
			for _, a := range c.want {
				want[f.records[a][kind]] = true
				if a == viaAssistant {
					want[f.pentest[kind]] = true
				}
			}
			if len(ids) != len(want) {
				t.Errorf("%s: %s: %d records, want %d", name, kind, len(ids), len(want))
			}
			for id := range want {
				if !ids[id] {
					t.Errorf("%s: %s: a record is missing", name, kind)
				}
			}
		}
	}
}

// A campaign's client cannot learn from the filter which published findings,
// approvals and tasks agents worked on; the campaign's tester can.
func TestViaFilter_TellsACampaignClientNothing(t *testing.T) {
	f := newViaListFixture(t)
	for _, via := range []string{vialabel.FilterAny, f.labels[viaAssistant]} {
		tester := f.lists(f.tenant, via, shared.FindingViewer{UserID: f.tester})
		client := f.lists(f.tenant, via, shared.FindingViewer{UserID: f.client})
		for _, kind := range []string{"finding", "approval", "task"} {
			if !tester[kind][f.pentest[kind]] {
				t.Errorf("via %s: the tester does not find the pentest %s", via, kind)
			}
			if client[kind][f.pentest[kind]] {
				t.Errorf("via %s: the client finds the pentest %s", via, kind)
			}
			if !client[kind][f.records[viaAssistant][kind]] {
				t.Errorf("via %s: the client's other work loses the %s", via, kind)
			}
		}
	}
	acts, err := NewFindingActivityRepository(f.db).ListByFinding(context.Background(), f.pentest["finding"], f.tenant,
		vulnerability.FindingActivityFilter{Via: vialabel.FilterAny, ClientView: true}, pagination.New(1, 10))
	if err != nil || acts.Total != 0 {
		t.Errorf("the client filters the timeline: %d, %v", acts.Total, err)
	}
}

// The reader gives a campaign's client no label on what they read as the
// client, whichever page asks, and gives it to the team and administrators.
func TestViaLabelReader_HidesTheLabelFromACampaignClient(t *testing.T) {
	f := newViaListFixture(t)
	r := NewViaLabelRepository(f.db)
	ctx := context.Background()
	var event string
	if err := f.db.DB.QueryRowContext(ctx, `SELECT id FROM remediation_task_events WHERE task_id = $1`, f.pentest["task"].String()).Scan(&event); err != nil {
		t.Fatal(err)
	}
	for record, id := range map[vialabel.Record]shared.ID{
		vialabel.RecordFindingActivity: f.pentest["activity"], vialabel.RecordFindingApproval: f.pentest["approval"],
		vialabel.RecordFindingComment: f.pentest["comment"], vialabel.RecordRemediationEvent: shared.MustIDFromString(event),
	} {
		for name, c := range map[string]struct {
			viewer shared.FindingViewer
			want   int
		}{
			"tester":                      {shared.FindingViewer{UserID: f.tester}, 1},
			"client":                      {shared.FindingViewer{UserID: f.client}, 0},
			"administrator":               {shared.FindingViewer{UserID: f.person, Admin: true}, 1},
			"client who is administrator": {shared.FindingViewer{UserID: f.client, Admin: true}, 1},
		} {
			got, err := r.LabelsOf(ctx, f.tenant, c.viewer, record, []shared.ID{id})
			if err != nil || len(got) != c.want {
				t.Errorf("%s, %s: %d labels, want %d (%v)", record, name, len(got), c.want, err)
			}
		}
	}
	for who, c := range map[shared.ID]int{f.tester: 1, f.client: 0} {
		got, err := r.ContributorsOf(ctx, f.tenant, shared.FindingViewer{UserID: who}, []shared.ID{f.pentest["finding"], f.records[viaAssistant]["finding"]})
		if err != nil || len(got[f.pentest["finding"]]) != c || len(got[f.records[viaAssistant]["finding"]]) != 1 {
			t.Errorf("contributors: %+v, %v", got, err)
		}
	}
	// What the client reads outside the campaign keeps its label.
	got, err := r.LabelsOf(ctx, f.tenant, shared.FindingViewer{UserID: f.client}, vialabel.RecordFindingApproval, []shared.ID{f.records[viaAssistant]["approval"]})
	if err != nil || len(got) != 1 {
		t.Errorf("another finding: %d labels, %v", len(got), err)
	}
}
