package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type wmFixture struct {
	t                 *testing.T
	repo              *WorkMailRepository
	exec              func(q string, args ...any)
	org, other        shared.ID
	lan, minh, gone   shared.ID
	team              shared.ID
	finding, finding2 shared.ID
	now               time.Time
}

func newWMFixture(t *testing.T) *wmFixture {
	db := openSensorDB(t)
	ctx := context.Background()
	f := &wmFixture{t: t, repo: NewWorkMailRepository(&DB{DB: db}), org: shared.NewID(), other: shared.NewID(),
		lan: shared.NewID(), minh: shared.NewID(), gone: shared.NewID(), team: shared.NewID(), finding: shared.NewID(), finding2: shared.NewID(),
		now: time.Now().UTC()}
	f.exec = func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, id := range []shared.ID{f.org, f.other} {
		f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example Org', $2)`, id.String(), "wm-"+id.String())
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM findings WHERE tenant_id IN ($1, $2)`, f.org.String(), f.other.String())
	})
	for _, id := range []shared.ID{f.lan, f.minh, f.gone} {
		f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'n')`, id.String(), id.String()+"@example.com")
		f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, id.String(), f.org.String())
	}
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, f.gone.String())
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Payments', $3)`, f.team.String(), f.org.String(), f.team.String())
	for _, id := range []shared.ID{f.lan, f.minh, f.gone} {
		f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, f.team.String(), id.String())
	}
	for _, id := range []shared.ID{f.finding, f.finding2} {
		f.exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status) VALUES ($1::uuid, $2, 'sast', 't', 'm', 'high', $1::text, 'confirmed')`,
			id.String(), f.org.String())
	}
	return f
}

func (f *wmFixture) tell(k workmail.Kind, users []shared.ID, team *shared.ID, actor *shared.ID, items ...shared.ID) {
	f.t.Helper()
	if err := f.repo.Enqueue(context.Background(), workmail.Event{TenantID: f.org, Kind: k, Item: participation.ItemFinding, ItemIDs: items,
		UserIDs: users, GroupID: team, ActorID: actor, Type: notification.TypeFindingAssigned, Severity: "high"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *wmFixture) due(at time.Time) map[shared.ID]bool {
	f.t.Helper()
	people, err := f.repo.Due(context.Background(), at, []shared.ID{f.org, f.other}, 10000)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[shared.ID]bool{}
	for _, p := range people {
		if p.TenantID == f.org {
			out[p.UserID] = true
		}
	}
	return out
}

func (f *wmFixture) take(u shared.ID, at time.Time) (shared.ID, []workmail.Entry, bool) {
	f.t.Helper()
	send, e, ok, err := f.repo.Take(context.Background(), workmail.Person{TenantID: f.org, UserID: u}, at)
	if err != nil {
		f.t.Fatal(err)
	}
	return send, e, ok
}

// R5: events wait 5 minutes, the same one is queued once, and a team is its
// active members but the person who did it.
func TestWorkMail_QueueAndHold_DB(t *testing.T) {
	f := newWMFixture(t)
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding, f.finding2)
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding)
	if d := f.due(f.now.Add(4 * time.Minute)); len(d) != 0 {
		t.Errorf("due before 5 minutes: %v", d)
	}
	if d := f.due(f.now.Add(6 * time.Minute)); len(d) != 1 || !d[f.lan] {
		t.Errorf("due after 5 minutes: %v, want Lan", d)
	}
	if _, e, ok := f.take(f.lan, f.now.Add(6*time.Minute)); !ok || len(e) != 2 {
		t.Errorf("took %d entries (%v), want 2", len(e), ok)
	}
	f.tell(workmail.KindAssigned, nil, &f.team, &f.lan, f.finding)
	if d := f.due(f.now.Add(6 * time.Minute)); len(d) != 1 || !d[f.minh] {
		t.Errorf("team event is due for %v, want Minh only (not the actor, not the suspended member)", d)
	}
}

// R5: 30 minutes apart, 8 in 24 hours; what does not fit waits.
func TestWorkMail_Limits_DB(t *testing.T) {
	f := newWMFixture(t)
	sent, at := 0, f.now.Add(6*time.Minute)
	for at.Before(f.now.Add(24 * time.Hour)) {
		f.exec(`INSERT INTO work_email_queue (tenant_id, user_id, kind, item_kind, item_id, notification_type, created_at)
			VALUES ($1, $2, 'assigned', 'finding', $3, 'finding_assigned', $4)`, f.org.String(), f.lan.String(), shared.NewID().String(), at.Add(-6*time.Minute))
		if f.due(at)[f.lan] {
			if _, _, ok := f.take(f.lan, at); ok {
				sent++
				if _, _, again := f.take(f.lan, at.Add(29*time.Minute)); again {
					t.Fatal("a second e-mail within 30 minutes")
				}
			}
		}
		at = at.Add(10 * time.Minute)
	}
	if sent != 8 {
		t.Errorf("%d e-mails in 24 hours, want 8", sent)
	}
	if _, e, ok := f.take(f.lan, f.now.Add(25*time.Hour)); !ok || len(e) < 50 {
		t.Errorf("the next day: %v with %d entries, want everything that waited", ok, len(e))
	}
}

// Scenario 8: two workers at once, each event handed out once.
func TestWorkMail_TwoWorkers_DB(t *testing.T) {
	f := newWMFixture(t)
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding, f.finding2)
	at := f.now.Add(6 * time.Minute)
	var mu sync.Mutex
	got, wins := 0, 0
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e, ok, err := f.repo.Take(context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}, at)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if ok {
				wins++
			}
			got += len(e)
		}()
	}
	wg.Wait()
	if wins != 1 || got != 2 {
		t.Errorf("%d workers got %d entries, want one worker and 2", wins, got)
	}
}

// An e-mail nobody needed does not count, and a failed one is tried 3 times.
func TestWorkMail_ReleaseAndReturn_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx, p := context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}
	at := f.now.Add(6 * time.Minute)
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding)
	send, _, _ := f.take(f.lan, at)
	if err := f.repo.Release(ctx, p, send); err != nil {
		t.Fatal(err)
	}
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding2)
	for try := 1; try <= 4; try++ {
		send, e, ok := f.take(f.lan, at)
		if want := try <= 3; ok != want {
			t.Fatalf("try %d: taken %v, want %v", try, ok, want)
		}
		if !ok {
			break
		}
		if len(e) != 1 || e[0].ItemID != f.finding2 {
			t.Fatalf("try %d: entries %+v", try, e)
		}
		if err := f.repo.Return(ctx, p, send, []shared.ID{e[0].ID}, 3); err != nil {
			t.Fatal(err)
		}
	}
}

// R9, R10, scenario 9: who gets e-mail at all.
func TestWorkMail_Recipient_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx, p := context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}
	read := func() workmail.Recipient {
		t.Helper()
		r, err := f.repo.Recipient(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read(); !r.Active || !r.WantsMail || r.OnSince == nil || r.Email != f.lan.String()+"@example.com" || r.Organization != "Example Org" {
		t.Errorf("a new organization: %+v", r)
	}
	f.exec(`INSERT INTO notification_preferences (tenant_id, user_id, work_email, muted_types) VALUES ($1, $2, false, '["finding_assigned"]')`, f.org.String(), f.lan.String())
	if r := read(); r.WantsMail || !r.Prefs.IsTypeMuted("finding_assigned") {
		t.Errorf("their own switch and mutes: %+v", r)
	}
	f.exec(`DELETE FROM work_email_settings WHERE tenant_id = $1`, f.org.String())
	if r := read(); r.OnSince != nil {
		t.Error("an organization from before the upgrade is on")
	}
	f.exec(`UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE user_id = $1`, f.lan.String())
	if r := read(); r.Active {
		t.Error("an expired membership is active")
	}
	f.exec(`UPDATE tenant_members SET expires_at = NULL WHERE user_id = $1`, f.lan.String())
	f.exec(`UPDATE users SET status = 'inactive' WHERE id = $1`, f.lan.String())
	if r := read(); r.Active {
		t.Error("a disabled account is active")
	}
	if r, err := f.repo.Recipient(ctx, workmail.Person{TenantID: f.other, UserID: f.lan}); err != nil || r.Active || r.Email != "" {
		t.Errorf("another organization: %+v (%v)", r, err)
	}
}

// R7, R15: held, deleted, or already read in the product.
func TestWorkMail_LeaveOut_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx, p := context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding, f.finding2)
	_, e, _ := f.take(f.lan, f.now.Add(6*time.Minute))
	if len(e) != 2 {
		t.Fatalf("entries %d", len(e))
	}
	f.exec(`UPDATE findings SET assigned_to = $2 WHERE tenant_id = $1`, f.org.String(), f.lan.String())
	quiet := func() (n int, first bool) {
		t.Helper()
		q, err := f.repo.LeaveOut(ctx, p, e)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range e {
			if q[x.ID] {
				n++
				first = first || x.ItemID == f.finding
			}
		}
		return n, first
	}
	if n, _ := quiet(); n != 0 {
		t.Errorf("%d quiet at first", n)
	}
	n1 := shared.NewID()
	f.exec(`INSERT INTO notifications (id, tenant_id, audience, audience_id, notification_type, title, severity, resource_type, resource_id, created_at)
		VALUES ($1, $2, 'user', $3, 'finding_assigned', 't', 'high', 'finding', $4, now() + interval '1 second')`, n1.String(), f.org.String(), f.lan.String(), f.finding.String())
	if n, _ := quiet(); n != 0 {
		t.Errorf("an unread notice silences the e-mail")
	}
	f.exec(`INSERT INTO notification_reads (notification_id, user_id) VALUES ($1, $2)`, n1.String(), f.lan.String())
	if n, first := quiet(); n != 1 || !first {
		t.Errorf("read in the product: %d quiet (%v), want that one", n, first)
	}
	f.exec(`DELETE FROM notification_reads WHERE notification_id = $1`, n1.String())
	f.exec(`UPDATE findings SET verification_state = 'held' WHERE id = $1`, f.finding.String())
	if n, first := quiet(); n != 1 || !first {
		t.Errorf("held: %d quiet (%v), want that one", n, first)
	}
}

// R11, R12, R15: due in 3 days and overdue, once per SLA clock, from the
// moment it was turned on; not for what is closed, held, claimed as fixed or
// without a deadline.
func TestWorkMail_Due_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx := context.Background()
	f.exec(`UPDATE work_email_settings SET enabled_at = now() - interval '1 day' WHERE tenant_id = $1`, f.org.String())
	set := func(id shared.ID, deadline, extra string) {
		t.Helper()
		f.exec(`UPDATE findings SET assigned_to = $2, status = 'confirmed', verification_state = 'unchecked', sla_started_at = now() - interval '20 days', sla_deadline = now() + $3::interval WHERE id = $1`,
			id.String(), f.lan.String(), deadline)
		if extra != "" {
			f.exec(`UPDATE findings SET `+extra+` WHERE id = $1`, id.String())
		}
	}
	due := func() (kinds []string) {
		t.Helper()
		if _, err := f.repo.EnqueueDueSoon(ctx, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		// What the SLA pass does with the breaches it announces.
		if err := f.repo.db.Transaction(ctx, func(tx *sql.Tx) error {
			return f.repo.EnqueueOverdueTx(ctx, tx, f.org.String(), []string{f.finding.String(), f.finding2.String()})
		}); err != nil {
			t.Fatal(err)
		}
		_, e, _ := f.take(f.lan, time.Now().UTC().Add(6*time.Minute))
		f.exec(`DELETE FROM work_email_sends WHERE tenant_id = $1`, f.org.String())
		for _, x := range e {
			kinds = append(kinds, string(x.Kind))
		}
		return kinds
	}
	one := func(name string, want string) {
		t.Helper()
		got := due()
		if (want == "" && len(got) != 0) || (want != "" && (len(got) != 1 || got[0] != want)) {
			t.Errorf("%s: %v, want %q", name, got, want)
		}
	}
	// The database never lets a running deadline move later, or go, except for
	// a writer that restarts the clock on purpose.
	stop := func(id shared.ID) {
		f.exec(`WITH restart AS MATERIALIZED (SELECT set_config('openctem.sla_restart', 'on', true) AS v)
			UPDATE findings SET sla_deadline = NULL FROM restart WHERE id = $1 AND restart.v = 'on'`, id.String())
	}
	set(f.finding, "4 days", "")
	one("due in 4 days", "")
	set(f.finding, "2 days 12 hours", "")
	one("due in 2.5 days", "due_soon")
	one("asked again", "")
	set(f.finding, "-1 hour", "")
	one("overdue", "overdue")
	one("still overdue", "")
	stop(f.finding)
	f.exec(`UPDATE findings SET sla_started_at = now() - interval '1 hour', sla_deadline = now() + interval '2 days 12 hours' WHERE id = $1`, f.finding.String())
	one("a new clock", "due_soon")
	stop(f.finding)

	for name, extra := range map[string]string{
		"closed": "status = 'false_positive'", "held": "verification_state = 'held'", "fix claimed": "status = 'fix_applied'",
		"on a branch only": "branch_only = true", "nobody's": "assigned_to = NULL",
	} {
		set(f.finding2, "-1 hour", extra)
		one(name, "")
		f.exec(`UPDATE findings SET branch_only = false WHERE id = $1`, f.finding2.String())
	}
	set(f.finding2, "-2 days", "")
	one("overdue before it was turned on", "")
	stop(f.finding2)
	set(f.finding2, "-1 hour", "")
	f.exec(`UPDATE work_email_settings SET enabled_at = NULL WHERE tenant_id = $1`, f.org.String())
	one("turned off", "")

	// A team's finding is every member's.
	f.exec(`UPDATE work_email_settings SET enabled_at = now() - interval '1 day' WHERE tenant_id = $1`, f.org.String())
	set(f.finding2, "-1 hour", "assigned_to = NULL")
	f.exec(`INSERT INTO finding_group_assignments (tenant_id, finding_id, group_id) VALUES ($1, $2, $3)`, f.org.String(), f.finding2.String(), f.team.String())
	one("assigned to the team", "overdue")

	// Who cannot or does not want to get e-mail is left out before anything is
	// written about them.
	stop(f.finding2)
	set(f.finding2, "2 days", "")
	for name, q := range map[string][2]string{
		"switched off":   {`INSERT INTO notification_preferences (tenant_id, user_id, work_email) VALUES ($1, $2, false)`, `UPDATE notification_preferences SET work_email = true WHERE tenant_id = $1 AND user_id = $2`},
		"suspended":      {`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1 AND user_id = $2`, `UPDATE tenant_members SET status = 'active' WHERE tenant_id = $1 AND user_id = $2`},
		"access expired": {`UPDATE tenant_members SET expires_at = now() - interval '1 hour' WHERE tenant_id = $1 AND user_id = $2`, `UPDATE tenant_members SET expires_at = NULL WHERE tenant_id = $1 AND user_id = $2`},
	} {
		f.exec(`UPDATE findings SET sla_started_at = clock_timestamp() WHERE id = $1`, f.finding2.String())
		f.exec(q[0], f.org.String(), f.lan.String())
		one(name, "")
		f.exec(q[1], f.org.String(), f.lan.String())
	}
	one("can get e-mail again", "due_soon")
}

// The deadline search runs every ten minutes over every organization: it reads
// the range of the SLA index that is due soon, never all findings. It is
// planned against an empty copy of the table that has only that index, so the
// answer does not depend on what the database holds: without the index's
// conditions in the search there is no plan that uses it.
func TestWorkMail_DueSoonReadsTheDeadlineIndex_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx := context.Background()
	var plan strings.Builder
	if err := f.repo.db.Transaction(ctx, func(tx *sql.Tx) error {
		var def string
		if err := tx.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_findings_sla_breach_due'`).Scan(&def); err != nil {
			return err
		}
		for _, q := range []string{
			`CREATE TEMP TABLE findings (LIKE public.findings) ON COMMIT DROP`,
			strings.Replace(def, " ON public.findings ", " ON pg_temp.findings ", 1),
			`SET LOCAL enable_seqscan = off`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		rows, err := tx.QueryContext(ctx, `EXPLAIN `+dueSoonSQL, time.Now().UTC(), dueWindowDays)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				return err
			}
			plan.WriteString(l + "\n")
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	got := plan.String()
	i := strings.Index(got, "idx_findings_sla_breach_due")
	if i < 0 || !strings.Contains(got[i:], "Index Cond: ((sla_deadline >") {
		t.Fatalf("the search does not read a range of idx_findings_sla_breach_due:\n%s", got)
	}
}

// Scenario 4: an assignment or a deadline is e-mailed only to someone it is
// still on, themselves or through an active team, for findings and tasks.
// What happened to their own fix or request stays theirs.
func TestWorkMail_NoLongerTheirs_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx, p := context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}
	action, task := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin) VALUES ($1::uuid, $2, $1::text, 'manual', 'a', 'manual')`, action.String(), f.org.String())
	f.exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, title) VALUES ($1, $2, $3, 't')`, task.String(), f.org.String(), action.String())
	none := func() {
		f.exec(`UPDATE findings SET assigned_to = NULL WHERE id = $1`, f.finding.String())
		f.exec(`DELETE FROM finding_group_assignments WHERE finding_id = $1`, f.finding.String())
		f.exec(`UPDATE remediation_tasks SET assignee_user_id = NULL, assignee_group_id = NULL WHERE id = $1`, task.String())
		f.exec(`UPDATE groups SET is_active = true WHERE id = $1`, f.team.String())
		f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, f.team.String(), f.lan.String())
	}
	person := func(u shared.ID) {
		f.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f.finding.String(), u.String())
		f.exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, task.String(), u.String())
	}
	team := func() {
		f.exec(`INSERT INTO finding_group_assignments (tenant_id, finding_id, group_id) VALUES ($1, $2, $3)`, f.org.String(), f.finding.String(), f.team.String())
		f.exec(`UPDATE remediation_tasks SET assignee_group_id = $2 WHERE id = $1`, task.String(), f.team.String())
	}
	for _, c := range []struct {
		name   string
		set    func()
		theirs bool
	}{
		{"theirs", func() { person(f.lan) }, true},
		{"given to someone else", func() { person(f.minh) }, false},
		{"taken off everybody", func() {}, false},
		{"their team's", team, true},
		{"their team's, and they left the team", func() {
			team()
			f.exec(`DELETE FROM group_members WHERE group_id = $1 AND user_id = $2`, f.team.String(), f.lan.String())
		}, false},
		{"their team's, and it was turned off", func() {
			team()
			f.exec(`UPDATE groups SET is_active = false WHERE id = $1`, f.team.String())
		}, false},
	} {
		none()
		c.set()
		for _, k := range workmail.Kinds {
			for _, it := range []struct {
				kind participation.ItemKind
				id   shared.ID
			}{{participation.ItemFinding, f.finding}, {participation.ItemTask, task}} {
				e := workmail.Entry{ID: shared.NewID(), Kind: k, Item: it.kind, ItemID: it.id}
				f.exec(`INSERT INTO work_email_queue (id, tenant_id, user_id, kind, item_kind, item_id, notification_type) VALUES ($1, $2, $3, $4, $5, $6, 'x')`,
					e.ID.String(), f.org.String(), f.lan.String(), string(k), string(it.kind), it.id.String())
				out, err := f.repo.LeaveOut(ctx, p, []workmail.Entry{e})
				if err != nil {
					t.Fatal(err)
				}
				onThem := k == workmail.KindAssigned || k == workmail.KindDueSoon || k == workmail.KindOverdue
				if want := onThem && !c.theirs; out[e.ID] != want {
					t.Errorf("%s, %s %s: left out %v, want %v", c.name, k, it.kind, out[e.ID], want)
				}
				f.exec(`DELETE FROM work_email_queue WHERE id = $1`, e.ID.String())
			}
		}
	}
}

// everyoneOpens and oneServer let a run through the real queue.
type everyoneOpens struct{}

func (everyoneOpens) CanOpen(context.Context, shared.ID, participation.Item, shared.ID) (bool, error) {
	return true, nil
}

type oneServer struct {
	has  shared.ID
	sent []workmail.Mail
}

func (m *oneServer) Ready(_ context.Context, id shared.ID) bool { return id == m.has }
func (m *oneServer) SendWorkMail(_ context.Context, x workmail.Mail) error {
	m.sent = append(m.sent, x)
	return nil
}

// 200 people of an organization without a mail server wait longest: the one
// person of another organization still gets the e-mail in the same run. What
// waited more than 3 days is gone after it, whatever organization it is of.
func TestWorkMail_NoServerDoesNotHoldUpOthers_DB(t *testing.T) {
	f := newWMFixture(t)
	ctx := context.Background()
	f.exec(`INSERT INTO users (id, email, name) SELECT gen_random_uuid(), 'wm-' || g || '-' || $1::text || '@example.com', 'n' FROM generate_series(1, 200) g`, f.other.String())
	f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) SELECT id, $1::uuid, 'viewer' FROM users WHERE email LIKE 'wm-%-' || $1::text || '@example.com'`, f.other.String())
	f.exec(`INSERT INTO work_email_queue (tenant_id, user_id, kind, item_kind, item_id, notification_type, created_at)
		SELECT tenant_id, user_id, 'assigned', 'finding', gen_random_uuid(), 'finding_assigned', now() - interval '2 days' FROM tenant_members WHERE tenant_id = $1`, f.other.String())
	f.exec(`INSERT INTO work_email_queue (tenant_id, user_id, kind, item_kind, item_id, notification_type, created_at)
		SELECT tenant_id, user_id, 'assigned', 'finding', gen_random_uuid(), 'finding_assigned', now() - interval '73 hours' FROM tenant_members WHERE tenant_id = $1`, f.other.String())
	t.Cleanup(func() {
		_, _ = f.repo.db.ExecContext(ctx, `DELETE FROM users WHERE email LIKE 'wm-%-' || $1::text || '@example.com'`, f.other.String())
	})
	f.exec(`UPDATE work_email_settings SET enabled_at = now() - interval '5 days' WHERE tenant_id = $1`, f.org.String())
	f.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f.finding.String(), f.lan.String())
	f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding)
	f.exec(`UPDATE work_email_queue SET created_at = now() - interval '10 minutes' WHERE tenant_id = $1`, f.org.String())

	m := &oneServer{has: f.org}
	n, err := workmail.NewService(f.repo, everyoneOpens{}, m, nil).Run(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(m.sent) != 1 || m.sent[0].To != f.lan.String()+"@example.com" {
		t.Fatalf("sent %d: %+v, want the one to Lan", n, m.sent)
	}
	var waiting, old int
	if err := f.repo.db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE created_at < now() - interval '72 hours') FROM work_email_queue
		WHERE tenant_id = $1 AND done_at IS NULL`, f.other.String()).Scan(&waiting, &old); err != nil {
		t.Fatal(err)
	}
	if waiting != 200 || old != 0 {
		t.Errorf("%d still wait, %d of them for more than 3 days, want the 200 newer ones", waiting, old)
	}
}

// stopsAt cancels the run while an item is checked or while it is sent.
type stopsAt struct {
	oneServer
	stop         func()
	check, sends bool
}

func (x *stopsAt) CanOpen(ctx context.Context, _ shared.ID, _ participation.Item, _ shared.ID) (bool, error) {
	if x.check {
		x.stop()
		return false, ctx.Err()
	}
	return true, nil
}

func (x *stopsAt) SendWorkMail(ctx context.Context, m workmail.Mail) error {
	if x.sends {
		x.stop()
		return ctx.Err()
	}
	return x.oneServer.SendWorkMail(ctx, m)
}

// Scenario 13 when the server stops in the middle of an e-mail: the entries
// wait again, the reservation is gone, and the next run sends it at once.
func TestWorkMail_StopInTheMiddle_DB(t *testing.T) {
	for _, at := range []string{"check", "send"} {
		t.Run(at, func(t *testing.T) {
			f := newWMFixture(t)
			f.exec(`UPDATE findings SET assigned_to = $2 WHERE tenant_id = $1`, f.org.String(), f.lan.String())
			f.exec(`UPDATE work_email_settings SET enabled_at = now() - interval '1 day' WHERE tenant_id = $1`, f.org.String())
			f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding, f.finding2)
			f.exec(`UPDATE work_email_queue SET created_at = now() - interval '10 minutes' WHERE tenant_id = $1`, f.org.String())

			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			x := &stopsAt{oneServer: oneServer{has: f.org}, stop: stop, check: at == "check", sends: at == "send"}
			if n, _ := workmail.NewService(f.repo, x, x, nil).Run(ctx, 10); n != 0 || ctx.Err() == nil {
				t.Fatalf("sent %d, stopped %v, want a run that stops in the middle", n, ctx.Err() != nil)
			}
			var waiting, reserved int
			if err := f.repo.db.QueryRowContext(context.Background(), `SELECT
				(SELECT count(*) FROM work_email_queue WHERE tenant_id = $1 AND done_at IS NULL),
				(SELECT count(*) FROM work_email_sends WHERE tenant_id = $1)`, f.org.String()).Scan(&waiting, &reserved); err != nil {
				t.Fatal(err)
			}
			if waiting != 2 || reserved != 0 {
				t.Fatalf("%d entries wait, %d reservations, want 2 and none", waiting, reserved)
			}
			x.check, x.sends = false, false
			if n, err := workmail.NewService(f.repo, x, x, nil).Run(context.Background(), 10); err != nil || n != 1 || len(x.sent) != 1 || x.sent[0].Total != 2 {
				t.Errorf("the next run sent %d (%v): %+v, want one e-mail about both", n, err, x.sent)
			}
		})
	}
}
