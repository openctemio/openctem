package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type wmScopeFixture struct {
	*wmFixture
	assets map[string]shared.ID // by reason; "" is in scope
}

func newWMScopeFixture(t *testing.T) *wmScopeFixture {
	f := &wmScopeFixture{wmFixture: newWMFixture(t), assets: map[string]shared.ID{}}
	for _, kind := range []string{"", "not_ours", "retired", "archived", "do_not_scan"} {
		id := shared.NewID()
		f.assets[kind] = id
		f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, out_of_scope_kind, out_of_scope_since)
			VALUES ($1::uuid, $2, $1::text || '.example.com', 'domain', 'medium', NULLIF($3, ''), CASE WHEN $3 <> '' THEN now() END)`,
			id.String(), f.org.String(), kind)
	}
	f.exec(`UPDATE work_email_settings SET enabled_at = now() - interval '1 day' WHERE tenant_id = $1`, f.org.String())
	f.exec(`UPDATE findings SET assigned_to = $2, sla_started_at = now() - interval '20 days' WHERE tenant_id = $1`, f.org.String(), f.lan.String())
	return f
}

// on puts the finding on the asset with this reason. The database copies the
// state by the one rule, so the test says nothing about which reasons hide.
func (f *wmScopeFixture) on(id shared.ID, kind string) {
	f.t.Helper()
	f.exec(`UPDATE findings SET asset_id = $2 WHERE id = $1`, id.String(), f.assets[kind].String())
}

func (f *wmScopeFixture) deadline(id shared.ID, in string) {
	f.t.Helper()
	f.exec(`UPDATE findings SET sla_deadline = now() + $2::interval WHERE id = $1`, id.String(), in)
}

// queue does what the two passes do.
func (f *wmScopeFixture) queue() {
	f.t.Helper()
	ctx := context.Background()
	if _, err := f.repo.EnqueueDueSoon(ctx, time.Now().UTC()); err != nil {
		f.t.Fatal(err)
	}
	if err := f.repo.db.Transaction(ctx, func(tx *sql.Tx) error {
		return f.repo.EnqueueOverdueTx(ctx, tx, f.org.String(), []string{f.finding.String(), f.finding2.String()})
	}); err != nil {
		f.t.Fatal(err)
	}
}

// send takes Lan's turn as the service does and returns what the e-mail holds.
func (f *wmScopeFixture) send() []string {
	f.t.Helper()
	ctx, p := context.Background(), workmail.Person{TenantID: f.org, UserID: f.lan}
	id, entries, ok := f.take(f.lan, time.Now().UTC().Add(6*time.Minute))
	if !ok {
		return nil
	}
	out, err := f.repo.LeaveOut(ctx, p, entries)
	if err != nil {
		f.t.Fatal(err)
	}
	var kinds []string
	for _, e := range entries {
		if !out[e.ID] {
			kinds = append(kinds, string(e.Kind))
		}
	}
	if err := f.repo.Release(ctx, p, id); err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(kinds)
	return kinds
}

func (f *wmScopeFixture) want(name string, want ...string) {
	f.t.Helper()
	if got := f.send(); !slices.Equal(got, want) {
		f.t.Errorf("%s: %v, want %v", name, got, want)
	}
}

// R15, scenario 11: a finding hidden as out of scope brings no reminder, one
// that nobody scans does.
func TestWorkMail_OutOfScope_Queue_DB(t *testing.T) {
	for kind, hidden := range map[string]bool{"": false, "not_ours": true, "retired": true, "archived": true, "do_not_scan": false} {
		t.Run("reason "+kind, func(t *testing.T) {
			f := newWMScopeFixture(t)
			f.on(f.finding, kind)
			f.on(f.finding2, kind)
			f.deadline(f.finding, "2 days")
			f.deadline(f.finding2, "-1 hour")
			f.queue()
			var n int
			if err := f.repo.db.QueryRowContext(context.Background(), `SELECT count(*) FROM work_email_queue WHERE tenant_id = $1`, f.org.String()).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if hidden {
				if n != 0 {
					t.Errorf("%d reminders queued for hidden findings", n)
				}
				// The asset comes back: the reminders come as for any other finding.
				f.on(f.finding, "")
				f.on(f.finding2, "")
				f.queue()
			}
			f.want("reminders", "due_soon", "overdue")
		})
	}
}

// Queued before the asset is hidden, sent after: left out, and not sent when
// the asset is back. The next reminder comes as always.
func TestWorkMail_OutOfScope_Sending_DB(t *testing.T) {
	for kind, hidden := range map[string]bool{"not_ours": true, "retired": true, "archived": true, "do_not_scan": false} {
		t.Run(kind, func(t *testing.T) {
			f := newWMScopeFixture(t)
			f.on(f.finding, "")
			f.deadline(f.finding, "2 days")
			f.queue()
			f.tell(workmail.KindAssigned, []shared.ID{f.lan}, nil, nil, f.finding)
			f.on(f.finding, kind)
			if !hidden {
				f.want("not hidden", "assigned", "due_soon")
				return
			}
			f.want("hidden before sending")
			f.on(f.finding, "")
			f.queue()
			f.want("back in scope")
			f.deadline(f.finding, "-1 hour")
			f.queue()
			f.want("the next reminder", "overdue")
			f.want("once")
		})
	}
}
