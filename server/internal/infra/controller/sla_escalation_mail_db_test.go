package controller

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type captureOverdueMail struct {
	ids map[string]int
	// bad is the organization whose queue is broken: how is what it does.
	bad string
	how func(ctx context.Context, tx *sql.Tx) error
}

func (q *captureOverdueMail) EnqueueOverdueTx(ctx context.Context, tx *sql.Tx, tenant string, ids []string) error {
	if tenant == q.bad {
		return q.how(ctx, tx)
	}
	for _, id := range ids {
		q.ids[id]++
	}
	// The transaction works for the next organization.
	_, err := tx.ExecContext(ctx, `SELECT 1`)
	return err
}

// Every breach reaches the work e-mail queue once, also when the policy's
// escalation is off. An organization whose e-mail cannot be queued stops
// nobody: its breaches and all others are marked and announced, and the
// others' e-mail is queued.
func TestSLAEscalation_QueuesOverdueMailOnce_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping SLA escalation DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() }) // after the organizations are gone
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// org makes an organization with one late finding and one that is due soon.
	org := func() (tenant, late, soon string) {
		tenant = shared.NewID().String()
		asset := shared.NewID().String()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'sla mail test', $2)`, tenant, "slam-"+tenant)
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM findings WHERE tenant_id = $1`, `DELETE FROM assets WHERE tenant_id = $1`,
				`DELETE FROM sla_policies WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = db.ExecContext(context.Background(), q, tenant)
			}
		})
		exec(`INSERT INTO sla_policies (id, tenant_id, name, is_default, escalation_enabled) VALUES ($1, $2, 'default', TRUE, FALSE)`, shared.NewID().String(), tenant)
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'mail.example.com', 'host')`, asset, tenant)
		add := func(deadline string) string {
			id := shared.NewID().String()
			exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, sla_started_at, sla_deadline)
				VALUES ($1::uuid, $2, $3, 'sast', 't', 'm', 'high', $1::text, 'confirmed', now() - interval '20 days', now() + $4::interval)`, id, tenant, asset, deadline)
			return id
		}
		return tenant, add("-1 hour"), add("2 days")
	}
	for name, how := range map[string]func(ctx context.Context, tx *sql.Tx) error{
		"an error of its own": func(context.Context, *sql.Tx) error { return errors.New("queue down") },
		"a failed statement": func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO work_email_queue (tenant_id) VALUES (NULL)`)
			return err
		},
		"a locked queue": func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO work_email_settings (tenant_id) SELECT id FROM tenants WHERE slug = 'slam-lock' ON CONFLICT (tenant_id) DO UPDATE SET updated_at = now()`)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, late1, soon1 := org()
			bad, lateBad, _ := org()
			_, late2, _ := org()
			if name == "a locked queue" {
				exec(`INSERT INTO tenants (name, slug) VALUES ('sla mail lock', 'slam-lock') ON CONFLICT (slug) DO NOTHING`)
				hold, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = hold.Rollback() }()
				if _, err := hold.ExecContext(ctx, `INSERT INTO work_email_settings (tenant_id) SELECT id FROM tenants WHERE slug = 'slam-lock' ON CONFLICT (tenant_id) DO UPDATE SET updated_at = now()`); err != nil {
					t.Fatal(err)
				}
			}
			c := NewSLAEscalationController(db, logger.NewNop())
			q := &captureOverdueMail{ids: map[string]int{}, bad: bad, how: how}
			c.SetOverdueMail(q)
			start := time.Now()
			for range 2 {
				if _, err := c.Reconcile(ctx); err != nil {
					t.Fatalf("one organization stopped the breach pass: %v", err)
				}
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("the pass waited %s for one organization's queue", d)
			}
			for what, id := range map[string]string{"first": late1, "failing": lateBad, "last": late2} {
				var marked, announced bool
				if err := db.QueryRowContext(ctx, `SELECT sla_breach_notified_at IS NOT NULL,
					EXISTS (SELECT 1 FROM finding_activities a WHERE a.finding_id = f.id AND a.activity_type = 'sla_breach') FROM findings f WHERE id = $1`, id).Scan(&marked, &announced); err != nil {
					t.Fatal(err)
				}
				if !marked || !announced {
					t.Errorf("the breach of the %s organization: marked %v, announced %v", what, marked, announced)
				}
			}
			if q.ids[late1] != 1 || q.ids[late2] != 1 || q.ids[lateBad] != 0 || q.ids[soon1] != 0 {
				t.Errorf("queued: first %d, last %d, failing %d, due in 2 days %d; want 1, 1, 0, 0", q.ids[late1], q.ids[late2], q.ids[lateBad], q.ids[soon1])
			}
		})
	}
}
