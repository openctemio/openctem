package orgdeletion_test

// Organization deletion with a grace period against a migrated database:
// an owner schedules it, the organization is refused at the access gate at
// once, nothing is deleted before the grace ends, an owner cancels, and the
// purge worker deletes it once due (the real tenant delete). A member who is
// not an owner can do neither. Requires DATABASE_URL.

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	"github.com/openctemio/openctem/server/internal/app/suspension"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestOrganizationDeletionGrace_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.Ping(); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()

	org := shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Deletion IT', $2)`, org.String(), "odel-"+org.String()[24:])
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM audit_log_chain WHERE tenant_id = $1`, `DELETE FROM audit_logs WHERE tenant_id = $1`,
			`DELETE FROM user_roles WHERE tenant_id = $1`, `DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
			_, _ = sqlDB.ExecContext(context.Background(), q, org.String())
		}
	})
	user := func(role string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'Deletion IT')`, id.String(), "odel-"+id.String()[24:]+"@it.test")
		t.Cleanup(func() { _, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String()) })
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id.String(), org.String(), role)
		return id
	}
	owner, member := user("owner"), user("member")

	store := postgres.NewOrganizationStatusRepository(db)
	gate := suspension.NewGate(store, nil, log)
	tenants := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
		tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
	svc := orgdeletion.NewService(store, tenants, gate, nil, auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
	now := time.Now().UTC()
	svc.SetClock(func() time.Time { return now })
	actx := auditapp.AuditContext{ActorID: owner.String()}

	if _, err := svc.Schedule(ctx, actx, org, member); !errors.Is(err, orgdeletion.ErrNotOwner) {
		t.Fatalf("member schedules: %v", err)
	}
	due, err := svc.Schedule(ctx, actx, org, owner)
	if err != nil {
		t.Fatalf("schedule: %v", err)
	}
	if err := gate.CheckAccess(ctx, org); !errors.Is(err, tenantdom.ErrOrganizationSuspended) {
		t.Fatalf("a pending organization must be refused at the gate: %v", err)
	}
	var status string
	var dueAt sql.NullTime
	if err := sqlDB.QueryRow(`SELECT status, deletion_due_at FROM tenants WHERE id = $1`, org.String()).Scan(&status, &dueAt); err != nil {
		t.Fatal(err)
	}
	if status != "pending_deletion" || !dueAt.Valid || dueAt.Time.Sub(due).Abs() > time.Second {
		t.Fatalf("row: status=%s due=%v want %v", status, dueAt, due)
	}
	// The check keeps the due date and the status together.
	if _, err := sqlDB.Exec(`UPDATE tenants SET deletion_due_at = NULL WHERE id = $1`, org.String()); err == nil {
		t.Fatal("a pending organization without a due date was accepted")
	}

	if n, err := svc.PurgeDue(ctx); n != 0 || err != nil {
		t.Fatalf("purge before the grace ended: %d %v", n, err)
	}
	if err := svc.Cancel(ctx, actx, org, member); !errors.Is(err, orgdeletion.ErrNotOwner) {
		t.Fatalf("member cancels: %v", err)
	}
	if err := svc.Cancel(ctx, actx, org, owner); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if err := gate.CheckAccess(ctx, org); err != nil {
		t.Fatalf("a canceled deletion must reopen the organization: %v", err)
	}

	// Schedule again and let the grace run out: the worker deletes it.
	if _, err := svc.Schedule(ctx, actx, org, owner); err != nil {
		t.Fatal(err)
	}
	now = now.Add(tenantdom.DeletionGrace + time.Minute)
	n, err := svc.PurgeDue(ctx)
	if err != nil || n < 1 {
		t.Fatalf("purge after the grace: %d %v", n, err)
	}
	var left int
	if err := sqlDB.QueryRow(`SELECT count(*) FROM tenants WHERE id = $1`, org.String()).Scan(&left); err != nil || left != 0 {
		t.Fatalf("organization still there: %d %v", left, err)
	}
	// Member accounts are kept.
	if err := sqlDB.QueryRow(`SELECT count(*) FROM users WHERE id = $1`, owner.String()).Scan(&left); err != nil || left != 1 {
		t.Fatalf("owner account: %d %v", left, err)
	}
}

// A cancel that races the purge worker never leaves an organization that was
// canceled and deleted anyway: the purge claims the row first (status
// purging), and a cancel either wins before the claim (nothing is purged) or
// is refused. When the purge was over before the cancel looked, the refusal is
// that of an organization that does not exist: ErrNotOwner (no membership left)
// or, a moment later, ErrNotFound (no name left).
func TestCancelRacingPurge_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	store := postgres.NewOrganizationStatusRepository(db)
	tenants := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
		tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
	svc := orgdeletion.NewService(store, tenants, nil, nil, auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)

	mkOrg := func() (shared.ID, shared.ID) {
		org, owner := shared.NewID(), shared.NewID()
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Race IT', $2)`, org.String(), "orace-"+org.String()[24:]); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Race IT')`, owner.String(), "orace-"+owner.String()[24:]+"@it.test"); err != nil {
			t.Fatal(err)
		}
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`, owner.String(), org.String()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM audit_log_chain WHERE tenant_id = $1`, `DELETE FROM audit_logs WHERE tenant_id = $1`,
				`DELETE FROM user_roles WHERE tenant_id = $1`, `DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(context.Background(), q, org.String())
			}
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, owner.String())
		})
		return org, owner
	}

	base := time.Now().UTC()
	purged, canceled := 0, 0
	for i := 0; i < 12; i++ {
		org, owner := mkOrg()
		// Due for the worker; the canceling request's clock still sees the
		// grace as running (the window the race lives in).
		due := base.Add(time.Hour)
		if _, err := store.Schedule(ctx, org, owner, base, due); err != nil {
			t.Fatal(err)
		}
		cancelSvc := orgdeletion.NewService(store, tenants, nil, nil, nil, log)
		cancelSvc.SetClock(func() time.Time { return base })
		svc.SetClock(func() time.Time { return due.Add(time.Second) })

		var wg sync.WaitGroup
		var cancelErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = svc.PurgeDue(ctx) }()
		go func() { defer wg.Done(); cancelErr = cancelSvc.Cancel(ctx, auditapp.AuditContext{}, org, owner) }()
		wg.Wait()

		var left int
		if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM tenants WHERE id = $1`, org.String()).Scan(&left); err != nil {
			t.Fatal(err)
		}
		switch {
		case cancelErr == nil && left == 0:
			t.Fatalf("round %d: the cancel succeeded and the organization was deleted anyway", i)
		case cancelErr == nil:
			canceled++
		case errors.Is(cancelErr, orgdeletion.ErrPurgeStarted):
			purged++
		case left == 0 && (errors.Is(cancelErr, orgdeletion.ErrNotOwner) || errors.Is(cancelErr, shared.ErrNotFound)):
			purged++
		default:
			t.Fatalf("round %d: cancel: %v", i, cancelErr)
		}
	}
	t.Logf("canceled first: %d, purge first: %d", canceled, purged)

	// A claimed organization refuses a late cancel and is not claimed twice
	// inside the retry window; a stale claim (the purge died) is retried.
	org, owner := mkOrg()
	if _, err := store.Schedule(ctx, org, owner, base, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ids, err := store.ClaimDue(ctx, base.Add(2*time.Hour), base.Add(90*time.Minute), 10)
	if err != nil || len(ids) != 1 || ids[0] != org {
		t.Fatalf("claim: %v %v", ids, err)
	}
	if out, err := store.Cancel(ctx, org, base); err != nil || out != tenantdom.CancelPurgeStarted {
		t.Fatalf("cancel after claim: %v %v", out, err)
	}
	// updated_at is stamped by the database trigger (real time), so the
	// retry window is expressed relative to the real clock.
	if ids, _ := store.ClaimDue(ctx, base.Add(2*time.Hour), base.Add(-time.Hour), 10); len(ids) != 0 {
		t.Fatalf("claimed twice: %v", ids)
	}
	if ids, _ := store.ClaimDue(ctx, base.Add(5*time.Hour), base.Add(time.Hour), 10); len(ids) != 1 {
		t.Fatalf("stale claim not retried: %v", ids)
	}
}
