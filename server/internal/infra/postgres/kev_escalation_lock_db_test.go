package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The KEV reconcile writes findings an import may be writing at the same
// moment. The fixture and its pools are those of the task writes
// (remediation_task_lock_order_db_test.go).

// kevFixture is a lock-order fixture whose findings have a CVE in KEV and are
// not marked.
func kevFixture(ctx context.Context, t *testing.T) *lockOrderFixture {
	t.Helper()
	fx := newLockOrderFixture(ctx, t)
	cve := "CVE-2096-" + shortSuffix(fx.tenant)
	seedKEVCatalog(ctx, t, fx.seed, cve)
	kevExec(ctx, t, fx.seed, `UPDATE findings SET cve_id = $2, sla_deadline = now() + interval '3 days', sla_status = 'on_track'
		WHERE tenant_id = $1`, fx.tenant.String(), cve)
	return fx
}

func kevExec(ctx context.Context, t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func kevMarked(ctx context.Context, t *testing.T, fx *lockOrderFixture) (marked int) {
	t.Helper()
	if err := fx.seed.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE tenant_id = $1 AND is_in_kev`,
		fx.tenant.String()).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	return marked
}

// kevRest is everything of the organization the mark must not change: its
// findings without the mark and what every write moves (updated_at,
// row_version), its timeline and its notices. writes is how often its findings
// were written in all.
func kevRest(ctx context.Context, t *testing.T, fx *lockOrderFixture) (rest string, writes int) {
	t.Helper()
	if err := fx.seed.QueryRowContext(ctx, `SELECT concat_ws(' ',
			(SELECT md5(string_agg((to_jsonb(f) - 'is_in_kev' - 'updated_at' - 'row_version')::text, ',' ORDER BY f.id)) FROM findings f WHERE f.tenant_id = $1),
			(SELECT count(*) FROM finding_activities WHERE tenant_id = $1),
			(SELECT count(*) FROM notification_outbox WHERE tenant_id = $1),
			(SELECT count(*) FROM threat_alert_queue WHERE tenant_id = $1)),
			(SELECT sum(row_version) FROM findings WHERE tenant_id = $1)`, fx.tenant.String()).Scan(&rest, &writes); err != nil {
		t.Fatal(err)
	}
	return rest, writes
}

// checkOnlyMarked: n findings were written once each and nothing else changed.
func checkOnlyMarked(ctx context.Context, t *testing.T, fx *lockOrderFixture, n int, before string, writes int) {
	t.Helper()
	after, now := kevRest(ctx, t, fx)
	if after != before {
		t.Errorf("the mark changed something else: %s, before %s", after, before)
	}
	if now-writes != n {
		t.Errorf("%d writes for %d findings, want one each", now-writes, n)
	}
}

// While the job waits for the first finding of the global order it holds no
// other one, so no import can be waiting for it in turn.
func TestEscalateKEVFindings_LocksInTheGlobalOrder_DB(t *testing.T) {
	ctx := context.Background()
	fx := kevFixture(ctx, t)
	first := fx.hold(ctx, t, fx.ids[2])
	done := make(chan error, 1)
	go func() { _, err := NewKEVEscalator(fx.path).EscalateKEVFindings(ctx); done <- err }()
	fx.waitBlocked(ctx, t, fx.app)
	free, err := queryLockable(ctx, fx.other.DB, fx.ids[:2])
	if err != nil {
		t.Fatal(err)
	}
	if free != 2 {
		t.Errorf("the job already holds %d finding(s) while it waits for the first of the lock order", 2-free)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the job failed: %v", err)
	}
	if n := kevMarked(ctx, t, fx); n != 3 {
		t.Errorf("%d findings marked, want 3: a busy finding is waited for, not left out", n)
	}
}

// An import writes the same findings in the global order while the job runs:
// it holds the first and goes on to the last. Neither is aborted and every
// finding is marked.
func TestEscalateKEVFindings_NextToAnImport_DB(t *testing.T) {
	ctx := context.Background()
	fx := kevFixture(ctx, t)
	before, writes := kevRest(ctx, t, fx)
	imp := fx.hold(ctx, t, fx.ids[2])
	done := make(chan error, 1)
	go func() { _, err := NewKEVEscalator(fx.path).EscalateKEVFindings(ctx); done <- err }()
	fx.waitBlocked(ctx, t, fx.app)
	if _, err := imp.ExecContext(ctx, `SELECT 1 FROM findings WHERE id = $1 FOR UPDATE`, fx.ids[0].String()); err != nil {
		t.Fatalf("the import was aborted: %v", err)
	}
	if err := imp.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("the job gave up: %v", err)
	}
	if n := kevMarked(ctx, t, fx); n != 3 {
		t.Errorf("%d findings marked, want 3", n)
	}
	checkOnlyMarked(ctx, t, fx, 3, before, writes)
}

// The job loses a deadlock to another writer, runs that batch again and marks
// every finding, once, and changes nothing else.
func TestEscalateKEVFindings_ConflictRunsAgain_DB(t *testing.T) {
	ctx := context.Background()
	fx := kevFixture(ctx, t)
	before, writes := kevRest(ctx, t, fx)
	against := fx.hold(ctx, t, fx.ids[0]) // the last in the order
	type outcome struct {
		flagged int
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := NewKEVEscalator(fx.path).EscalateKEVFindings(ctx)
		done <- outcome{res.Flagged, err}
	}()
	fx.waitBlocked(ctx, t, fx.app)
	// The job holds the others and waits for the last. This closes the circle.
	kevLock := `SELECT 1 FROM findings WHERE id = $1 FOR UPDATE`
	if _, err := against.ExecContext(ctx, kevLock, fx.ids[2].String()); err != nil {
		t.Fatalf("the other writer was aborted instead: %v", err)
	}
	if err := against.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("the job was not run again: %v", got.err)
	}
	if n := kevMarked(ctx, t, fx); n != 3 || got.flagged != 3 {
		t.Errorf("%d findings marked, %d reported, want 3 and 3", n, got.flagged)
	}
	checkOnlyMarked(ctx, t, fx, 3, before, writes)
}

// An organization whose marking keeps failing does not stop the next one, nor
// the clearing of its own mark on a CVE that left KEV. The result says how
// many findings are left, and the next run marks them.
func TestEscalateKEVFindings_OneFailingTenantDoesNotStopTheOthers_DB(t *testing.T) {
	ctx := context.Background()
	bad, good := kevFixture(ctx, t), kevFixture(ctx, t)
	if bad.tenant.String() > good.tenant.String() { // the failing one comes first
		bad, good = good, bad
	}
	left := bad.finding(ctx, t, "left-"+bad.tenant.String())
	kevExec(ctx, t, bad.seed, `UPDATE findings SET cve_id = 'CVE-2095-2', is_in_kev = true WHERE id = $1`, left.String())
	drop := `DROP TRIGGER IF EXISTS trg_test_kev_refuse ON findings; DROP FUNCTION IF EXISTS test_kev_refuse()`
	t.Cleanup(func() { _, _ = bad.seed.ExecContext(context.Background(), drop) })
	kevExec(ctx, t, bad.seed, `CREATE FUNCTION test_kev_refuse() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
		CREATE TRIGGER trg_test_kev_refuse BEFORE UPDATE ON findings FOR EACH ROW
			WHEN (NEW.tenant_id = '`+bad.tenant.String()+`' AND NEW.is_in_kev) EXECUTE FUNCTION test_kev_refuse()`)

	job := NewKEVEscalator(&DB{DB: good.seed})
	res, err := job.EscalateKEVFindings(ctx)
	if err == nil {
		t.Error("the run reports no error")
	}
	if n := kevMarked(ctx, t, good); n != 3 {
		t.Errorf("the other organization: %d findings marked, want 3", n)
	}
	if n := kevMarked(ctx, t, bad); n != 0 {
		t.Errorf("the failing organization: %d findings marked, want 0: the clearing does not depend on the marking", n)
	}
	if res.FailedTenants != 1 || res.LeftUnmarked != 3 || !containsTenant(res.Tenants, good.tenant) || !containsTenant(res.Tenants, bad.tenant) {
		t.Errorf("result = %+v, want 1 failed tenant, 3 findings left and both tenants touched", res)
	}

	kevExec(ctx, t, bad.seed, drop)
	res, err = job.EscalateKEVFindings(ctx)
	if n := kevMarked(ctx, t, bad); err != nil || n != 3 || res.LeftUnmarked != 0 || res.FailedTenants != 0 {
		t.Errorf("the next run: %d findings marked, %+v, %v", n, res, err)
	}
}

// More findings than one batch, two runs at once and one more after them:
// every finding is marked once and nothing else changes.
func TestEscalateKEVFindings_TwoRunsAtOnceMarkOnce_DB(t *testing.T) {
	ctx := context.Background()
	fx := kevFixture(ctx, t)
	kevExec(ctx, t, fx.seed, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, cve_id)
		SELECT gen_random_uuid(), f.tenant_id, f.asset_id, 'sca', 'test', 'msg', 'high', 'new', md5(f.tenant_id::text || n), f.cve_id
		FROM findings f, generate_series(1, 1200) n WHERE f.id = $1`, fx.ids[0].String())
	before, writes := kevRest(ctx, t, fx)

	type outcome struct {
		flagged int
		err     error
	}
	done := make(chan outcome, 2)
	for range 2 {
		go func() {
			res, err := NewKEVEscalator(fx.other).EscalateKEVFindings(ctx)
			done <- outcome{res.Flagged, err}
		}()
	}
	a, b := <-done, <-done
	if a.err != nil || b.err != nil {
		t.Fatalf("runs: %v, %v", a.err, b.err)
	}
	if n := kevMarked(ctx, t, fx); n != 1203 || a.flagged+b.flagged != 1203 {
		t.Errorf("%d findings marked, reported %d and %d, want 1203 in all", n, a.flagged, b.flagged)
	}
	checkOnlyMarked(ctx, t, fx, 1203, before, writes)

	touched := func() (at string) {
		if err := fx.seed.QueryRowContext(ctx, `SELECT md5(string_agg(updated_at::text, ',' ORDER BY id)) FROM findings WHERE tenant_id = $1`,
			fx.tenant.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	was := touched()
	res, err := NewKEVEscalator(fx.other).EscalateKEVFindings(ctx)
	if err != nil || containsTenant(res.Tenants, fx.tenant) || touched() != was {
		t.Errorf("a further run wrote the same findings again: %+v, %v", res, err)
	}
}

// A tenant's finding is marked by its own CVE only; the mark of another
// organization's finding with a CVE outside KEV is cleared, not copied.
func TestEscalateKEVFindings_EachFindingByItsOwnCVE_DB(t *testing.T) {
	ctx := context.Background()
	in, out := kevFixture(ctx, t), newLockOrderFixture(ctx, t)
	kevExec(ctx, t, out.seed, `UPDATE findings SET cve_id = 'CVE-2095-1', is_in_kev = (id = $2) WHERE tenant_id = $1`,
		out.tenant.String(), out.ids[0].String())
	res, err := NewKEVEscalator(&DB{DB: in.seed}).EscalateKEVFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := kevMarked(ctx, t, in), kevMarked(ctx, t, out); a != 3 || b != 0 {
		t.Errorf("marked %d and %d findings, want 3 and 0", a, b)
	}
	for _, id := range []shared.ID{in.tenant, out.tenant} {
		if !containsTenant(res.Tenants, id) {
			t.Errorf("touched tenants %v miss %s", res.Tenants, id)
		}
	}
}
