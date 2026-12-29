package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// tempLimits drives the entitlement service over the real repository
// (docs/specs/temporary-limits.md).
type tempLimits struct {
	t   *testing.T
	db  *sql.DB
	svc *entitlement.Service
	op  *admin.AdminUser
	tid shared.ID
}

func newTempLimits(t *testing.T) *tempLimits {
	t.Helper()
	db := openSensorDB(t)
	op, err := admin.NewAdminUser("ops@example.test", "Ops", admin.AdminRoleOpsAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &tempLimits{t: t, db: db, op: op, svc: entitlement.NewService(NewLimitsRepository(&DB{DB: db}), nil, nil),
		tid: limitsTestTenant(t, db, "tmp-lim-"+shared.NewID().String()[24:])}
}

func (g *tempLimits) put(value int, until *time.Time) {
	g.t.Helper()
	if err := g.svc.PutLimit(context.Background(), g.op, g.tid,
		entitlement.LimitInput{Key: limits.Assets, Value: value, Reason: "test", ExpiresAt: until}, "", ""); err != nil {
		g.t.Fatal(err)
	}
}

func (g *tempLimits) remove() {
	g.t.Helper()
	if err := g.svc.DeleteLimit(context.Background(), g.op, g.tid, limits.Assets, "", ""); err != nil {
		g.t.Fatal(err)
	}
}

// end moves the end date into the past.
func (g *tempLimits) end() {
	g.t.Helper()
	res, err := g.db.ExecContext(g.t.Context(), `UPDATE tenant_limits SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND expires_at IS NOT NULL`, g.tid.String())
	if err != nil {
		g.t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		g.t.Fatalf("want one temporary limit to end, got %d", n)
	}
}

// want asserts the value in every read of it: the single value, the room
// left, the check and the usage page.
func (g *tempLimits) want(value int, when string) {
	g.t.Helper()
	ctx := context.Background()
	if got, err := g.svc.Limit(ctx, g.tid, limits.Assets); err != nil || got != value {
		g.t.Errorf("%s: limit is %d (err %v), want %d", when, got, err, value)
	}
	if got, err := g.svc.Headroom(ctx, g.tid, limits.Assets); err != nil || got != value {
		g.t.Errorf("%s: room left is %d (err %v), want %d", when, got, err, value)
	}
	if value != limits.Unlimited {
		if err := g.svc.Check(ctx, g.tid, limits.Assets, value); err != nil {
			g.t.Errorf("%s: adding up to the limit is refused: %v", when, err)
		}
		if err := g.svc.Check(ctx, g.tid, limits.Assets, value+1); err == nil {
			g.t.Errorf("%s: adding %d over a limit of %d is allowed", when, value+1, value)
		}
	}
	sum, err := g.svc.Effective(ctx, g.tid)
	if err != nil {
		g.t.Fatal(err)
	}
	for _, e := range sum.Limits {
		if e.Key == limits.Assets && e.Limit != value {
			g.t.Errorf("%s: usage page shows %d, want %d", when, e.Limit, value)
		}
	}
	if applies, err := g.svc.Applies(ctx, g.tid); err != nil || applies != (value != limits.Unlimited) {
		g.t.Errorf("%s: applies = %v (err %v)", when, applies, err)
	}
}

func inDays(n int) *time.Time {
	t := time.Now().UTC().Add(time.Duration(n) * 24 * time.Hour)
	return &t
}

func TestTemporaryLimit_ReturnsToThePreviousValue(t *testing.T) {
	g := newTempLimits(t)
	g.put(5000, nil)
	g.put(10000, inDays(14))
	g.want(10000, "while it runs")
	g.end()
	g.want(5000, "after its end date")
}

func TestTemporaryLimit_SecondOverTheFirst(t *testing.T) {
	t.Run("while the first runs", func(t *testing.T) {
		g := newTempLimits(t)
		g.put(5000, nil)
		g.put(10000, inDays(14))
		g.put(20000, inDays(30))
		g.want(20000, "second one runs")
		g.end()
		g.want(5000, "second one ended")
	})
	t.Run("after the first has ended", func(t *testing.T) {
		g := newTempLimits(t)
		g.put(5000, nil)
		g.put(10000, inDays(14))
		g.end()
		g.put(20000, inDays(30))
		g.want(20000, "second one runs")
		g.end()
		g.want(5000, "second one ended")
	})
}

func TestTemporaryLimit_RemovedEarly(t *testing.T) {
	g := newTempLimits(t)
	g.put(5000, nil)
	g.put(10000, inDays(14))
	g.remove()
	g.want(5000, "removed early")
	g.remove()
	g.want(limits.Unlimited, "removed again")
}

func (g *tempLimits) effective() limits.Effective {
	g.t.Helper()
	sum, err := g.svc.Effective(context.Background(), g.tid)
	if err != nil {
		g.t.Fatal(err)
	}
	for _, e := range sum.Limits {
		if e.Key == limits.Assets {
			return e
		}
	}
	g.t.Fatal("no assets limit in the summary")
	return limits.Effective{}
}

func (g *tempLimits) listed() bool {
	g.t.Helper()
	list, total, err := g.svc.WithoutPrevious(context.Background())
	if err != nil || total < len(list) {
		g.t.Fatalf("list: total %d of %d, %v", total, len(list), err)
	}
	for _, l := range list {
		if l.TenantID == g.tid {
			return true
		}
	}
	return false
}

func TestTemporaryLimit_NothingSetBefore(t *testing.T) {
	g := newTempLimits(t)
	g.put(100, inDays(14))
	if e := g.effective(); e.LimitAfter == nil || *e.LimitAfter != limits.Unlimited || e.LimitAfterUnknown {
		t.Errorf("after the end nothing applies, and that is known: %+v", e)
	}
	g.end()
	g.want(limits.Unlimited, "ended with nothing before")
	if g.listed() {
		t.Error("a limit that replaced nothing is not one to settle")
	}

	// A configured source's limit applies again.
	repo := NewLimitsRepository(&DB{DB: g.db})
	g.svc.SetSources(entitlement.NewControlPlaneSource(repo))
	if err := repo.SetLimit(context.Background(), limits.Limit{TenantID: g.tid, Key: limits.Assets, Value: 50,
		Origin: limits.OriginControlPlane, Reason: "service", SetAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	g.put(100, inDays(14))
	g.want(100, "temporary over a source")
	if e := g.effective(); e.LimitAfter == nil || *e.LimitAfter != 50 {
		t.Errorf("the source's limit follows: %+v", e)
	}
	g.end()
	g.want(50, "ended over a source")
}

func TestTemporaryLimit_PermanentReplacesBoth(t *testing.T) {
	g := newTempLimits(t)
	g.put(5000, nil)
	g.put(10000, inDays(14))
	g.put(7000, nil)
	g.want(7000, "permanent over a temporary one")
	g.put(9000, inDays(14))
	g.end()
	g.want(7000, "the permanent one is the earlier one now")
}

func TestTemporaryLimit_AfterIsChosen(t *testing.T) {
	g := newTempLimits(t)
	after := 6000
	in := entitlement.LimitInput{Key: limits.Assets, Value: 10000, Reason: "pilot", ExpiresAt: inDays(14), After: &after}
	g.put(5000, nil)
	if err := g.svc.PutLimit(context.Background(), g.op, g.tid, in, "", ""); err != nil {
		t.Fatal(err)
	}
	if e := g.effective(); e.LimitAfter == nil || *e.LimitAfter != 6000 {
		t.Errorf("limit after: %+v", e)
	}
	// A second temporary limit without a choice keeps the chosen one.
	g.put(11000, inDays(20))
	g.end()
	g.want(6000, "chosen limit")
	for _, bad := range []entitlement.LimitInput{
		{Key: limits.Assets, Value: 1, Reason: "x", After: &after},
		{Key: limits.Assets, Value: 1, Reason: "x", ExpiresAt: inDays(1), After: func() *int { v := -2; return &v }()},
	} {
		if err := g.svc.PutLimit(context.Background(), g.op, g.tid, bad, "", ""); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

// The statement the version before this one sends.
const upsertLimitBefore = `
	INSERT INTO tenant_limits (tenant_id, limit_key, value, reason, expires_at, set_by, set_at, origin)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	ON CONFLICT (tenant_id, limit_key, origin) DO UPDATE SET
	  value = EXCLUDED.value, reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at,
	  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`

func (g *tempLimits) putBefore(value int, until *time.Time) {
	g.t.Helper()
	if _, err := g.db.ExecContext(g.t.Context(), upsertLimitBefore, g.tid.String(), "assets", value, "earlier version", until, nil, time.Now(), "operator"); err != nil {
		g.t.Fatal(err)
	}
}

func TestTemporaryLimit_EarlierVersionKeepsThePrevious(t *testing.T) {
	g := newTempLimits(t)
	g.put(5000, nil)
	g.putBefore(10000, inDays(14))
	g.want(10000, "earlier version raised it")
	g.putBefore(20000, inDays(30))
	g.end()
	g.want(5000, "raised by the earlier version, ended")
	// It makes one permanent, and this version raises that.
	g.putBefore(8000, nil)
	g.put(9000, inDays(14))
	g.end()
	g.want(8000, "the earlier version's permanent limit")
	// It reads the row with its own columns.
	var value int
	if err := g.db.QueryRowContext(t.Context(), `SELECT value FROM tenant_limits WHERE tenant_id = $1 AND origin = 'operator'`, g.tid.String()).Scan(&value); err != nil || value != 9000 {
		t.Errorf("the earlier version reads %d, %v", value, err)
	}
}

func TestTemporaryLimit_CrossTenant(t *testing.T) {
	a, b := newTempLimits(t), newTempLimits(t)
	a.put(5000, nil)
	b.put(300, nil)
	a.put(10000, inDays(14))
	b.want(300, "another organization's temporary limit")
	a.end()
	a.want(5000, "ended")
	b.remove()
	a.want(5000, "another organization's limit removed")
	b.want(limits.Unlimited, "removed")
	if err := b.svc.DeleteLimit(context.Background(), b.op, b.tid, limits.Assets, "", ""); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("nothing left to remove: %v", err)
	}
}

// Rows as the version before stored them: the migration changes none of them
// and guesses nothing, going back keeps what applies.
func TestTemporaryLimitsMigration_UpDownUp(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "temporary_limits", dir)
	v := testdb.MigrationVersion(t, dir, "temporary_limits_keep_base")
	testdb.Migrate(t, db, dir, v, v, true)

	op, err := admin.NewAdminUser("ops@example.test", "Ops", admin.AdminRoleOpsAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := entitlement.NewService(NewLimitsRepository(&DB{DB: db}), nil, nil)
	mk := func(name string) *tempLimits {
		return &tempLimits{t: t, db: db, svc: svc, op: op, tid: limitsTestTenant(t, db, name)}
	}
	running, ended, permanent := mk("running"), mk("ended"), mk("permanent")
	running.putBefore(10000, inDays(14))
	past := time.Now().Add(-time.Hour)
	ended.putBefore(10000, &past)
	permanent.putBefore(5000, nil)

	testdb.Migrate(t, db, dir, v, v, false)

	running.want(10000, "running, from before")
	ended.want(limits.Unlimited, "ended, from before")
	permanent.want(5000, "permanent, from before")
	if !running.listed() || !ended.listed() || permanent.listed() {
		t.Errorf("to settle: running %v, ended %v, permanent %v", running.listed(), ended.listed(), permanent.listed())
	}
	for name, g := range map[string]*tempLimits{"running": running, "ended": ended} {
		if e := g.effective(); !e.LimitAfterUnknown || e.LimitAfter != nil {
			t.Errorf("%s: what follows is not known: %+v", name, e)
		}
	}
	// A new temporary limit does not make up what was lost.
	running.put(12000, inDays(20))
	if !running.listed() {
		t.Error("still not known")
	}
	// Naming what follows settles one, a permanent limit the other.
	after := 5000
	if err := svc.PutLimit(context.Background(), op, running.tid,
		entitlement.LimitInput{Key: limits.Assets, Value: 12000, Reason: "settled", ExpiresAt: inDays(20), After: &after}, "", ""); err != nil {
		t.Fatal(err)
	}
	ended.put(5000, nil)
	if running.listed() || ended.listed() {
		t.Error("settled limits leave the list")
	}
	running.end()
	running.want(5000, "settled and ended")

	// Going back writes the limit that applies, then forward again.
	testdb.Migrate(t, db, dir, v, v, true)
	var value int
	var until sql.NullTime
	if err := db.QueryRowContext(t.Context(), `SELECT value, expires_at FROM tenant_limits WHERE tenant_id = $1`, running.tid.String()).Scan(&value, &until); err != nil || value != 5000 || until.Valid {
		t.Errorf("after going back: %d until %v, %v", value, until, err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
	running.want(5000, "forward again")
}
