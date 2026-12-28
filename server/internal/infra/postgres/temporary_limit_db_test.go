package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/entitlement"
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
	res, err := g.db.Exec(`UPDATE tenant_limits SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND expires_at IS NOT NULL`, g.tid.String())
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
