package controller

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type overdueWorld struct {
	t   *testing.T
	db  *sql.DB
	c   *SLAEscalationController
	org shared.ID
	// other is a second organization with nothing overdue.
	other, otherUser shared.ID
	admins           []shared.ID
}

// noRights denies findings:read to the people listed.
type noRights []string

func (n noRights) HasPermission(_ context.Context, _, userID, _ string) (bool, error) {
	return !slices.Contains(n, userID), nil
}

func newOverdueWorld(t *testing.T) *overdueWorld {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping overdue notice DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	w := &overdueWorld{t: t, db: db, org: shared.NewID(), other: shared.NewID()}
	for _, id := range []shared.ID{w.org, w.other} {
		w.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example Org', $2)`, id.String(), "od-"+id.String())
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM findings WHERE tenant_id IN ($1, $2)`, `DELETE FROM assets WHERE tenant_id IN ($1, $2)`,
			`DELETE FROM tenants WHERE id IN ($1, $2)`,
		} {
			_, _ = db.ExecContext(context.Background(), q, w.org.String(), w.other.String())
		}
	})
	w.otherUser = w.member(w.other)
	return w
}

// wire builds the controller as the server does, with the real inbox and data
// scope and no notification channel anywhere.
func (w *overdueWorld) wire(rights OverdueRights) {
	pg := &postgres.DB{DB: w.db}
	scope := datascope.New(postgres.NewDataScopeRepository(pg),
		func(context.Context) datascope.Caller { return datascope.Caller{} }, logger.NewNop())
	scope.SetAdminLookup(func(_ context.Context, _, userID shared.ID) (bool, error) {
		return slices.Contains(w.admins, userID), nil
	})
	inbox := integration.NewNotificationService(postgres.NewNotificationRepository(pg), nil, logger.NewNop())
	w.c = NewSLAEscalationController(w.db, logger.NewNop())
	w.c.SetOverdueNotices(inbox, scope, rights)
}

func (w *overdueWorld) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.ExecContext(context.Background(), q, args...); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
}

func (w *overdueWorld) member(org shared.ID) shared.ID {
	id := shared.NewID()
	w.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'n')`, id.String(), id.String()+"@example.com")
	w.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, id.String(), org.String())
	return id
}

func (w *overdueWorld) asset() shared.ID {
	id := shared.NewID()
	w.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, id.String(), w.org.String(), "od-"+id.String())
	return id
}

func (w *overdueWorld) overdue(asset shared.ID) shared.ID {
	id := shared.NewID()
	w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, title, message, severity, fingerprint, status, sla_deadline, sla_status)
		VALUES ($1, $2, $3, 'sca', 'test', 'Secret title', 'msg', 'high', $4, 'new', $5, 'on_track')`,
		id.String(), w.org.String(), asset.String(), "fp-"+id.String(), time.Now().Add(-2*time.Hour))
	return id
}

func (w *overdueWorld) pass() {
	w.t.Helper()
	if _, err := w.c.Reconcile(context.Background()); err != nil {
		w.t.Fatalf("reconcile: %v", err)
	}
}

// aDayLater ages what was told, as if a day went by.
func (w *overdueWorld) aDayLater() {
	w.exec(`UPDATE sla_overdue_notices SET told_at = told_at - INTERVAL '25 hours' WHERE tenant_id = $1`, w.org.String())
}

// told is the notices one person has in one organization, oldest first.
func (w *overdueWorld) told(org, user shared.ID) []string {
	w.t.Helper()
	rows, err := w.db.QueryContext(context.Background(), `SELECT title || '. ' || body FROM notifications
		WHERE tenant_id = $1 AND audience = 'user' AND audience_id = $2 AND notification_type = 'sla_breach'
		ORDER BY created_at`, org.String(), user.String())
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *overdueWorld) untouched() {
	w.t.Helper()
	var n int
	if err := w.db.QueryRowContext(context.Background(), `SELECT (SELECT COUNT(*) FROM notifications WHERE tenant_id = $1)
		+ (SELECT COUNT(*) FROM sla_overdue_notices WHERE tenant_id = $1)`, w.other.String()).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	if n != 0 {
		w.t.Errorf("the other organization has %d rows, want none", n)
	}
}

func wantTold(t *testing.T, who string, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %d notices %q, want %d", who, len(got), got, len(want))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("%s: notice %d is %q, want it to start %q", who, i, got[i], want[i])
		}
	}
}

// With no notification channel a breach still reaches the inbox: one grouped
// notice, no more than one a day, and one when nothing is overdue any more.
func TestSLABreachInAppWithoutChannel_DB(t *testing.T) {
	w := newOverdueWorld(t)
	admin := w.member(w.org)
	w.admins = []shared.ID{admin}
	w.wire(noRights{})
	asset := w.asset()
	w.overdue(asset)
	w.overdue(asset)

	w.pass()
	w.pass()
	wantTold(t, "the first day", w.told(w.org, admin), "2 findings are overdue.")

	w.overdue(asset)
	w.pass()
	wantTold(t, "more within the day", w.told(w.org, admin), "2 findings are overdue.")

	w.aDayLater()
	w.pass()
	w.pass()
	wantTold(t, "the next day", w.told(w.org, admin), "2 findings are overdue.",
		"3 findings are overdue. Newly overdue since the last notice: 1.")

	w.aDayLater()
	w.pass()
	if got := w.told(w.org, admin); len(got) != 2 {
		t.Fatalf("nothing new: got %q", got)
	}

	w.exec(`UPDATE findings SET status = 'resolved' WHERE tenant_id = $1`, w.org.String())
	w.aDayLater()
	w.pass()
	w.pass()
	got := w.told(w.org, admin)
	if len(got) != 3 || !strings.HasPrefix(got[2], "No overdue findings left.") {
		t.Fatalf("when it ends: got %q", got)
	}
	w.untouched()
}

// Each person hears only about findings they may see, and without titles.
func TestSLABreachInAppRespectsDataScope_DB(t *testing.T) {
	w := newOverdueWorld(t)
	admin, scoped, none, denied, assignee := w.member(w.org), w.member(w.org), w.member(w.org), w.member(w.org), w.member(w.org)
	// The restricted member of this organization also belongs to the other.
	w.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, scoped.String(), w.other.String())
	w.admins = []shared.ID{admin}
	w.wire(noRights{denied.String()})
	theirs, hidden := w.asset(), w.asset()
	for _, u := range []shared.ID{scoped, denied} {
		w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'primary')`,
			u.String(), w.org.String(), theirs.String())
	}
	w.overdue(theirs)
	w.overdue(hidden)
	assigned := w.overdue(hidden)
	w.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, assigned.String(), assignee.String())

	w.pass()

	wantTold(t, "administrator", w.told(w.org, admin), "3 findings are overdue.")
	wantTold(t, "scoped member", w.told(w.org, scoped), "1 finding is overdue.")
	wantTold(t, "assignee", w.told(w.org, assignee), "1 finding is overdue.")
	wantTold(t, "member with no asset", w.told(w.org, none))
	wantTold(t, "member without findings:read", w.told(w.org, denied))
	for _, s := range append(w.told(w.org, scoped), w.told(w.org, admin)...) {
		if strings.Contains(s, "Secret title") {
			t.Errorf("a finding title is in the notice: %q", s)
		}
	}
	wantTold(t, "the same person in the other organization", w.told(w.other, scoped))
	wantTold(t, "the other organization", w.told(w.other, w.otherUser))

	// A breach outside what the scoped member sees is looked at once: they are
	// told nothing and it is not counted for them again. One of theirs is.
	w.overdue(hidden)
	w.aDayLater()
	w.pass()
	wantTold(t, "scoped member, another's breach", w.told(w.org, scoped), "1 finding is overdue.")
	var seen bool
	if err := w.db.QueryRowContext(context.Background(), `SELECT n.newest_breach_at = (SELECT MAX(sla_breach_notified_at) FROM findings WHERE tenant_id = $1)
		FROM sla_overdue_notices n WHERE n.tenant_id = $1 AND n.user_id = $2`, w.org.String(), scoped.String()).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Error("the breach outside their scope is counted again at the next pass")
	}
	w.overdue(theirs)
	w.aDayLater()
	w.pass()
	wantTold(t, "scoped member, their own breach", w.told(w.org, scoped), "1 finding is overdue.",
		"2 findings are overdue. Newly overdue since the last notice: 1.")
	w.untouched()
}

// A finding of an out-of-scope asset is neither counted nor told, and one that
// leaves scope counts as no longer overdue.
func TestSLABreachInAppLeavesOutOfScopeOut_DB(t *testing.T) {
	w := newOverdueWorld(t)
	admin := w.member(w.org)
	w.admins = []shared.ID{admin}
	w.wire(noRights{})
	asset := w.asset()
	kept, left := w.overdue(asset), w.overdue(asset)
	w.exec(`UPDATE findings SET asset_out_of_scope = TRUE WHERE id = $1`, left.String())

	w.pass()
	wantTold(t, "one of two in scope", w.told(w.org, admin), "1 finding is overdue.")

	w.exec(`UPDATE findings SET asset_out_of_scope = TRUE WHERE id = $1`, kept.String())
	w.aDayLater()
	w.pass()
	wantTold(t, "none left in scope", w.told(w.org, admin), "1 finding is overdue.", "No overdue findings left.")
	w.untouched()
}
