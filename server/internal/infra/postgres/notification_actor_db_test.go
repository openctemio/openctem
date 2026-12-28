package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A notice to everyone leaves out the person who caused it: not in their
// list, not in their unread count, not pushed. Everybody else still gets it,
// and a notice without an actor reaches all. Requires DATABASE_URL.
func TestNotification_ActorIsNotToldAboutOwnAct(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewNotificationRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	actor, other := seedUser(ctx, t, db), seedUser(ctx, t, db)
	for _, u := range []shared.ID{actor, other} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`,
			u.String(), tenant.String()); err != nil {
			t.Fatal(err)
		}
	}
	params := notification.NotificationParams{TenantID: tenant, Audience: notification.AudienceAll,
		NotificationType: notification.TypeFindingNew, Severity: "high", Title: "New high finding: manual"}
	seen := func(u shared.ID) (int, int) {
		t.Helper()
		page, err := repo.List(ctx, tenant, u, notification.ListFilter{}, pagination.New(1, 20))
		if err != nil {
			t.Fatal(err)
		}
		n, err := repo.UnreadCount(ctx, tenant, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Data), n
	}
	check := func(n *notification.Notification, u shared.ID, listed int, pushed bool) {
		t.Helper()
		if l, c := seen(u); l != listed || c != listed {
			t.Errorf("listed %d, unread %d, want %d", l, c, listed)
		}
		to, err := repo.ListRecipients(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(to, u) != pushed {
			t.Errorf("pushed = %v, want %v", !pushed, pushed)
		}
	}

	params.ActorID = &actor
	own := notification.NewNotification(params)
	if err := repo.Create(ctx, own); err != nil {
		t.Fatal(err)
	}
	check(own, actor, 0, false)
	check(own, other, 1, true)

	params.ActorID = nil
	system := notification.NewNotification(params)
	if err := repo.Create(ctx, system); err != nil {
		t.Fatal(err)
	}
	check(system, actor, 1, true)
	check(system, other, 2, true)
}
