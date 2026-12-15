package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// "Mark all as read" under a filter marks what the filter shows and nothing
// else: another severity stays unread, a notification addressed to someone
// else is not touched, and another organization's rows are out of reach.
// Requires DATABASE_URL.
func TestNotification_MarkMatchingAsRead(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewNotificationRepository(db)

	tenant := seedTestTenant(ctx, t, sqlDB)
	otherTenant := seedTestTenant(ctx, t, sqlDB)
	user := seedUser(ctx, t, db)
	other := seedUser(ctx, t, db)

	add := func(tenantID, to shared.ID, severity string) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO notifications (id, tenant_id, audience, audience_id, notification_type, title, severity)
			VALUES ($1, $2, 'user', $3, 'coverage_gap', 'n', $4)`,
			id.String(), tenantID.String(), to.String(), severity); err != nil {
			t.Fatal(err)
		}
		return id
	}
	crit1 := add(tenant, user, "critical")
	crit2 := add(tenant, user, "critical")
	medium := add(tenant, user, "medium")
	othersCrit := add(tenant, other, "critical")
	foreignCrit := add(otherTenant, user, "critical")

	// One of the two is read already: it is not counted again.
	if err := repo.MarkAsRead(ctx, tenant, crit1, user); err != nil {
		t.Fatal(err)
	}

	n, err := repo.MarkMatchingAsRead(ctx, tenant, user, notification.ListFilter{Severity: "critical"})
	if err != nil || n != 1 {
		t.Fatalf("marked %d, %v; want 1 (the one unread critical of this user)", n, err)
	}

	readBy := func(id, reader shared.ID) bool {
		t.Helper()
		var ok bool
		if err := sqlDB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notification_reads WHERE notification_id = $1 AND user_id = $2)`,
			id.String(), reader.String()).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !readBy(crit1, user) || !readBy(crit2, user) {
		t.Error("the critical notifications of the user are not all read")
	}
	if readBy(medium, user) {
		t.Error("a medium notification was marked by a critical filter")
	}
	if readBy(othersCrit, user) {
		t.Error("a notification addressed to another member was marked")
	}
	if readBy(foreignCrit, user) {
		t.Error("a notification of another organization was marked")
	}

	// The watermark did not move: the medium one is still unread in the list.
	if c, err := repo.UnreadCount(ctx, tenant, user, nil); err != nil || c != 1 {
		t.Fatalf("unread after = %d, %v; want 1 (the medium one)", c, err)
	}
	// Running it again marks nothing.
	if n, err := repo.MarkMatchingAsRead(ctx, tenant, user, notification.ListFilter{Severity: "critical"}); err != nil || n != 0 {
		t.Fatalf("second run marked %d, %v; want 0", n, err)
	}
}
