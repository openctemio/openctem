package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/assetdiscovery"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// noticeWorld is a tenant with an administrator, a program member (also an
// administrator), a member whose data scope is narrow, and the in-app
// notification service.
type noticeWorld struct {
	t      *testing.T
	db     *postgres.DB
	tenant shared.ID
	admin  shared.ID
	member shared.ID
	narrow shared.ID
	inApp  *integration.NotificationService
	caller datascope.Caller
}

func newNoticeWorld(t *testing.T) *noticeWorld {
	t.Helper()
	db := openConsoleDB(t)
	w := &noticeWorld{t: t, db: db, tenant: shared.NewID()}
	w.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'notice', $2)`, w.tenant.String(), "notice-"+w.tenant.String())
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, w.tenant.String())
	})
	user := func(role string) shared.ID {
		id := createUser(t, db, shared.NewID().String()+"@notice.test")
		w.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id.String(), w.tenant.String(), role)
		return id
	}
	w.admin, w.member, w.narrow = user("admin"), user("admin"), user("member")

	enforcer := datascope.New(postgres.NewDataScopeRepository(db),
		func(context.Context) datascope.Caller { return w.caller }, logger.NewNop())
	w.inApp = integration.NewNotificationService(postgres.NewNotificationRepository(db), nil, logger.NewNop())
	w.inApp.SetDataScope(enforcer)
	return w
}

func (w *noticeWorld) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.ExecContext(context.Background(), q, args...); err != nil {
		w.t.Fatalf("exec %q: %v", q, err)
	}
}

// host stores an internet-facing host and returns its entity.
func (w *noticeWorld) host(name string) *asset.Asset {
	w.t.Helper()
	a, err := asset.NewAssetWithTenant(w.tenant, name, asset.AssetTypeHost, asset.CriticalityMedium)
	if err != nil {
		w.t.Fatal(err)
	}
	a.SetExposure(asset.ExposurePublic)
	w.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure) VALUES ($1, $2, $3, 'host', 'public')`,
		a.ID().String(), w.tenant.String(), name)
	return a
}

// privateTo links the asset to a new private program of which user is a
// member, so it is hidden from everyone else but owners.
func (w *noticeWorld) privateTo(a *asset.Asset, user shared.ID) {
	w.t.Helper()
	program := shared.NewID().String()
	group := shared.NewID().String()
	w.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'g', $3)`, group, w.tenant.String(), group)
	w.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, group, user.String())
	w.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility, group_id) VALUES ($1, $2, $3, repeat('a', 64), 'private', $4)`,
		program, w.tenant.String(), "p-"+program, group)
	w.exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, a.ID().String())
	w.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		w.tenant.String(), a.ID().String(), program)
}

// announce runs the notifier: one host announced first (the old notifier sends
// it at once and buffers what follows), then assets together in one window.
func (w *noticeWorld) announce(assets ...*asset.Asset) {
	w.t.Helper()
	n := assetdiscovery.NewNotifier(postgres.NewAssetNoticeQueueRepository(w.db), nil, w.inApp, time.Hour, logger.NewNop())
	n.SetSettle(0)
	n.AssetsDiscovered(context.Background(), w.tenant, []*asset.Asset{w.host("first-host-" + shared.NewID().String() + ".example.test")})
	n.AssetsDiscovered(context.Background(), w.tenant, assets)
	n.Flush(context.Background())
}

// inbox is everything user reads in their notifications, and the unread count.
func (w *noticeWorld) inbox(user shared.ID, isAdmin bool) (string, int) {
	w.t.Helper()
	w.caller = datascope.Caller{UserID: user.String(), IsAdmin: isAdmin}
	ctx := context.Background()
	page, err := w.inApp.ListNotifications(ctx, w.tenant, user, notification.ListFilter{}, pagination.New(1, 50))
	if err != nil {
		w.t.Fatalf("list: %v", err)
	}
	var b strings.Builder
	for _, n := range page.Data {
		b.WriteString(n.Title() + " | " + n.Body() + " | " + n.URL())
		if m := n.Message(); m != nil {
			b.WriteString(" | " + m.Code)
			for _, v := range m.Params {
				if s, ok := v.(string); ok {
					b.WriteString(" " + s)
				}
			}
		}
		b.WriteString("\n")
	}
	count, err := w.inApp.GetUnreadCount(ctx, w.tenant, user)
	if err != nil {
		w.t.Fatalf("unread count: %v", err)
	}
	return b.String(), count
}

// The notice follows what each reader may see.
func TestNewAssetNotice_EachReaderSeesOnlyTheirAssets(t *testing.T) {
	w := newNoticeWorld(t)
	hidden := w.host("restricted-host.example.test")
	w.privateTo(hidden, w.member)
	open := w.host("open-host.example.test")
	w.exec(`INSERT INTO user_accessible_assets (tenant_id, user_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'primary')`,
		w.tenant.String(), w.narrow.String(), open.ID().String())
	w.announce(hidden, open)

	outside, _ := w.inbox(w.admin, true)
	if strings.Contains(outside, hidden.Name()) || strings.Contains(outside, hidden.ID().String()) {
		t.Errorf("a reader reads an asset they may not see:\n%s", outside)
	}
	if !strings.Contains(outside, open.Name()) {
		t.Errorf("an administrator does not read the other asset:\n%s", outside)
	}

	inside, _ := w.inbox(w.member, true)
	if !strings.Contains(inside, hidden.Name()) || !strings.Contains(inside, open.Name()) {
		t.Errorf("a reader who may see both does not read both:\n%s", inside)
	}

	mine, unread := w.inbox(w.narrow, false)
	if !strings.Contains(mine, open.Name()) || unread != 1 {
		t.Errorf("a member is not told about their own new host (unread %d):\n%s", unread, mine)
	}
	if strings.Contains(mine, hidden.Name()) {
		t.Errorf("a member reads an asset outside their scope:\n%s", mine)
	}
}

// A notice stored before the assets were kept with it cannot be checked per
// asset: only a reader with no data scope still reads it.
func TestNewAssetNotice_StoredWithoutAssetsIsHiddenFromScopedReaders(t *testing.T) {
	w := newNoticeWorld(t)
	hidden := w.host("restricted-host.example.test")
	w.privateTo(hidden, w.member)
	w.exec(`INSERT INTO notifications (id, tenant_id, audience, notification_type, title, body, severity, resource_type, url)
		VALUES ($1, $2, 'all', 'asset_discovered', '2 new internet-facing assets discovered', $3, 'medium', 'asset', '/assets')`,
		shared.NewID().String(), w.tenant.String(), "including: "+hidden.Name())

	outside, unread := w.inbox(w.admin, true)
	if strings.Contains(outside, hidden.Name()) || unread != 0 {
		t.Errorf("a stored notice names an asset the reader may not see (unread %d):\n%s", unread, outside)
	}
}
