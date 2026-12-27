package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type destInApp struct {
	mu  sync.Mutex
	to  []string
	got []notificationdom.NotificationParams
}

func (d *destInApp) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p.AudienceID != nil {
		d.to = append(d.to, p.AudienceID.String())
	}
	d.got = append(d.got, p)
	return nil
}

// Against the real member tables: a destination notice reaches the active
// owners and administrators of the organization except the person who made
// the change. A plain member, a suspended member, a disabled account and
// another organization's administrator are not told.
func TestIntegrationDestinationNotice_RecipientsRealDB(t *testing.T) {
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	ctx := context.Background()

	tenantID := createTestTenant(t, sqlDB, "destnotice")
	other := createTestTenant(t, sqlDB, "destnoticeother")
	t.Cleanup(func() {
		cleanupTestData(sqlDB, tenantID)
		cleanupTestData(sqlDB, other)
	})

	owner := scimTestOwner(t, sqlDB, tenantID, "owner")
	actor := scimTestOwner(t, sqlDB, tenantID, "admin")
	admin := scimTestOwner(t, sqlDB, tenantID, "admin")
	suspended := scimTestOwner(t, sqlDB, tenantID, "admin")
	disabled := scimTestOwner(t, sqlDB, tenantID, "admin")
	_ = scimTestOwner(t, sqlDB, tenantID, "member")
	_ = scimTestOwner(t, sqlDB, tenantID, "viewer")
	_ = scimTestOwner(t, sqlDB, other, "admin")
	if _, err := sqlDB.ExecContext(t.Context(), `UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, suspended.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(t.Context(), `UPDATE users SET status = 'suspended' WHERE id = $1`, disabled.String()); err != nil {
		t.Fatal(err)
	}

	rec := &destInApp{}
	svc := tenant.NewTenantService(postgres.NewTenantRepository(db), log)
	svc.SetLifecycleRepository(postgres.NewMemberLifecycleRepository(db))
	svc.SetLifecycleNotifier(rec)
	svc.NotifyIntegrationDestination(ctx, tenantID, actor.String(), "changed", "int-1", "Ops alerts", "slack", "hooks.example.com")

	want := map[string]bool{owner.String(): true, admin.String(): true}
	if len(rec.to) != len(want) {
		t.Fatalf("told %v, want exactly the owner and the other administrator", rec.to)
	}
	for _, id := range rec.to {
		if !want[id] {
			t.Errorf("an unexpected person was told: %s", id)
		}
	}
	for _, p := range rec.got {
		if p.TenantID != tenantID {
			t.Errorf("notice carries tenant %s, want %s", p.TenantID, tenantID)
		}
	}
}

// destFixture is an organization with an owner and an administrator, a
// tenant service that delivers through the real notification service and
// store, and queries over the stored notices.
type destFixture struct {
	t        *testing.T
	sqlDB    *sql.DB
	svc      *tenant.TenantService
	tenantID shared.ID
	owner    shared.ID
	admin    shared.ID
}

func newDestDBFixture(t *testing.T, name string) *destFixture {
	t.Helper()
	sqlDB := setupTestDB(t)
	db := &postgres.DB{DB: sqlDB}
	log := logger.NewNop()
	tenantID := createTestTenant(t, sqlDB, name)
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM notification_reads WHERE notification_id IN (SELECT id FROM notifications WHERE tenant_id = $1)`, tenantID.String())
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM notifications WHERE tenant_id = $1`, tenantID.String())
		cleanupTestData(sqlDB, tenantID)
	})
	f := &destFixture{t: t, sqlDB: sqlDB, tenantID: tenantID,
		owner: scimTestOwner(t, sqlDB, tenantID, "owner"), admin: scimTestOwner(t, sqlDB, tenantID, "admin")}
	f.svc = tenant.NewTenantService(postgres.NewTenantRepository(db), log)
	f.svc.SetLifecycleRepository(postgres.NewMemberLifecycleRepository(db))
	f.svc.SetLifecycleNotifier(integrationapp.NewNotificationService(postgres.NewNotificationRepository(db), nil, log))
	return f
}

type storedDestNotice struct {
	id, code, params, body string
	count                  int
}

// notices are the stored destination notices of recipient about actor's changes.
func (f *destFixture) notices(recipient, actor shared.ID) []storedDestNotice {
	f.t.Helper()
	rows, err := f.sqlDB.QueryContext(f.t.Context(), `SELECT id, COALESCE(message_code,''), COALESCE(message_params::text,''), body, coalesced_count
		FROM notifications WHERE tenant_id = $1 AND audience = 'user' AND audience_id = $2
		  AND resource_type = 'integration_destination_change' AND resource_id = $3 ORDER BY created_at`,
		f.tenantID.String(), recipient.String(), actor.String())
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []storedDestNotice
	for rows.Next() {
		var n storedDestNotice
		if err := rows.Scan(&n.id, &n.code, &n.params, &n.body, &n.count); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *destFixture) change(actor shared.ID, id, name, host string) {
	f.svc.NotifyIntegrationDestination(context.Background(), f.tenantID, actor.String(), "changed", id, name, "webhook", host)
}

func (n storedDestNotice) lines(t *testing.T) []map[string]any {
	t.Helper()
	var p struct {
		Lines []map[string]any `json:"lines"`
		More  float64          `json:"more"`
	}
	if err := json.Unmarshal([]byte(n.params), &p); err != nil {
		t.Fatalf("params: %v", err)
	}
	return p.Lines
}

func TestIntegrationDestinationNotice_OneNoticePerPersonInTheWindow(t *testing.T) {
	f := newDestDBFixture(t, "destfold")
	ann, bob := shared.NewID(), shared.NewID()

	f.change(ann, "i1", "Alerts", "a.example.com")
	f.change(ann, "i2", "SIEM", "b.example.com")
	f.change(ann, "i3", "Tickets", "c.example.com")
	for _, r := range []shared.ID{f.owner, f.admin} {
		got := f.notices(r, ann)
		if len(got) != 1 || got[0].count != 3 || len(got[0].lines(t)) != 3 {
			t.Fatalf("three changes by one person: %+v, want one notice with three lines", got)
		}
		for _, w := range []string{"Alerts", "a.example.com", "SIEM", "b.example.com", "Tickets", "c.example.com"} {
			if !strings.Contains(got[0].body, w) {
				t.Errorf("body %q lacks %q", got[0].body, w)
			}
		}
	}

	// The same integration again: one entry, the last host.
	f.change(ann, "i2", "SIEM", "z.example.com")
	got := f.notices(f.owner, ann)
	if len(got) != 1 || len(got[0].lines(t)) != 3 || !strings.Contains(got[0].body, "z.example.com") || strings.Contains(got[0].body, "b.example.com") {
		t.Fatalf("same integration twice: %+v", got)
	}

	// Another person's change is a notice of its own.
	f.change(bob, "i9", "Other", "o.example.com")
	if a, b := f.notices(f.owner, ann), f.notices(f.owner, bob); len(a) != 1 || len(b) != 1 || a[0].id == b[0].id {
		t.Fatalf("second person: %+v %+v, want one notice each", a, b)
	}
}

func TestIntegrationDestinationNotice_ReadOrOldNoticeIsNotExtended(t *testing.T) {
	f := newDestDBFixture(t, "destread")
	ann := shared.NewID()
	f.change(ann, "i1", "Alerts", "a.example.com")
	first := f.notices(f.owner, ann)[0]

	if _, err := f.sqlDB.ExecContext(t.Context(), `INSERT INTO notification_reads (notification_id, user_id) VALUES ($1, $2)`, first.id, f.owner.String()); err != nil {
		t.Fatal(err)
	}
	f.change(ann, "i2", "SIEM", "b.example.com")
	if got := f.notices(f.owner, ann); len(got) != 2 {
		t.Fatalf("after the notice was read: %d notices, want a new one", len(got))
	}
	// The administrator did not read theirs: it grew.
	if got := f.notices(f.admin, ann); len(got) != 1 || len(got[0].lines(t)) != 2 {
		t.Fatalf("unread notice of the other person: %+v", got)
	}

	// Outside the window a new notice starts.
	if _, err := f.sqlDB.ExecContext(t.Context(), `UPDATE notifications SET created_at = NOW() - interval '11 minutes' WHERE tenant_id = $1`, f.tenantID.String()); err != nil {
		t.Fatal(err)
	}
	f.change(ann, "i3", "Tickets", "c.example.com")
	if got := f.notices(f.admin, ann); len(got) != 2 {
		t.Fatalf("outside the window: %d notices, want a new one", len(got))
	}
}

func TestIntegrationDestinationNotice_OtherOrganizationNeverMerged(t *testing.T) {
	a := newDestDBFixture(t, "destorga")
	b := newDestDBFixture(t, "destorgb")
	ann := shared.NewID()
	a.change(ann, "i1", "Alerts", "a.example.com")
	b.change(ann, "i1", "Alerts", "a.example.com")
	b.change(ann, "i2", "SIEM", "b.example.com")
	if got := a.notices(a.owner, ann); len(got) != 1 || got[0].count != 1 {
		t.Fatalf("organization A: %+v, want its single change only", got)
	}
	if got := b.notices(b.owner, ann); len(got) != 1 || got[0].count != 2 {
		t.Fatalf("organization B: %+v, want its two changes", got)
	}
	if got := a.notices(b.owner, ann); len(got) != 0 {
		t.Fatalf("another organization's administrator was told: %+v", got)
	}
}

func TestIntegrationDestinationNotice_ParallelChangesKeepEveryEntry(t *testing.T) {
	f := newDestDBFixture(t, "destpar")
	ann := shared.NewID()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f.change(ann, fmt.Sprintf("i%d", i), fmt.Sprintf("Hook %d", i), fmt.Sprintf("h%d.example.com", i))
		}(i)
	}
	wg.Wait()
	for _, r := range []shared.ID{f.owner, f.admin} {
		got := f.notices(r, ann)
		if len(got) != 1 || got[0].count != 8 || len(got[0].lines(t)) != 8 {
			t.Fatalf("parallel changes: %+v, want one notice with eight entries", got)
		}
	}
}

func TestIntegrationDestinationNotice_TwentyFiveShowTwentyAndHowManyMore(t *testing.T) {
	f := newDestDBFixture(t, "dest25")
	ann := shared.NewID()
	for i := 0; i < 25; i++ {
		f.change(ann, fmt.Sprintf("i%d", i), fmt.Sprintf("Hook %02d", i), "h.example.com")
	}
	got := f.notices(f.owner, ann)
	if len(got) != 1 || len(got[0].lines(t)) != 20 || got[0].code != "integration.destination.digest_more" ||
		!strings.Contains(got[0].params, `"more": 5`) || !strings.Contains(got[0].body, "and 5 more") {
		t.Fatalf("25 changes: %+v, want 20 lines and 5 more", got)
	}
	if len(got[0].params) > notificationdom.MaxMessageParamsBytes {
		t.Fatalf("params are %d bytes, over the limit", len(got[0].params))
	}
}

func TestIntegrationDestinationNotice_NoAddressPartInTheNotice(t *testing.T) {
	f := newDestDBFixture(t, "destsecret")
	ann := shared.NewID()
	f.svc.NotifyIntegrationDestination(context.Background(), f.tenantID, ann.String(), "changed", "i1", "Alerts", "slack",
		"https://hooks.example.com/services/T0/B0/SECRETPART?token=QSECRET")
	f.change(ann, "i2", "SIEM", "hec.example.com:8088")
	got := f.notices(f.owner, ann)
	if len(got) != 1 {
		t.Fatalf("notices: %+v", got)
	}
	for _, bad := range []string{"SECRETPART", "QSECRET", "token=", "/services", "https://"} {
		if strings.Contains(got[0].params, bad) || strings.Contains(got[0].body, bad) {
			t.Errorf("%q reached the stored notice: %s | %s", bad, got[0].params, got[0].body)
		}
	}
}
