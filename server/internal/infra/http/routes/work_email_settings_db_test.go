package routes

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/workmail"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// R10, scenarios 9 and 10: an organization from before the upgrade starts off
// with a notice for its administrators; only an administrator with
// settings:write changes it; the other organization never moves; audited.
func TestWorkEmailSettings_DB(t *testing.T) {
	h := newDSHarness(t)
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	other := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other.String(), "we-"+other.String())
	h.exec(`DELETE FROM work_email_settings WHERE tenant_id IN ($1, $2)`, h.tenant.String(), other.String())

	type who struct {
		user  shared.ID
		admin bool
		perms []string
	}
	caller := who{}
	auth := Middleware(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, caller.user.String())
			ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant.String())
			ctx = context.WithValue(ctx, middleware.IsAdminKey, caller.admin)
			ctx = context.WithValue(ctx, middleware.PermissionsKey, caller.perms)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	svc := workmail.NewService(postgres.NewWorkMailRepository(db), nil, nil, log)
	sh := handler.NewWorkEmailSettingsHandler(svc, log)
	sh.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	router := infrahttp.NewChiRouter()
	registerWorkEmailSettingsRoutes(router, sh, auth, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	do := func(method, body string) (int, string) {
		req, _ := http.NewRequestWithContext(context.Background(), method, srv.URL+"/api/v1/organization/settings/work-email/", strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	rows := func(org shared.ID) (n int) {
		if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM work_email_settings WHERE tenant_id = $1 AND enabled_at IS NOT NULL`, org.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// What the bootstrap tells who may decide follows the setting.
	due := func(org shared.ID, want bool) {
		t.Helper()
		if got, err := svc.NoticeDue(context.Background(), org); err != nil || got != want {
			t.Errorf("notice due %v (%v), want %v", got, err, want)
		}
	}
	due(h.tenant, true)
	caller = who{h.memberA, false, []string{"settings:read", "settings:write"}}
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if code, body := do(m, `{"enabled":true}`); code != http.StatusForbidden || rows(h.tenant) != 0 {
			t.Errorf("a member: %s %d %s", m, code, body)
		}
	}
	caller = who{h.owner, true, []string{"settings:read", "settings:write"}}
	if code, body := do(http.MethodGet, ""); code != http.StatusOK || !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"notice":true`) {
		t.Fatalf("before the upgrade: %d %s", code, body)
	}
	if code, body := do(http.MethodPut, `{"enabled":true,"tenant_id":"`+other.String()+`"}`); code != http.StatusBadRequest {
		t.Errorf("an unknown field: %d %s", code, body)
	}
	if code, body := do(http.MethodPut, `{"dismiss_notice":true}`); code != http.StatusOK || !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"notice":false`) {
		t.Errorf("dismissed: %d %s", code, body)
	}
	due(h.tenant, false)
	due(other, true)
	if code, body := do(http.MethodPut, `{"enabled":true}`); code != http.StatusOK || !strings.Contains(body, `"enabled":true`) || !strings.Contains(body, `"since"`) {
		t.Errorf("turned on: %d %s", code, body)
	}
	var first, again string
	at := `SELECT enabled_at::text FROM work_email_settings WHERE tenant_id = $1`
	_ = h.db.QueryRowContext(context.Background(), at, h.tenant.String()).Scan(&first)
	if code, _ := do(http.MethodPut, `{"enabled":true}`); code != http.StatusOK {
		t.Error("turning on twice failed")
	}
	_ = h.db.QueryRowContext(context.Background(), at, h.tenant.String()).Scan(&again)
	if first == "" || first != again {
		t.Errorf("turning on twice moved the start from %s to %s", first, again)
	}
	if rows(other) != 0 {
		t.Error("the other organization was turned on")
	}
	if code, body := do(http.MethodPut, `{"enabled":false}`); code != http.StatusOK || !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"notice":false`) {
		t.Errorf("turned off: %d %s", code, body)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'tenant.work_email_updated' AND actor_id = $2`,
		h.tenant.String(), h.owner.String()).Scan(&n); err != nil || n != 2 {
		t.Errorf("audit entries %d (%v), want one for on and one for off", n, err)
	}
}

// R9: each person has their own switch, on by default, and it does not touch
// their other preferences.
func TestWorkEmailPreference_DB(t *testing.T) {
	h := newDSHarness(t)
	svc := integration.NewNotificationService(postgres.NewNotificationRepository(&postgres.DB{DB: h.db}), nil, logger.NewNop())
	ctx := context.Background()
	p, err := svc.GetPreferences(ctx, h.tenant, h.memberA)
	if err != nil || !p.WorkEmail() {
		t.Fatalf("default: %v (%v), want on", p, err)
	}
	off, sev := false, "high"
	if _, err := svc.UpdatePreferences(ctx, h.tenant, h.memberA, integration.UpdatePreferencesInput{WorkEmail: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdatePreferences(ctx, h.tenant, h.memberA, integration.UpdatePreferencesInput{MinSeverity: &sev}); err != nil {
		t.Fatal(err)
	}
	p, err = svc.GetPreferences(ctx, h.tenant, h.memberA)
	if err != nil || p.WorkEmail() || p.MinSeverity() != "high" || !p.InAppEnabled() {
		t.Errorf("after two changes: work e-mail %v, minimum %q, bell %v (%v)", p.WorkEmail(), p.MinSeverity(), p.InAppEnabled(), err)
	}
	if other, _ := svc.GetPreferences(ctx, h.tenant, h.owner); !other.WorkEmail() {
		t.Error("someone else's switch moved")
	}
}

// R14: the bell shows the assignee a notice about their finding although they
// do not hold its asset; nobody else outside the asset sees it.
func TestBell_AssigneeWithoutTheAsset_DB(t *testing.T) {
	h := newDSHarness(t)
	repo := postgres.NewNotificationRepository(&postgres.DB{DB: h.db})
	svc := integration.NewNotificationService(repo, nil, logger.NewNop())
	svc.SetDataScope(h.enforcer)
	ctx := context.Background()
	h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, h.findingB.String(), h.memberFree.String())
	fid := h.findingB
	for _, u := range []shared.ID{h.memberFree, h.memberStrict} {
		uid := u
		// The assignee also sees what everyone was told about the finding.
		before, err := svc.GetUnreadCount(ctx, h.tenant, u)
		if err != nil {
			t.Fatal(err)
		}
		n := notificationdom.NewNotification(notificationdom.NotificationParams{TenantID: h.tenant, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeFindingAssigned, Title: "t", ResourceType: "finding", ResourceID: &fid})
		if err := repo.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		pushed, err := repo.ListRecipients(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		unread, err := svc.GetUnreadCount(ctx, h.tenant, u)
		if err != nil {
			t.Fatal(err)
		}
		if want := u == h.memberFree; (len(pushed) == 1) != want || (unread-before == 1) != want {
			t.Errorf("assignee %v: pushed to %d, unread %d", want, len(pushed), unread-before)
		}
	}
}

// R14: a pentest finding opens only for members of its campaign, also when it
// is assigned to someone else. Its notice names the finding, so the bell and
// the push follow the same rule.
func TestBell_PentestAssigneeOutsideTheCampaign_DB(t *testing.T) {
	h := newDSHarness(t)
	repo := postgres.NewNotificationRepository(&postgres.DB{DB: h.db})
	svc := integration.NewNotificationService(repo, nil, logger.NewNop())
	svc.SetDataScope(h.enforcer)
	ctx := context.Background()
	camp, fid, uid := shared.NewID(), h.findingB, h.memberFree
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'bell')`, camp.String(), h.tenant.String())
	h.exec(`UPDATE findings SET assigned_to = $2, source = 'pentest', pentest_campaign_id = $3 WHERE id = $1`, fid.String(), uid.String(), camp.String())
	for _, member := range []bool{false, true} {
		if member {
			h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, h.tenant.String(), camp.String(), uid.String())
		}
		n := notificationdom.NewNotification(notificationdom.NotificationParams{TenantID: h.tenant, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeFindingAssigned, Title: "SECRET title", ResourceType: "finding", ResourceID: &fid})
		if err := repo.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
		pushed, err := repo.ListRecipients(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		unread, err := svc.GetUnreadCount(ctx, h.tenant, uid)
		if err != nil {
			t.Fatal(err)
		}
		if (len(pushed) > 0) != member || (unread > 0) != member {
			t.Errorf("member of the campaign %v: pushed to %d, %d unread", member, len(pushed), unread)
		}
	}
}
