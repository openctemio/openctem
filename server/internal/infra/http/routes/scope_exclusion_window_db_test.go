package routes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// noticeRecorder keeps the in-app notices the scope service sends.
type noticeRecorder struct {
	mu  sync.Mutex
	got []notificationdom.NotificationParams
}

func (r *noticeRecorder) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, p)
	return nil
}

// to answers the users who got a notice with this title.
func (r *noticeRecorder) to(title string) map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]bool{}
	for _, p := range r.got {
		if p.Title == title && p.AudienceID != nil {
			out[p.AudienceID.String()] = true
		}
	}
	return out
}

// Under Strict scan approval, a later end on an approved exclusion keeps it
// in effect (it only adds protection): no new review, the change is audited
// with both windows and the approvers are told. A shorter window still needs
// another exclusion approver with a recent sign-in.
func TestScopeExclusionWindow_StrictExtensionStaysInEffect_DB(t *testing.T) {
	notices := &noticeRecorder{}
	var svc *scopeapp.Service
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		sh.SetSettingsStore(ts)
		s.SetEntryPolicy(ts, postgres.NewMemberLifecycleRepository(db), notices)
		s.SetApprovers(postgres.NewScopeActorRepository(db), nil, nil, nil, "")
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		s.SetGovernance(pol)
		svc = s
	})
	org := h.tenant()
	owner := h.member(org, "owner")
	a, b, member := h.member(org, "admin"), h.member(org, "admin"), h.member(org, "member")
	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', '{"mode":"strict"}') WHERE id = $1`, org)
	day := func(n int) string {
		return time.Now().Add(time.Duration(n) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	week, month := day(7), day(30)

	for i, who := range []policyUser{a, member} {
		t.Run(who.role, func(t *testing.T) {
			e := settingsOf(t, h.expect(who, http.MethodPost, "/api/v1/scope/exclusions",
				fmt.Sprintf(`{"exclusion_type":"domain","pattern":"prod%d.window.example.com","reason":"production","expires_at":%q}`, i, week), http.StatusCreated))
			id, _ := e["id"].(string)
			base := "/api/v1/scope/exclusions/" + id
			h.expect(b, http.MethodPost, base+"/approve", "", http.StatusOK)
			if got := settingsOf(t, h.expect(who, http.MethodGet, base, "", http.StatusOK)); got["in_effect"] != true {
				t.Fatalf("after approval: status %v in_effect %v", got["status"], got["in_effect"])
			}

			// The requester extends it: still in effect, no review.
			h.expect(who, http.MethodPut, base, fmt.Sprintf(`{"expires_at":%q}`, month), http.StatusOK)
			got := settingsOf(t, h.expect(who, http.MethodGet, base, "", http.StatusOK))
			if got["in_effect"] != true || got["status"] != "active" {
				t.Fatalf("after extension: status %v in_effect %v, want active and in effect", got["status"], got["in_effect"])
			}
			if !strings.HasPrefix(fmt.Sprint(got["expires_at"]), month[:10]) {
				t.Fatalf("after extension: expires_at %v, want %s", got["expires_at"], month)
			}

			// Audited with the window before and after.
			var updated *auditRow
			for _, r := range h.auditRows(org, "scope_exclusion.updated") {
				if r.resourceID == id {
					r := r
					updated = &r
				}
			}
			if updated == nil {
				t.Fatal("no scope_exclusion.updated audit record for the extension")
			}
			if !strings.HasPrefix(fmt.Sprint(updated.before["expires_at"]), week[:10]) ||
				!strings.HasPrefix(fmt.Sprint(updated.after["expires_at"]), month[:10]) {
				t.Fatalf("audit windows: before %v after %v", updated.before["expires_at"], updated.after["expires_at"])
			}

			// The approvers are told.
			told := notices.to("Scope exclusion extended")
			for _, u := range []policyUser{owner, b} {
				if !told[u.id] {
					t.Fatalf("approver %s was not told about the extension (told %v)", u.role, told)
				}
			}
			if told[member.id] {
				t.Fatal("a member without the approval permission was told")
			}

			// Shortening stays behind the reduction gate: the requester (and a
			// member without the approval permission) is refused.
			h.expect(who, http.MethodPut, base, fmt.Sprintf(`{"expires_at":%q}`, day(2)), http.StatusForbidden)
			if who.id != member.id {
				h.expect(member, http.MethodPut, base, fmt.Sprintf(`{"expires_at":%q}`, day(2)), http.StatusForbidden)
			}
			// Another approver without a recent sign-in is asked to sign in again
			// (the organization asks the sensitive tier).
			svc.SetStepUpGate(middleware.RecentAuthGate{Checker: steppedUpAt(time.Now().Add(-2 * time.Hour)), Policies: sensitiveOnPolicies()})
			if code, _ := h.do(b, http.MethodPut, base, fmt.Sprintf(`{"expires_at":%q}`, day(2))); code < 400 {
				t.Fatalf("shortening without a recent sign-in answered %d", code)
			}
			if got := settingsOf(t, h.expect(who, http.MethodGet, base, "", http.StatusOK)); !strings.HasPrefix(fmt.Sprint(got["expires_at"]), month[:10]) {
				t.Fatalf("a refused shortening changed the window to %v", got["expires_at"])
			}
			// With a recent sign-in another approver may shorten it.
			svc.SetStepUpGate(middleware.RecentAuthGate{Checker: alwaysSteppedUp{}})
			h.expect(b, http.MethodPut, base, fmt.Sprintf(`{"expires_at":%q}`, day(2)), http.StatusOK)
			if got := settingsOf(t, h.expect(who, http.MethodGet, base, "", http.StatusOK)); got["in_effect"] != true {
				t.Fatalf("after an approved shortening: status %v in_effect %v", got["status"], got["in_effect"])
			}
		})
	}
}
