package unit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// cancelDeletionStore answers for one organization with one owner.
type cancelDeletionStore struct {
	orgdeletion.Store
	owner shared.ID
	calls int
}

func (s *cancelDeletionStore) IsActiveOwner(_ context.Context, _, userID shared.ID) (bool, error) {
	return userID == s.owner, nil
}

func (s *cancelDeletionStore) OrganizationName(context.Context, shared.ID) (string, error) {
	return "Acme", nil
}

func (s *cancelDeletionStore) Cancel(context.Context, shared.ID, time.Time) (tenant.CancelOutcome, error) {
	s.calls++
	return tenant.Canceled, nil
}

// Stopping an organization's deletion asks for the same sign-in as opening
// that organization, and tells a stranger nothing about it.
func TestCancelOrganizationDeletion_AppliesTheEntryRules(t *testing.T) {
	h := newMFAHarness(t)
	tn := newPolicyTenant(t, h.tenants, "cancel-entry", false)
	setMFA := func(on bool) {
		st := tn.TypedSettings()
		st.Security.MFARequired, st.Security.MFARequiredForAdmins = on, false
		_ = tn.UpdateSettings(st)
	}
	setMFA(false)
	owner := h.seedUser(t, "owner@example.com")
	h.seedUser(t, "stranger@example.com")
	ms, _ := tenant.NewMembership(owner, tn.ID(), tenant.RoleOwner, nil)
	h.tenants.memberships = append(h.tenants.memberships, ms)

	store := &cancelDeletionStore{owner: owner}
	hd := handler.NewLocalAuthHandler(h.svc, nil, nil, config.AuthConfig{}, logger.NewNop())
	hd.SetOrganizationDeletion(orgdeletion.NewService(store, nil, nil, nil, nil, logger.NewNop()))
	tokens := map[string]string{}
	for _, email := range []string{"owner@example.com", "stranger@example.com"} {
		tokens[email] = h.login(t, email).RefreshToken
	}
	cancel := func(email string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"tenant_id": tn.ID().String(), "refresh_token": tokens[email]})
		rec := httptest.NewRecorder()
		hd.CancelOrganizationDeletion(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost,
			"/api/v1/auth/organization-deletion/cancel", strings.NewReader(string(body))))
		return rec.Code, rec.Body.String()
	}

	if code, body := cancel("owner@example.com"); code != http.StatusOK || store.calls != 1 {
		t.Fatalf("owner, no rule: %d %s, calls %d", code, body, store.calls)
	}
	setMFA(true)
	if code, body := cancel("owner@example.com"); code != http.StatusForbidden ||
		!strings.Contains(body, "MFA_ENROLLMENT_REQUIRED") || store.calls != 1 {
		t.Errorf("owner without the second factor: %d %s, calls %d", code, body, store.calls)
	}
	if code, body := cancel("stranger@example.com"); code != http.StatusForbidden || !strings.Contains(body, "Only an owner") {
		t.Errorf("stranger: %d %s, want the same answer as for any other organization", code, body)
	}
}
