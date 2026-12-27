package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

type staticMembershipReader struct{ m *tenantdom.Membership }

func (r staticMembershipReader) GetMembership(context.Context, shared.ID, shared.ID) (*tenantdom.Membership, error) {
	if r.m == nil {
		return nil, shared.ErrNotFound
	}
	return r.m, nil
}

func membershipWithStatus(userID, tenantID shared.ID, status tenantdom.MemberStatus) *tenantdom.Membership {
	return tenantdom.ReconstituteMembershipWithStatus(shared.NewID(), userID, tenantID, tenantdom.RoleAdmin, nil,
		time.Now(), status, nil, nil)
}

// Both membership gates (URL tenant and token tenant) admit an ACTIVE
// membership only. A suspended (disabled) or offboarded member, and a status
// added later, is refused: the gate is a positive check (member lifecycle).
func TestMembershipGates_AdmitActiveOnly(t *testing.T) {
	u, err := userdom.New("gate@example.com", "Gate")
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	tenantID := shared.NewID()
	cases := []struct {
		status tenantdom.MemberStatus
		want   int
		// wantURL is the URL-tenant chain's answer when it differs: an
		// offboarded member is no longer in the organization, so they get
		// the 404 of an unknown organization.
		wantURL int
	}{
		{tenantdom.MemberStatusActive, http.StatusOK, 0},
		{tenantdom.MemberStatusSuspended, http.StatusForbidden, 0},
		{tenantdom.MemberStatusOffboarded, http.StatusForbidden, http.StatusNotFound},
		{tenantdom.MemberStatus("future_status"), http.StatusForbidden, 0},
	}
	for _, c := range cases {
		reader := staticMembershipReader{m: membershipWithStatus(u.ID(), tenantID, c.status)}
		ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

		// URL-tenant chain.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/x/members", nil)
		ctx := context.WithValue(req.Context(), LocalUserKey, u)
		ctx = context.WithValue(ctx, TeamIDKey, tenantID)
		rec := httptest.NewRecorder()
		RequireMembership(reader)(ok).ServeHTTP(rec, req.WithContext(ctx))
		wantURL := c.want
		if c.wantURL != 0 {
			wantURL = c.wantURL
		}
		if rec.Code != wantURL {
			t.Errorf("RequireMembership(%s) = %d, want %d", c.status, rec.Code, wantURL)
		}

		// Token-tenant chain (/me, notifications, websocket upgrade).
		req = httptest.NewRequest(http.MethodGet, "/api/v1/ws", nil)
		ctx = context.WithValue(req.Context(), LocalUserKey, u)
		ctx = context.WithValue(ctx, TenantIDKey, tenantID.String())
		rec = httptest.NewRecorder()
		RequireActiveMembershipFromJWT(reader)(ok).ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code != c.want {
			t.Errorf("RequireActiveMembershipFromJWT(%s) = %d, want %d", c.status, rec.Code, c.want)
		}
		// Its own code: the console offers the other organizations on it.
		if denied := strings.Contains(rec.Body.String(), tenantdom.CodeOrganizationAccessDenied); denied != (c.want == http.StatusForbidden) {
			t.Errorf("RequireActiveMembershipFromJWT(%s) body = %s", c.status, rec.Body.String())
		}
	}
}

// An organization named in the URL that the caller is not in answers exactly
// like one that does not exist (TenantContext writes the same tenantNotFound),
// so a signed-in account cannot tell which organization slugs or ids exist.
func TestRequireMembership_NonMemberLooksLikeUnknownOrganization(t *testing.T) {
	u, err := userdom.New("outsider@example.com", "Outsider")
	if err != nil {
		t.Fatalf("user: %v", err)
	}
	tenantID := shared.NewID()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a non-member must not reach the handler")
	})
	serve := func(reader MembershipReader) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/tenants/acme/settings/modules", nil)
		ctx := context.WithValue(req.Context(), LocalUserKey, u)
		ctx = context.WithValue(ctx, TeamIDKey, tenantID)
		rec := httptest.NewRecorder()
		RequireMembership(reader)(ok).ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}
	unknown := httptest.NewRecorder()
	tenantNotFound().WriteJSON(unknown)

	for name, reader := range map[string]MembershipReader{
		"never a member":  staticMembershipReader{},
		"left or removed": staticMembershipReader{m: membershipWithStatus(u.ID(), tenantID, tenantdom.MemberStatusOffboarded)},
	} {
		rec := serve(reader)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", name, rec.Code)
		}
		if rec.Body.String() != unknown.Body.String() {
			t.Errorf("%s: body %q differs from the unknown-organization body %q", name, rec.Body.String(), unknown.Body.String())
		}
	}
}
