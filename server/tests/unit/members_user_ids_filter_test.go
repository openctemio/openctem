package unit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// user_ids must narrow the members list with or without include=user: the
// plain path used to ignore it and return the whole page.
func TestListMembers_UserIDsFilterAppliesOnBothPaths(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	for _, query := range []string{"", "&include=user"} {
		repo := newMockTenantRepo()
		_, tid := createTenantWithSettings(repo)
		repo.memberSearchResult = &tenant.MemberSearchResult{}
		h := newTenantHandlerForScoring(repo)

		req := withTeamContext(httptest.NewRequest(http.MethodGet,
			"/api/v1/tenants/current/members?user_ids="+a.String()+","+b.String()+query, nil), tid)
		w := httptest.NewRecorder()
		h.ListMembers(w, req)

		assert.Equal(t, http.StatusOK, w.Code, query)
		got := repo.lastMemberFilters.UserIDs
		assert.Len(t, got, 2, "user_ids ignored for query %q", query)
	}
}

// account narrows the list to people or to service accounts on both paths;
// any other value is refused, never ignored (an ignored filter would list
// service accounts as people again).
func TestListMembers_AccountFilter(t *testing.T) {
	for _, query := range []string{"", "&include=user"} {
		for _, account := range []string{tenant.MemberAccountPerson, tenant.MemberAccountService} {
			repo := newMockTenantRepo()
			_, tid := createTenantWithSettings(repo)
			repo.memberSearchResult = &tenant.MemberSearchResult{}
			h := newTenantHandlerForScoring(repo)

			req := withTeamContext(httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				"/api/v1/tenants/current/members?account="+account+query, nil), tid)
			w := httptest.NewRecorder()
			h.ListMembers(w, req)

			assert.Equal(t, http.StatusOK, w.Code, query)
			assert.Equal(t, account, repo.lastMemberFilters.Account, query)
		}

		repo := newMockTenantRepo()
		_, tid := createTenantWithSettings(repo)
		repo.memberSearchResult = &tenant.MemberSearchResult{}
		h := newTenantHandlerForScoring(repo)
		req := withTeamContext(httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"/api/v1/tenants/current/members?account=robot"+query, nil), tid)
		w := httptest.NewRecorder()
		h.ListMembers(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code, query)
	}
}

// Who has no second factor is a list of easy targets: owners and
// administrators only. Everybody else is refused, never given an unfiltered
// list, and so is a value nobody knows.
func TestListMembers_TwoFactorFilter(t *testing.T) {
	for _, include := range []string{"", "&include=user"} {
		for _, tc := range []struct {
			role  tenant.Role
			query string
			want  int
		}{
			{tenant.RoleOwner, "two_factor=to_do&rule=admins", http.StatusOK},
			{tenant.RoleAdmin, "two_factor=to_do", http.StatusOK},
			{tenant.RoleMember, "two_factor=to_do", http.StatusForbidden},
			{tenant.RoleViewer, "two_factor=to_do&rule=everyone", http.StatusForbidden},
			{tenant.RoleOwner, "two_factor=done", http.StatusBadRequest},
			{tenant.RoleOwner, "two_factor=to_do&rule=nobody", http.StatusBadRequest},
		} {
			repo := newMockTenantRepo()
			_, tid := createTenantWithSettings(repo)
			repo.memberSearchResult = &tenant.MemberSearchResult{}
			h := newTenantHandlerForScoring(repo)
			req := withTeamContext(httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				"/api/v1/tenants/current/members?"+tc.query+include, nil), tid)
			req = req.WithContext(context.WithValue(req.Context(), middleware.TeamRoleKey, tc.role))
			w := httptest.NewRecorder()
			h.ListMembers(w, req)

			assert.Equal(t, tc.want, w.Code, "%s %s", tc.role, tc.query)
			asked := repo.lastMemberFilters
			if tc.want == http.StatusOK {
				assert.Equal(t, tenant.MemberTwoFactorToDo, asked.TwoFactor, tc.query)
				assert.NotNil(t, asked.Among, "the filter must narrow the list")
			} else {
				assert.Empty(t, asked.TwoFactor, "nothing may be read after a refusal")
			}
		}
	}
}
