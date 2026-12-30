package routes

// The members route changes a person's membership role. The role of a service
// account is changed on its own page (the Roles API), so the route refuses it
// and leaves everything as it was, whoever or whatever asks.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

var memberRouteRoles = []string{"admin", "member", "fix_lead", "fixer", "viewer"}

func (h *saRoles) membership(user shared.ID) (id, label string) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT id::text, role FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`,
		h.tenant.String(), user.String()).Scan(&id, &label); err != nil {
		h.t.Fatal(err)
	}
	return id, label
}

// changeMemberRole is the members route's service call. No actor is the
// identity provider's group sync, which ends in the same call.
func (h *saRoles) changeMemberRole(actor string, user shared.ID, role string) error {
	svc := tenantapp.NewTenantService(postgres.NewTenantRepository(&postgres.DB{DB: h.db}), logger.NewNop())
	id, _ := h.membership(user)
	actx := h.actx(h.owner)
	actx.ActorID = actor
	_, err := svc.UpdateMemberRole(context.Background(), id, tenantapp.UpdateMemberRoleInput{Role: role}, actx)
	return err
}

// keyOf mints a key for the account through the API and returns what it carries now.
func (h *saRoles) keyOf(t *testing.T, account shared.ID, scopes ...string) func() []string {
	t.Helper()
	db := &postgres.DB{DB: h.db}
	keys := apikey.NewService(postgres.NewAPIKeyRepository(db), "test-pepper", logger.NewNop())
	keys.SetHolderPermissions(apikey.NewHolderPermissions(postgres.NewTenantRepository(db), harnessPerms{h.grbHarness}))
	hd := handler.NewServiceAccountHandler(accesscontrol.NewServiceAccountService(h.repo, nil, logger.NewNop()), keys, validator.New(), logger.NewNop())
	r := chi.NewRouter()
	r.Post("/{id}/api-keys", hd.CreateKey)
	body, _ := json.Marshal(map[string]any{"name": "k-" + account.String(), "expires_in_days": 30, "scopes": scopes})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/"+account.String()+"/api-keys", strings.NewReader(string(body)))
	c := context.WithValue(req.Context(), middleware.TenantIDKey, h.tenant.String())
	c = context.WithValue(c, middleware.UserIDKey, h.owner.String())
	c = context.WithValue(c, middleware.PermissionsKey, scopes)
	c = context.WithValue(c, middleware.IsAdminKey, true)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(c))
	var created handler.CreateAPIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("mint: %d %s", w.Code, w.Body)
	}
	return func() []string {
		t.Helper()
		_, perms, err := keys.AuthenticateWithPermissions(context.Background(), created.Key, "127.0.0.1")
		if err != nil {
			t.Fatalf("the key: %v", err)
		}
		slices.Sort(perms)
		return perms
	}
}

func TestUpdateMemberRole_NotForAServiceAccount(t *testing.T) {
	h := newSARoles(t)
	for caller, actor := range map[string]string{"owner": h.owner.String(), "administrator": h.admin.String(), "group sync": ""} {
		for _, role := range memberRouteRoles {
			t.Run(caller+" "+role, func(t *testing.T) {
				// It holds one custom role, so a built-in role would show.
				sa := h.newServiceAccount(h.tenant, "bridge "+caller+" "+role)
				h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, sa.String(), h.tenant.String(), h.analyst.String())
				carries := h.keyOf(t, sa, "findings:read", "assets:read", "scans:read", "team:members:read")
				rolesBefore, keyBefore := h.held(sa), carries()
				_, labelBefore := h.membership(sa)

				if err := h.changeMemberRole(actor, sa, role); !errors.Is(err, shared.ErrValidation) {
					t.Errorf("the change answered: %v", err)
				}
				if _, label := h.membership(sa); label != labelBefore {
					t.Errorf("the membership role went from %s to %s", labelBefore, label)
				}
				if got := h.held(sa); !slices.Equal(got, rolesBefore) {
					t.Errorf("the roles went from %v to %v", rolesBefore, got)
				}
				if got := carries(); !slices.Equal(got, keyBefore) {
					t.Errorf("the key went from %v to %v", keyBefore, got)
				}
			})
		}
	}
}

func TestUpdateMemberRole_KeepsABuiltInRoleGivenOnTheAccountsPage(t *testing.T) {
	h := newSARoles(t)
	sa := h.newServiceAccount(h.tenant, "bridge")
	if err := h.give(h.owner, sa, roledom.FixerRoleID); err != nil {
		t.Fatal(err)
	}
	if err := h.changeMemberRole(h.admin.String(), sa, "member"); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("the change answered: %v", err)
	}
	if got := h.held(sa); !slices.Equal(got, []string{roledom.FixerRoleID.String()}) {
		t.Errorf("the account now holds %v", got)
	}
}

func TestUpdateMemberRole_NotForTheAccountOfAnAI(t *testing.T) {
	h := newSARoles(t)
	ai := h.newServiceAccount(h.tenant, "triage")
	h.exec(`INSERT INTO ai_agents (user_id, tenant_id, attest_due_at) VALUES ($1, $2, now() + interval '30 days')`, ai.String(), h.tenant.String())
	for _, role := range memberRouteRoles {
		if err := h.changeMemberRole(h.owner.String(), ai, role); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: the change answered: %v", role, err)
		}
	}
	if _, label := h.membership(ai); label != "viewer" || len(h.held(ai)) != 0 {
		t.Errorf("the account is now %s with %v", label, h.held(ai))
	}
}

// The write asks again in its own transaction, whoever calls it.
func TestUpdateMemberRole_TheWriteItselfRefusesAServiceAccount(t *testing.T) {
	h := newSARoles(t)
	db := &postgres.DB{DB: h.db}
	repo, lifecycle := postgres.NewTenantRepository(db), postgres.NewMemberLifecycleRepository(db)
	sa := h.newServiceAccount(h.tenant, "bridge")
	for name, write := range map[string]func(*tenantdom.Membership) error{
		"change": func(m *tenantdom.Membership) error { return repo.UpdateMembership(context.Background(), m) },
		"change with key revocation": func(m *tenantdom.Membership) error {
			_, err := lifecycle.ChangeRoleRevokingServiceAccountKeys(context.Background(), m, &h.owner)
			return err
		},
	} {
		m, err := repo.GetMembership(context.Background(), sa, h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.UpdateRole(tenantdom.RoleMember); err != nil {
			t.Fatal(err)
		}
		if err := write(m); !errors.Is(err, tenantdom.ErrServiceAccountMemberRole) {
			t.Errorf("%s answered: %v", name, err)
		}
	}
	if got := h.held(sa); len(got) != 0 {
		t.Errorf("the account now holds %v", got)
	}
}

func TestUpdateMemberRole_StillWorksForAPerson(t *testing.T) {
	h := newSARoles(t)
	if err := h.changeMemberRole(h.owner.String(), h.member, "member"); err != nil {
		t.Fatal(err)
	}
	if got := h.held(h.member); !slices.Contains(got, roledom.MemberRoleID.String()) {
		t.Errorf("the person holds %v", got)
	}
}
