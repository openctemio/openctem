package mcpoauth_test

import (
	"context"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// connect approves the test application for user in tenant and returns its
// tokens.
func (h *harness) connect(user shared.ID, tenant string) *mcpoauth.TokenResponse {
	h.t.Helper()
	tok, oerr := h.exchange(h.approve(user, tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		h.t.Fatalf("connect: %v", oerr)
	}
	return tok
}

// ending is what one way of losing a membership needs.
type ending struct {
	h     *harness
	svc   *tenant.TenantService
	repo  *postgres.MemberLifecycleRepository
	users *postgres.TenantRepository
	mid   string // the membership
	user  shared.ID
	actx  auditapp.AuditContext
}

// A connection ends with the membership it was made in. Coming back
// (invited again, or re-enabled) means connecting again: neither the old
// refresh token nor an unredeemed code works. Connections of the same person
// in another organization, and of another member here, are not touched.
func TestConnectionEndsWithTheMembership(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, e ending)
		back func(t *testing.T, e ending)
	}{
		{
			name: "removed and invited again",
			end: func(t *testing.T, e ending) {
				if _, err := e.svc.OffboardMember(ctx, e.mid, tenant.OffboardMemberInput{}, e.actx); err != nil {
					t.Fatalf("offboard: %v", err)
				}
			},
			back: func(t *testing.T, e ending) {
				m, err := e.users.GetMembershipByID(ctx, shared.MustIDFromString(e.h.tenant), shared.MustIDFromString(e.mid))
				if err != nil {
					t.Fatalf("read tombstone: %v", err)
				}
				if err := e.repo.Rejoin(ctx, m); err != nil {
					t.Fatalf("rejoin: %v", err)
				}
			},
		},
		{
			name: "suspended and re-enabled",
			end: func(t *testing.T, e ending) {
				if err := e.svc.SuspendMember(ctx, e.mid, e.actx); err != nil {
					t.Fatalf("suspend: %v", err)
				}
			},
			back: func(t *testing.T, e ending) {
				if err := e.svc.ReactivateMember(ctx, e.mid, e.actx); err != nil {
					t.Fatalf("re-enable: %v", err)
				}
			},
		},
		{
			name: "membership deleted and created again",
			end: func(t *testing.T, e ending) {
				if err := e.users.DeleteMembership(ctx, shared.MustIDFromString(e.h.tenant), shared.MustIDFromString(e.mid)); err != nil {
					t.Fatalf("delete membership: %v", err)
				}
			},
			back: func(_ *testing.T, e ending) {
				e.h.join(e.h.tenant, e.user.String(), "member")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			db := &postgres.DB{DB: h.db}
			repo := postgres.NewMemberLifecycleRepository(db)
			users := postgres.NewTenantRepository(db)
			svc := tenant.NewTenantService(users, logger.NewNop())
			svc.SetLifecycleRepository(repo)

			owner := h.member(h.tenant, "owner")
			user := h.member(h.tenant, "member", "findings:read")
			h.join(h.other, user.String(), "member")
			var mid string
			if err := h.db.QueryRowContext(ctx, `SELECT id FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`, h.tenant, user.String()).Scan(&mid); err != nil {
				t.Fatal(err)
			}
			actx := auditapp.AuditContext{TenantID: h.tenant, ActorID: owner.String()}

			here := h.connect(user, h.tenant)
			elsewhere := h.connect(user, h.other)
			colleague := h.connect(owner, h.tenant)
			unredeemed := h.approve(user, h.tenant, authorizeQuery(nil))
			unredeemedElsewhere := h.approve(user, h.other, authorizeQuery(nil))

			e := ending{h: h, svc: svc, repo: repo, users: users, mid: mid, user: user, actx: actx}
			tc.end(t, e)
			tc.back(t, e)

			if _, err := h.principal(here.AccessToken); err == nil {
				t.Error("the old access token works after coming back")
			}
			if _, oerr := h.refresh(here.RefreshToken, nil); oerr == nil || oerr.Code != "invalid_grant" {
				t.Errorf("the old refresh token after coming back: %v, want invalid_grant", oerr)
			}
			if _, oerr := h.exchange(unredeemed, verifier, nil); oerr == nil {
				t.Error("a code approved before the membership ended was redeemed after coming back")
			}
			var reason string
			if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(revoked_reason, '') FROM mcp_oauth_grants
				WHERE tenant_id = $1 AND user_id = $2`, h.tenant, user.String()).Scan(&reason); err != nil || reason != "membership" {
				t.Errorf("revoked reason %q (%v), want membership", reason, err)
			}

			if _, err := h.principal(elsewhere.AccessToken); err != nil {
				t.Errorf("the person's connection in another organization ended: %v", err)
			}
			if _, oerr := h.refresh(elsewhere.RefreshToken, nil); oerr != nil {
				t.Errorf("the person's refresh token in another organization ended: %v", oerr)
			}
			if _, oerr := h.exchange(unredeemedElsewhere, verifier, nil); oerr != nil {
				t.Errorf("a code for another organization was canceled: %v", oerr)
			}
			if _, err := h.principal(colleague.AccessToken); err != nil {
				t.Errorf("another member's connection ended: %v", err)
			}
			// They connect again, and it works.
			if _, err := h.principal(h.connect(user, h.tenant).AccessToken); err != nil {
				t.Errorf("a new connection after coming back: %v", err)
			}
		})
	}
}
