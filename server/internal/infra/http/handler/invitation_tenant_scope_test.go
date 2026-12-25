package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// invScopeRepo is a minimal tenant repository that serves one invitation and
// records invitation deletions, so a handler test can prove which tenant the
// handler acted on.
type invScopeRepo struct {
	tenantdom.Repository
	inv        *tenantdom.Invitation
	deletedInv []shared.ID
}

func (r *invScopeRepo) GetInvitationByID(_ context.Context, tenantID, id shared.ID) (*tenantdom.Invitation, error) {
	if r.inv != nil && r.inv.ID() == id && r.inv.TenantID() == tenantID {
		return r.inv, nil
	}
	return nil, shared.ErrNotFound
}

func (r *invScopeRepo) DeleteInvitation(_ context.Context, tenantID, id shared.ID) error {
	if r.inv == nil || r.inv.ID() != id || r.inv.TenantID() != tenantID {
		return shared.ErrNotFound
	}
	r.deletedInv = append(r.deletedInv, id)
	return nil
}

// ctxWith sets the URL-path tenant (TeamIDKey, what RequireTeamAdmin authorized)
// and, separately, the JWT-claim tenant (TenantIDKey) so the two can diverge —
// exactly the confused-deputy setup: an attacker who is admin of the path
// tenant but holds a token scoped to a different tenant.
func ctxWith(pathTenant shared.ID, jwtTenant string) context.Context {
	ctx := context.Background()
	ctx = context.WithValue(ctx, middleware.TeamIDKey, pathTenant)
	ctx = context.WithValue(ctx, middleware.TenantIDKey, jwtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
	return ctx
}

func newInvScopeHandler(repo *invScopeRepo) *TenantHandler {
	svc := tenant.NewTenantService(repo, logger.NewNop())
	return NewTenantHandler(svc, validator.New(), logger.NewNop())
}

func deleteInvReq(h *TenantHandler, ctx context.Context, invID string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodDelete, "/", nil).WithContext(ctx)
	r.SetPathValue("invitationId", invID)
	w := httptest.NewRecorder()
	h.DeleteInvitation(w, r)
	return w
}

// TestDeleteInvitation_UsesPathTenantNotJWT is the regression test for the
// confused-deputy IDOR: DeleteInvitation must act on the URL-path tenant (the
// one RequireTeamAdmin checked), never the JWT-claim tenant.
func TestDeleteInvitation_UsesPathTenantNotJWT(t *testing.T) {
	orgA := shared.NewID() // the invitation's real owner / the attacker's JWT tenant
	orgB := shared.NewID() // the path tenant the attacker administers
	inviter := shared.NewID()
	inv, err := tenantdom.NewInvitation(orgA, "victim@a.test", tenantdom.RoleMember, inviter, []string{"00000000-0000-0000-0000-000000000003"})
	if err != nil {
		t.Fatal(err)
	}

	// Attack: path tenant = B (admin there), JWT tenant = A (the invitation's org).
	repo := &invScopeRepo{inv: inv}
	h := newInvScopeHandler(repo)
	w := deleteInvReq(h, ctxWith(orgB, orgA.String()), inv.ID().String())
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete must be refused with 404, got %d (deleted=%v)", w.Code, repo.deletedInv)
	}
	if len(repo.deletedInv) != 0 {
		t.Fatalf("cross-tenant delete must not touch the other tenant's invitation: deleted=%v", repo.deletedInv)
	}

	// Legitimate: path tenant = A matches the invitation's owner → deletes.
	repo2 := &invScopeRepo{inv: inv}
	h2 := newInvScopeHandler(repo2)
	w2 := deleteInvReq(h2, ctxWith(orgA, orgA.String()), inv.ID().String())
	if w2.Code != http.StatusNoContent {
		t.Fatalf("legitimate same-tenant delete should succeed (204), got %d", w2.Code)
	}
	if len(repo2.deletedInv) != 1 || repo2.deletedInv[0] != inv.ID() {
		t.Fatalf("legitimate delete should remove the invitation, deleted=%v", repo2.deletedInv)
	}
}

// TestResendInvitation_UsesPathTenantNotJWT: the same confused-deputy guard on
// the resend path. The cross-tenant attempt must be refused with 404 before any
// email work.
func TestResendInvitation_UsesPathTenantNotJWT(t *testing.T) {
	orgA := shared.NewID()
	orgB := shared.NewID()
	inviter := shared.NewID()
	inv, err := tenantdom.NewInvitation(orgA, "victim@a.test", tenantdom.RoleMember, inviter, []string{"00000000-0000-0000-0000-000000000003"})
	if err != nil {
		t.Fatal(err)
	}

	repo := &invScopeRepo{inv: inv}
	h := newInvScopeHandler(repo)
	r := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctxWith(orgB, orgA.String()))
	r.SetPathValue("invitationId", inv.ID().String())
	w := httptest.NewRecorder()
	h.ResendInvitation(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant resend must be refused with 404, got %d", w.Code)
	}
}

type fakeInvitationMail struct {
	rec   tenantdom.InvitationMailRecord
	ready bool
}

func (f fakeInvitationMail) InvitationMailRecord(context.Context, shared.ID, shared.ID) (tenantdom.InvitationMailRecord, error) {
	return f.rec, nil
}
func (f fakeInvitationMail) CanSendInvitation(context.Context, string) bool { return f.ready }

func invitationEmail(repo *invScopeRepo, mail fakeInvitationMail, pathTenant shared.ID, jwtTenant, id string) *httptest.ResponseRecorder {
	svc := tenant.NewTenantService(repo, logger.NewNop())
	svc.SetInvitationMail(mail, mail)
	h := NewTenantHandler(svc, validator.New(), logger.NewNop())
	r := httptest.NewRequestWithContext(ctxWith(pathTenant, jwtTenant), http.MethodGet, "/", nil)
	r.SetPathValue("invitation_id", id)
	w := httptest.NewRecorder()
	h.GetInvitationEmail(w, r)
	return w
}

// The organization comes from the credential. Another organization's invitation and an unknown one get the same answer, so
// the answer does not say that the invitation exists elsewhere.
func TestGetInvitationEmail_OtherOrganizationLikeUnknown(t *testing.T) {
	orgA, orgB := shared.NewID(), shared.NewID()
	inv, err := tenantdom.NewInvitation(orgA, "victim@a.test", tenantdom.RoleMember, shared.NewID(), []string{"00000000-0000-0000-0000-000000000003"})
	if err != nil {
		t.Fatal(err)
	}
	repo := &invScopeRepo{inv: inv}
	mail := fakeInvitationMail{rec: tenantdom.InvitationMailRecord{Accepted: true}, ready: true}

	other := invitationEmail(repo, mail, orgA, orgB.String(), inv.ID().String())
	unknown := invitationEmail(repo, mail, orgB, orgB.String(), shared.NewID().String())
	if other.Code != http.StatusNotFound || unknown.Code != http.StatusNotFound || other.Body.String() != unknown.Body.String() {
		t.Fatalf("other organization %d %s, unknown %d %s; want the same 404", other.Code, other.Body, unknown.Code, unknown.Body)
	}
	if own := invitationEmail(repo, mail, orgA, orgA.String(), inv.ID().String()); own.Code != http.StatusOK ||
		strings.TrimSpace(own.Body.String()) != `{"state":"handed_over"}` {
		t.Fatalf("own invitation: %d %s", own.Code, own.Body)
	}
}

func TestGetInvitationEmail_States(t *testing.T) {
	org := shared.NewID()
	inv, err := tenantdom.NewInvitation(org, "new@a.test", tenantdom.RoleMember, shared.NewID(), []string{"00000000-0000-0000-0000-000000000003"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mail fakeInvitationMail
		want string
	}{
		{"no mail server", fakeInvitationMail{}, `{"state":"not_configured"}`},
		{"mail server set up after the invitation", fakeInvitationMail{ready: true}, `{"state":"unknown"}`},
		{"the server's text is not returned", fakeInvitationMail{ready: true,
			rec: tenantdom.InvitationMailRecord{JobStatus: "pending", JobError: "unreachable: dial tcp 10.0.0.5:25: refused"}},
			`{"state":"refused","reason":"unreachable"}`},
	} {
		w := invitationEmail(&invScopeRepo{inv: inv}, tc.mail, org, org.String(), inv.ID().String())
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != tc.want {
			t.Errorf("%s: %d %s, want %s", tc.name, w.Code, w.Body, tc.want)
		}
	}
}
