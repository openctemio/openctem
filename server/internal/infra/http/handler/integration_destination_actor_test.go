package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type actorRepo struct {
	integrationdom.Repository
	intg *integrationdom.Integration
}

func (r *actorRepo) GetByID(context.Context, shared.ID) (*integrationdom.Integration, error) {
	return r.intg, nil
}
func (r *actorRepo) GetByTenantAndID(_ context.Context, tenantID, _ shared.ID) (*integrationdom.Integration, error) {
	if r.intg.TenantID() != tenantID {
		return nil, integrationdom.ErrIntegrationNotFound
	}
	return r.intg, nil
}
func (r *actorRepo) Update(context.Context, *integrationdom.Integration) error { return nil }

type actorNotice struct{ actor, change, id, host string }

type actorNotifier struct{ got []actorNotice }

func (n *actorNotifier) NotifyIntegrationDestination(_ context.Context, _ shared.ID, actorID, change, integrationID, _, _, host string) {
	n.got = append(n.got, actorNotice{actorID, change, integrationID, host})
}

// The person who saves an integration reaches the destination notice as its
// actor (so the notice leaves them out), and a save that keeps the host sends
// nothing.
func TestIntegrationUpdate_ActingUserReachesTheNotice(t *testing.T) {
	log := logger.NewNop()
	intg := integrationdom.NewIntegration(shared.NewID(), shared.NewID(), "tracker",
		integrationdom.CategoryTicketing, integrationdom.ProviderJira, integrationdom.AuthTypeBasic)
	intg.SetBaseURL("https://8.8.8.8/jira")
	intg.SetCredentials("user:token")
	svc := integrationapp.NewIntegrationService(&actorRepo{intg: intg}, nil, crypto.NewNoOpEncryptor(), log)
	rec := &actorNotifier{}
	svc.SetDestinationNotifier(rec)
	h := NewIntegrationHandler(svc, validator.New(), log)

	put := func(body string) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/integrations/"+intg.ID().String(), strings.NewReader(body))
		r.SetPathValue("id", intg.ID().String())
		ctx := context.WithValue(r.Context(), middleware.TenantIDKey, intg.TenantID().String())
		r = r.WithContext(context.WithValue(ctx, middleware.UserIDKey, "user-42"))
		w := httptest.NewRecorder()
		h.Update(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("update = %d %s", w.Code, w.Body.String())
		}
	}

	put(`{"name":"renamed"}`)
	if len(rec.got) != 0 {
		t.Fatalf("an edit that keeps the host was announced: %+v", rec.got)
	}
	put(`{"base_url":"https://1.1.1.1/jira","credentials":"user:newtoken"}`)
	if len(rec.got) != 1 || rec.got[0].actor != "user-42" || rec.got[0].change != "changed" ||
		rec.got[0].id != intg.ID().String() || rec.got[0].host != "1.1.1.1" {
		t.Fatalf("notices = %+v, want one change by user-42 naming the integration and the host", rec.got)
	}
}
