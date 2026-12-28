package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type fakeUndelivered struct {
	m   map[string]outbox.Undelivered
	err error
}

func (f fakeUndelivered) UndeliveredByChannel(context.Context, shared.ID, time.Time) (map[string]outbox.Undelivered, error) {
	return f.m, f.err
}

// The failed sends of a channel are told to whoever may read the delivery
// queue and to nobody else; a failed read is said, never shown as "all fine".
func TestAddUndelivered(t *testing.T) {
	const ch = "11111111-1111-1111-1111-111111111111"
	run := func(r UndeliveredReader, category string, perms ...string) IntegrationResponse {
		h := &IntegrationHandler{logger: logger.NewNop()}
		h.SetUndelivered(r)
		out := IntegrationResponse{ID: ch, Category: category}
		h.addUndelivered(context.WithValue(context.Background(), middleware.FetchedPermissionsKey, perms), shared.NewID().String(), &out)
		return out
	}
	manage, read := permission.IntegrationsManage.String(), permission.NotificationsRead.String()
	seven := fakeUndelivered{m: map[string]outbox.Undelivered{ch: {Count: 7, LastError: "webhook returned status 404"}}}

	if got := run(seven, "notification", manage, read); got.Undelivered == nil || got.Undelivered.Count != 7 || got.Undelivered.Error == "" || got.DeliveryUnknown {
		t.Errorf("manager: %+v", got.Undelivered)
	}
	if got := run(seven, "notification", permission.IntegrationsRead.String(), read); got.Undelivered != nil || got.DeliveryUnknown {
		t.Errorf("reader without the queue permission sees %+v", got.Undelivered)
	}
	if got := run(fakeUndelivered{err: errors.New("down")}, "notification", manage, read); got.Undelivered != nil || !got.DeliveryUnknown {
		t.Errorf("failed read: %+v, unknown %v", got.Undelivered, got.DeliveryUnknown)
	}
	if got := run(fakeUndelivered{err: errors.New("down")}, "scm", manage, read); got.DeliveryUnknown {
		t.Error("a repository connection has no deliveries to be unknown")
	}
}

type listedIntegrations struct {
	integrationdom.Repository
	data []*integrationdom.Integration
}

func (r listedIntegrations) List(context.Context, integrationdom.Filter) (integrationdom.ListResult, error) {
	return integrationdom.ListResult{Data: r.data, Total: int64(len(r.data)), Page: 1, PerPage: 20, TotalPages: 1}, nil
}

// The whole list request, with connectors that hold no scope: every one is
// listed, and the channel says what it did not get.
func TestListIntegrations_WithUndelivered(t *testing.T) {
	tenant := shared.NewID()
	add := func(name string, c integrationdom.Category, p integrationdom.Provider) *integrationdom.Integration {
		return integrationdom.NewIntegration(shared.NewID(), tenant, name, c, p, integrationdom.AuthTypeToken)
	}
	channel := add("alerts", integrationdom.CategoryNotification, integrationdom.ProviderSlack)
	repo := listedIntegrations{data: []*integrationdom.Integration{
		add("tracker", integrationdom.CategoryTicketing, integrationdom.ProviderJira), channel,
	}}
	log := logger.NewNop()
	h := NewIntegrationHandler(integrationapp.NewIntegrationService(repo, nil, crypto.NewNoOpEncryptor(), log), validator.New(), log)
	h.SetUndelivered(fakeUndelivered{m: map[string]outbox.Undelivered{channel.ID().String(): {Count: 7}}})

	ctx := context.WithValue(t.Context(), middleware.TenantIDKey, tenant.String())
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, []string{permission.IntegrationsManage.String(), permission.NotificationsRead.String()})
	w := httptest.NewRecorder()
	h.List(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/integrations", nil))
	var got struct {
		Data []IntegrationResponse `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Data) != 2 {
		t.Fatalf("list = %d %v, %d connectors", w.Code, err, len(got.Data))
	}
	if got.Data[0].Undelivered != nil || got.Data[1].Undelivered == nil || got.Data[1].Undelivered.Count != 7 {
		t.Errorf("undelivered: %+v and %+v", got.Data[0].Undelivered, got.Data[1].Undelivered)
	}
}
