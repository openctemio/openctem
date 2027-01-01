package handler

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/attachment"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// onlyTheProxyResolves is an installation whose server resolves no outside
// name and reaches the Internet through a proxy.
func onlyTheProxyResolves(t *testing.T) {
	t.Helper()
	preferGo, dial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no DNS in this test")
	}
	routes, err := httpsec.CompileRoutes(httpsec.RouteSettings{
		Proxies: []httpsec.RouteProxy{{ID: "main", URL: "http://10.255.255.1:3128"}},
		Default: "main",
	})
	if err != nil {
		t.Fatal(err)
	}
	previous := httpsec.CurrentRoutes()
	httpsec.SetRoutes(routes)
	t.Cleanup(func() {
		net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = preferGo, dial
		httpsec.SetRoutes(previous)
	})
}

type savedRepo struct{ actorRepo }

func (r *savedRepo) GetByTenantAndName(context.Context, shared.ID, string) (*integrationdom.Integration, error) {
	return nil, integrationdom.ErrIntegrationNotFound
}
func (r *savedRepo) Create(context.Context, *integrationdom.Integration) error { return nil }

func TestIntegrationSave_KnownServiceWithoutDNS(t *testing.T) {
	onlyTheProxyResolves(t)
	log := logger.NewNop()
	tenantID := shared.NewID()
	intg := integrationdom.NewIntegration(shared.NewID(), tenantID, "tracker",
		integrationdom.CategoryTicketing, integrationdom.ProviderJira, integrationdom.AuthTypeBasic)
	intg.SetCredentials("user:token")
	svc := integrationapp.NewIntegrationService(&savedRepo{actorRepo{intg: intg}}, nil, crypto.NewNoOpEncryptor(), log)
	h := NewIntegrationHandler(svc, validator.New(), log)

	call := func(f http.HandlerFunc, method, body string) (int, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		ctx = context.WithValue(ctx, middleware.TenantIDKey, tenantID.String())
		ctx = context.WithValue(ctx, middleware.UserIDKey, "user-1")
		r := httptest.NewRequestWithContext(ctx, method, "/api/v1/integrations", strings.NewReader(body))
		r.SetPathValue("id", intg.ID().String())
		w := httptest.NewRecorder()
		f(w, r)
		return w.Code, w.Body.String()
	}
	create := func(url string) (int, string) {
		return call(h.Create, http.MethodPost, `{"name":"n","category":"ticketing","provider":"jira","auth_type":"basic",`+
			`"credentials":"u:t","base_url":"`+url+`"}`)
	}
	update := func(url string) (int, string) {
		return call(h.Update, http.MethodPut, `{"base_url":"`+url+`","credentials":"u:t2"}`)
	}
	test := func(url string) (int, string) {
		return call(h.TestCredentials, http.MethodPost, `{"category":"ticketing","provider":"jira","auth_type":"basic",`+
			`"credentials":"u:t","base_url":"`+url+`"}`)
	}

	for name, f := range map[string]func(string) (int, string){"create": create, "update": update, "test": test} {
		code, body := f("https://acme.atlassian.net")
		if code/100 != 2 {
			t.Errorf("%s of a known service: %d %s", name, code, body)
		}
		_, notFound := f("https://jira.unknown.example")
		code, closed := f("https://metadata.google.internal")
		if code != http.StatusBadRequest || closed != notFound {
			t.Errorf("%s: not found %q and closed address %q must read alike (%d)", name, notFound, closed, code)
		}
	}
}

func TestStorageSave_KnownServiceWithoutDNS(t *testing.T) {
	onlyTheProxyResolves(t)
	config := func(endpoint string) error {
		_, err := tenantStorageConfigFromRequest(context.Background(), attachment.StorageConfig{Provider: "s3", Bucket: "evidence",
			Region: "eu-west-1", Endpoint: endpoint, AccessKey: "k", SecretKey: "s"}, nil)
		return err
	}
	for _, known := range []string{"https://s3.eu-west-1.amazonaws.com", "https://acme.r2.cloudflarestorage.com"} {
		if err := config(known); err != nil {
			t.Errorf("%s: %v", known, err)
		}
	}
	unknown, closed := config("https://files.unknown.example"), config("https://metadata.google.internal")
	if unknown == nil || closed == nil || unknown.Error() != closed.Error() {
		t.Errorf("not found %v, closed %v", unknown, closed)
	}
}
