package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memMCPSettings struct{ s tenant.MCPSettings }

func (m *memMCPSettings) GetMCPSettings(context.Context, string) (*tenant.MCPSettings, error) {
	c := m.s
	return &c, nil
}

func (m *memMCPSettings) UpdateAIActs(context.Context, string, string, map[string]string, map[string]int, auditapp.AuditContext) (*tenant.MCPSettings, error) {
	return &tenant.MCPSettings{}, nil
}

func (m *memMCPSettings) UpdateMCPSettings(_ context.Context, _ string, s tenant.MCPSettings, _ auditapp.AuditContext) (*tenant.MCPSettings, error) {
	m.s = s
	return &s, nil
}

func (m *memMCPSettings) UpdateMCPFindingDetails(_ context.Context, _ string, on bool, actx auditapp.AuditContext) (*tenant.MCPSettings, error) {
	m.s.FindingDetails = nil
	if on {
		m.s.FindingDetails = &tenant.MCPFindingDetails{At: time.Now(), By: actx.ActorID}
	}
	c := m.s
	return &c, nil
}

// The terminal sign-in switch: a PUT that names it sets it; a PUT from a
// page that does not know it keeps what is stored (it never turns a switched
// off flow back on).
func TestMCPSettingsDeviceFlowSwitch(t *testing.T) {
	store := &memMCPSettings{}
	h := NewMCPSettingsHandler(store, nil, logger.NewNop())
	put := func(body string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.Update(rec, httptest.NewRequest(http.MethodPut, "/api/v1/mcp-access/settings", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	put(`{"enabled":true,"device_flow_allowed":false}`)
	if !store.s.DeviceFlowDisabled {
		t.Fatal("device_flow_allowed=false not stored")
	}
	put(`{"enabled":true,"any_client":true}`)
	if !store.s.DeviceFlowDisabled || !store.s.AnyClient {
		t.Fatalf("a PUT without the field changed it: %+v", store.s)
	}
	put(`{"enabled":true,"device_flow_allowed":true}`)
	if store.s.DeviceFlowDisabled {
		t.Fatal("device_flow_allowed=true not stored")
	}
	if !h.response(store.s).DeviceFlowAllowed {
		t.Fatal("response does not report the flow allowed")
	}
}

// Every member may ask whether AI applications work here, whether a key and a
// typed code do, and learns nothing else about the policy: no host, no scope.
func TestMCPStatus_OnlyWhatTheStepsNeed(t *testing.T) {
	for name, c := range map[string]struct {
		s    tenant.MCPSettings
		want string
	}{
		"defaults": {tenant.MCPSettings{}, `{"enabled":true,"api_keys_allowed":true,"device_flow_allowed":true,"require_dpop":false`},
		"all changed": {
			tenant.MCPSettings{
				Disabled: true, AnyClient: true, ClientHosts: []string{"apps.example.com"}, Scopes: []string{"mcp:assets.read"},
				APIKeysDisabled: true, DeviceFlowDisabled: true, RequireDPoP: true, RefreshDays: 7,
			},
			`{"enabled":false,"api_keys_allowed":false,"device_flow_allowed":false,"require_dpop":true`,
		},
	} {
		c.want += `,"address":"","address_internal":false,"sign_in":"no_https_address","private_ca":null}`
		rec := httptest.NewRecorder()
		NewMCPSettingsHandler(&memMCPSettings{s: c.s}, []string{"platform.example.com"}, logger.NewNop()).
			Status(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/mcp-access/status", nil))
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != c.want {
			t.Errorf("%s: %d %s, want %s", name, rec.Code, rec.Body.String(), c.want)
		}
	}
}

// The address, whether signing in works there and the certificate authorities
// come from the installation, are the same for every member, and a certificate
// that changes is seen without a restart.
func TestMCPStatus_Installation(t *testing.T) {
	const on = `{"enabled":true,"api_keys_allowed":true,"device_flow_allowed":true,"require_dpop":false,`
	var pins []string
	for _, c := range []struct {
		url  string
		pins []string
		want string
	}{
		{"https://10.0.0.5", []string{"ab12"}, `"address":"https://10.0.0.5","address_internal":true,"sign_in":"on","private_ca":["ab12"]}`},
		{"https://ctem.example.com", nil, `"address":"https://ctem.example.com","address_internal":false,"sign_in":"on","private_ca":null}`},
		{"http://ctem.example.internal", nil, `"address":"http://ctem.example.internal","address_internal":true,"sign_in":"no_https_address","private_ca":null}`},
	} {
		pins = nil
		h := NewMCPSettingsHandler(&memMCPSettings{}, nil, logger.NewNop())
		h.SetInstallation(mcpoauth.DescribeInstallation(c.url), func() []string { return pins })
		pins = c.pins
		rec := httptest.NewRecorder()
		h.Status(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/mcp-access/status", nil))
		if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != on+c.want {
			t.Errorf("%s: %d %s, want %s", c.url, rec.Code, got, on+c.want)
		}
	}
}

type reconnectList struct {
	names []string
	err   error
	asked [2]shared.ID
}

func (l *reconnectList) ToReconnect(_ context.Context, tenantID, userID shared.ID) ([]string, error) {
	l.asked = [2]shared.ID{tenantID, userID}
	return l.names, l.err
}

// The status also names the caller's own applications that were connected
// before they could work on findings. Without an answer the steps still show.
func TestMCPStatus_ToReconnect(t *testing.T) {
	org, me := shared.NewID(), shared.NewID()
	ctx := context.WithValue(context.WithValue(t.Context(), middleware.TenantIDKey, org.String()), middleware.UserIDKey, me.String())
	for name, c := range map[string]struct {
		list *reconnectList
		want string
	}{
		"one":       {&reconnectList{names: []string{"Claude Code"}}, `,"to_reconnect":["Claude Code"]}`},
		"none":      {&reconnectList{}, `"private_ca":null}`},
		"no answer": {&reconnectList{err: errors.New("down")}, `"private_ca":null}`},
	} {
		h := NewMCPSettingsHandler(&memMCPSettings{}, nil, logger.NewNop())
		h.SetReconnect(c.list)
		rec := httptest.NewRecorder()
		h.Status(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/mcp-access/status", nil))
		if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || !strings.HasSuffix(got, c.want) {
			t.Errorf("%s: %d %s", name, rec.Code, got)
		}
		if c.list.asked != [2]shared.ID{org, me} {
			t.Errorf("%s: asked for %v", name, c.list.asked)
		}
	}
}
