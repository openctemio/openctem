package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memMCPSettings struct{ s tenant.MCPSettings }

func (m *memMCPSettings) GetMCPSettings(context.Context, string) (*tenant.MCPSettings, error) {
	c := m.s
	return &c, nil
}

func (m *memMCPSettings) UpdateAIActs(context.Context, string, string, map[string]string, auditapp.AuditContext) (*tenant.MCPSettings, error) {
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
		"defaults": {tenant.MCPSettings{}, `{"enabled":true,"api_keys_allowed":true,"device_flow_allowed":true,"require_dpop":false}`},
		"all changed": {
			tenant.MCPSettings{
				Disabled: true, AnyClient: true, ClientHosts: []string{"apps.example.com"}, Scopes: []string{"mcp:assets.read"},
				APIKeysDisabled: true, DeviceFlowDisabled: true, RequireDPoP: true, RefreshDays: 7,
			},
			`{"enabled":false,"api_keys_allowed":false,"device_flow_allowed":false,"require_dpop":true}`,
		},
	} {
		rec := httptest.NewRecorder()
		NewMCPSettingsHandler(&memMCPSettings{s: c.s}, []string{"platform.example.com"}, logger.NewNop()).
			Status(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/mcp-access/status", nil))
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != c.want {
			t.Errorf("%s: %d %s, want %s", name, rec.Code, rec.Body.String(), c.want)
		}
	}
}
