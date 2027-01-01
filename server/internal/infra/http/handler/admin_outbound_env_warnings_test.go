package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The console shows which entries of the server's NO_PROXY were ignored, and
// nothing about them once the console setting is in force.
func TestOutboundConnections_EnvironmentWarnings(t *testing.T) {
	svc := outboundproxy.NewService(cst.NewRepo(), cst.Cipher(t), cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	svc.SetApplier(func(*httpsec.Routes) {})
	svc.SetEnvironmentWarnings(func() []httpsec.EnvWarning {
		return []httpsec.EnvWarning{{Variable: "NO_PROXY", Entry: "<local>", Reason: "not understood"}}
	})
	h := &AdminPlatformSettingsHandler{OutboundProxy: svc}
	get := func() OutboundConnectionsResponse {
		rec := httptest.NewRecorder()
		h.GetOutboundConnections(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
		var out OutboundConnectionsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	got := get()
	if len(got.EnvironmentWarnings) != 1 || got.EnvironmentWarnings[0] != (OutboundEnvWarning{Variable: "NO_PROXY", Entry: "<local>", Reason: "not understood"}) {
		t.Fatalf("warnings %+v", got.EnvironmentWarnings)
	}
	if _, err := svc.Update(t.Context(), cst.SuperAdmin(t), outboundproxy.Input{Mode: outboundproxy.ModeConsole}, "direct", 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := get(); len(got.EnvironmentWarnings) != 0 {
		t.Fatalf("console setting in force: %+v", got.EnvironmentWarnings)
	}
}

// A range written with a dash never matched anything; the console refuses it.
func TestOutboundConnections_RefusesDashRange(t *testing.T) {
	svc := outboundproxy.NewService(cst.NewRepo(), cst.Cipher(t), cst.Recorder(&cst.Audit{}, &cst.Notifier{}), logger.NewNop())
	svc.SetApplier(func(*httpsec.Routes) {})
	_, err := svc.Update(t.Context(), cst.SuperAdmin(t), outboundproxy.Input{Mode: outboundproxy.ModeConsole,
		NoProxy: []string{"10.0.0.1-10.0.0.9"}}, "x", 0, "", "")
	if err == nil {
		t.Fatal("saved")
	}
}
