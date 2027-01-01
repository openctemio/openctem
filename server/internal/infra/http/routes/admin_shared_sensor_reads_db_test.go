package routes

// The console reads what a shared sensor registered
// (docs/specs/shared-sensor-manifest.md, R7): any administrator with the
// sensor read permission, shared sensors only, the organization page's
// answer. Requires DATABASE_URL.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestAdminSharedSensorReads_DB(t *testing.T) {
	c := newCtlHarness(t)
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		hs.Sensor = handler.NewSensorHandler(sensorapp.NewSensorService(postgres.NewSensorRepository(db), nil, log), validator.New(), log)
	})
	s := c.newSharedSensor("shared-console-" + shared.NewID().String()[24:])
	own := c.newSensor(c.tenantID, "shared-console-own")
	path := func(id, what string) string { return "/api/v1/admin/shared-sensors/" + id + "/" + what }

	reader := h.newAdmin(admin.AdminRoleReadonly)
	reader.verify()
	get := func(p string) (int, string) { return reader.do(http.MethodGet, p, nil, false) }

	if code, raw := get(path(s.id, "manifest")); code != http.StatusNotFound {
		t.Fatalf("manifest before registration: %d %s", code, raw)
	}
	digest := c.putManifest(s, manifestBody("3.4.10")).ManifestDigest
	c.putConfigReport(s, configReportBody("2026-10-05T10:00:00Z"))
	c.putManifest(own, manifestBody("3.4.10"))
	c.putConfigReport(own, configReportBody("2026-10-05T10:00:00Z"))

	code, raw := get(path(s.id, "manifest"))
	if code != http.StatusOK || !strings.Contains(raw, digest) || !strings.Contains(raw, "semgrep") {
		t.Fatalf("manifest: %d %s", code, raw)
	}
	code, raw = get(path(s.id, "config-report"))
	if code != http.StatusOK || !strings.Contains(raw, `"state":"reported"`) || strings.Contains(raw, configCanary) {
		t.Fatalf("config report: %d %s", code, raw)
	}

	// An organization's sensor is not readable here, nor an unknown one.
	for _, id := range []string{own.id, shared.NewID().String()} {
		for _, what := range []string{"manifest", "config-report"} {
			if code, raw := get(path(id, what)); code != http.StatusNotFound || strings.Contains(raw, digest) {
				t.Fatalf("%s of %s: %d %s", what, id, code, raw)
			}
		}
	}

	// An organization owner's token is not a console session.
	tok := h.tenantToken(h.organization(0), "owner")
	for _, what := range []string{"manifest", "config-report"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, h.srv.URL+path(s.id, what), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Fatalf("an organization token read %s: %d", what, resp.StatusCode)
		}
	}
}
