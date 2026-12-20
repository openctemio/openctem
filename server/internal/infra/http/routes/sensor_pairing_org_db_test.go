package routes

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
	"github.com/openctemio/openctem/server/pkg/sensorsig"
)

// pairingRouteTestOrg creates an organization for a route test's codeless
// starts to name, and returns its slug.
func pairingRouteTestOrg(t *testing.T, db *sql.DB) string {
	t.Helper()
	ctx := context.Background()
	id := shared.NewID()
	slug := "prt-" + id.String()
	if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'pairing route test', $2)`, id.String(), slug); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM sensor_pairings WHERE org_hint_tenant_id = $1 OR tenant_id = $1`, id.String())
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String())
	})
	return slug
}

// Start requests from many addresses never stop another caller's sensor
// from pairing: there is no start budget shared by every organization, only
// per-address budgets and per-organization open-request caps.
func TestSensorPairingRoutes_ManySourcesDoNotBlockOthers_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqldb, err := sql.Open("postgres", url)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = sqldb.Close() }()
	if err := sqldb.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &postgres.DB{DB: sqldb}
	log := logger.NewNop()
	sensorRepo := postgres.NewSensorRepository(db)
	svc, err := sensorpairing.NewService(postgres.NewSensorPairingRepository(db), sensorRepo,
		"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "route-sources-pepper", log)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetOrganizations(postgres.NewTenantRepository(db))
	quiet, busy := pairingRouteTestOrg(t, sqldb), pairingRouteTestOrg(t, sqldb)
	deny := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	}
	router := infrahttp.NewChiRouter()
	registerSensorPairingRoutes(router, handler.NewSensorPairingHandler(svc, sensorapp.NewSensorService(sensorRepo, nil, log), log), deny, deny, log)
	h := router.(interface{ Handler() http.Handler }).Handler()

	start := func(from, org string, signed bool) int {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := sensorsig.NewSigner(k)
		body, _ := json.Marshal(pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(signer.PublicKey()),
			Commitment: pairing.Encode(pairing.Commit(bytes.Repeat([]byte{9}, 32))), Host: pairing.HostFacts{Hostname: "h"},
			Organization: org})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v2/sensor/pairings", bytes.NewReader(body))
		req.RemoteAddr = from + ":40000"
		req.Header.Set("Content-Type", "application/json")
		if signed {
			if err := signer.Sign(req, body); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// 120 addresses send junk and valid starts for the busy organization.s own
	// organization: more than any shared budget would allow.
	for i := range 120 {
		from := fmt.Sprintf("198.18.%d.%d", i/200, i%200+1)
		_ = start(from, "", false)
		_ = start(from, busy, true)
	}
	if c := start("192.0.2.77", quiet, true); c != http.StatusCreated {
		t.Fatalf("a sensor of another organization could not start pairing after many sources: %d", c)
	}
}

// An organization's open-request cap is its own: filling one organization's
// cap leaves another's untouched.
func TestSensorPairingRoutes_OrganizationCapIsPerOrganization_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqldb, err := sql.Open("postgres", url)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = sqldb.Close() }()
	if err := sqldb.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &postgres.DB{DB: sqldb}
	log := logger.NewNop()
	sensorRepo := postgres.NewSensorRepository(db)
	svc, err := sensorpairing.NewService(postgres.NewSensorPairingRepository(db), sensorRepo,
		"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "route-cap-pepper", log)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetOrganizations(postgres.NewTenantRepository(db))
	svc.SetMaxOpen(3)
	full, other := pairingRouteTestOrg(t, sqldb), pairingRouteTestOrg(t, sqldb)
	deny := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	}
	router := infrahttp.NewChiRouter()
	registerSensorPairingRoutes(router, handler.NewSensorPairingHandler(svc, sensorapp.NewSensorService(sensorRepo, nil, log), log), deny, deny, log)
	h := router.(interface{ Handler() http.Handler }).Handler()
	start := func(from, org string) int {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := sensorsig.NewSigner(k)
		body, _ := json.Marshal(pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(signer.PublicKey()),
			Commitment: pairing.Encode(pairing.Commit(bytes.Repeat([]byte{9}, 32))), Host: pairing.HostFacts{Hostname: "h"},
			Organization: org})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v2/sensor/pairings", bytes.NewReader(body))
		req.RemoteAddr = from + ":40000"
		req.Header.Set("Content-Type", "application/json")
		if err := signer.Sign(req, body); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 3 {
		if c := start(fmt.Sprintf("198.19.0.%d", i+1), full); c != http.StatusCreated {
			t.Fatalf("start %d: %d", i, c)
		}
	}
	if c := start("198.19.0.9", full); c != http.StatusServiceUnavailable {
		t.Fatalf("start beyond the organization's cap: %d", c)
	}
	if c := start("198.19.0.10", other); c != http.StatusCreated {
		t.Fatalf("another organization's start after the first one's cap: %d", c)
	}
}
