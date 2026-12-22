package routes

// RFC-029: the protocol v2 control plane (heartbeat, commands, suppressions,
// fingerprint queries, key renewal) over the real route registration, against
// a migrated database. Asserts the wire of RFC-029 §4, the idempotent
// transitions, the isolation between sensors and tenants and the protocol
// telemetry; and that the retired protocol v1 routes are gone.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	proxypoolapp "github.com/openctemio/openctem/server/internal/app/proxypool"
	"github.com/openctemio/openctem/server/internal/app/sensor"
	tasksecretapp "github.com/openctemio/openctem/server/internal/app/tasksecret"
	toolsourceapp "github.com/openctemio/openctem/server/internal/app/toolsource"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type ctlHarness struct {
	t        *testing.T
	db       *sql.DB
	srv      *httptest.Server
	sensors  *sensor.SensorService
	repo     *postgres.SensorRepository
	cmds     *command.Service
	results  *handler.SensorResultsV2Handler
	egress   *proxypoolapp.Service
	keys     *toolsourceapp.Service
	secrets  *tasksecretapp.Service
	logs     *syncBuffer
	tenantID string
	jwtToken string
}

type ctlSensor struct {
	id, key string
	// tools are the tools the test means the sensor to have; verifyTools
	// records them as its report.
	tools []string
}

// opts configure the command service (the claim-time scope re-check).
func newCtlHarness(t *testing.T, opts ...command.Option) *ctlHarness {
	t.Helper()
	return newCtlHarnessWith(t, false, opts...)
}

// newCtlHarnessWith is newCtlHarness, with the proxy pool service wired into
// the command service and the v2 routes when egress is true.
func newCtlHarnessWith(t *testing.T, egress bool, opts ...command.Option) *ctlHarness {
	t.Helper()
	return newCtlHarnessConfig(t, ctlHarnessConfig{egress: egress}, opts...)
}

// ctlHarnessConfig wires optional services into the v2 routes.
type ctlHarnessConfig struct {
	egress bool
	// secrets wires the task secrets (claim-time refs and the sealed
	// fetch) with the proxy pools, provider keys and signed requests.
	secrets bool
}

func newCtlHarnessConfig(t *testing.T, cfg ctlHarnessConfig, opts ...command.Option) *ctlHarness {
	t.Helper()
	egress := cfg.egress || cfg.secrets
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping protocol v2 control-plane test")
	}
	sqldb, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Skipf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if err := sqldb.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &postgres.DB{DB: sqldb}
	log := logger.NewNop()
	var logs *syncBuffer
	if cfg.secrets {
		// Every log line of the stack is kept: a test checks it holds no
		// secret value.
		logs = &syncBuffer{}
		log = logger.New(logger.Config{Level: "debug", Format: "json", Output: logs})
	}

	sensorRepo := postgres.NewSensorRepository(db)
	sensorSvc := sensor.NewSensorService(sensorRepo, nil, log)
	sensorSvc.SetAPIKeyRepository(postgres.NewSensorAPIKeyRepository(db))
	ingestSvc := ingest.NewService(
		postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
		sensorRepo, postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), log)
	ingestSvc.SetReachSource(postgres.NewSensorReachRepository(db))
	cmdRepo := postgres.NewCommandRepository(db)
	var poolSvc *proxypoolapp.Service
	if egress {
		enc, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		poolSvc = proxypoolapp.NewService(postgres.NewProxyPoolRepository(db), enc, nil, log)
		poolSvc.EnableTest(sensorRepo, cmdRepo, proxypoolapp.TestConfig{EchoBase: "https://echo.example.test", AltPort: 80})
		opts = append(opts, command.WithSensorLookup(sensorRepo), command.WithEgress(poolSvc))
	}
	var (
		secretsSvc *tasksecretapp.Service
		keysSvc    *toolsourceapp.Service
	)
	if cfg.secrets {
		enc, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		keysSvc = toolsourceapp.NewService(postgres.NewToolSourceKeyRepository(db), enc, nil, log)
		secretsSvc = tasksecretapp.NewService(postgres.NewCommandSecretGrantRepository(db), nil,
			postgres.NewSensorGrantRepository(db), keysSvc, poolSvc, auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
		opts = append(opts, command.WithTaskSecrets(secretsSvc))
		sensorSvc.SetSigningKeyRepository(postgres.NewSensorSigningKeyRepository(db))
	}
	cmdSvc := command.NewService(cmdRepo, log, opts...)
	if secretsSvc != nil {
		secretsSvc.SetCommands(cmdSvc)
	}
	sensorSvc.SetCancelFinder(cmdRepo)

	ih := handler.NewIngestHandler(ingestSvc, sensorSvc, log)
	ih.SetDoorbell(sensor.NewDoorbell(cmdRepo, sensor.DefaultDoorbellConfig().Normalized(5*time.Minute, 0), log))
	ch := handler.NewCommandHandler(cmdSvc, validator.New(), log)
	ch.SetCommandLogs(commandlog.NewService(postgres.NewCommandLogRepository(db)))
	sh := handler.NewSuppressionHandler(suppression.NewService(postgres.NewSuppressionRepository(db), log), log)
	ctl := handler.NewSensorControlV2Handler(ih, ch, sh, log)
	if poolSvc != nil {
		ctl.SetEgress(poolSvc)
	}
	if secretsSvc != nil {
		ctl.SetTaskSecrets(secretsSvc)
	}
	receiver := ingest.NewV2Receiver(postgres.NewIngestReportRepository(db), postgres.NewIngestJobRepository(db),
		postgres.NewIngestJobRepository(db), cmdRepo, protov2.DefaultLimits(), 100, log)
	receiver.SetPayloadSealer(testSegmentSealer(t))

	gen := jwt.NewGenerator(jwt.TokenConfig{Secret: "v2-control-test-secret-0123456789abcdef", Issuer: "test",
		AccessTokenDuration: time.Hour, RefreshTokenDuration: time.Hour})
	userAuth := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{Provider: config.AuthProviderLocal, LocalValidator: gen, Logger: log})
	scoped, err := gen.GenerateTenantScopedAccessToken(shared.NewID().String(), "u@it.test", "U", shared.NewID().String(),
		jwt.TenantMembership{TenantID: shared.NewID().String(), Role: "admin"}, true, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	tok := scoped.AccessToken

	router := infrahttp.NewChiRouter()
	results := handler.NewSensorResultsV2Handler(receiver, sensorSvc, log)
	registerSensorV2Routes(router, results, ctl, nil, log)
	router.Group("/api/v1/probe", func(r Router) {
		r.GET("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) })
	}, userAuth)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	h := &ctlHarness{t: t, db: sqldb, srv: srv, sensors: sensorSvc, repo: sensorRepo, cmds: cmdSvc, results: results, jwtToken: tok,
		egress: poolSvc, keys: keysSvc, secrets: secretsSvc, logs: logs}
	h.tenantID = h.newTenant()
	return h
}

func (h *ctlHarness) newTenant() string {
	h.t.Helper()
	id := shared.NewID().String()
	if _, err := h.db.ExecContext(context.Background(), `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`,
		id, "v2-control-"+id); err != nil {
		h.t.Fatalf("seed tenant: %v", err)
	}
	h.t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM commands WHERE tenant_id = $1`, id)
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id)
	})
	return id
}

func (h *ctlHarness) newSensor(tenantID, name string) ctlSensor {
	h.t.Helper()
	out, err := h.sensors.CreateSensor(context.Background(), sensor.CreateSensorInput{TenantID: tenantID, Name: name,
		Type: "worker", Capabilities: []string{"sast"}, ExecutionMode: "daemon"})
	if err != nil {
		h.t.Fatalf("create sensor: %v", err)
	}
	s := ctlSensor{id: out.Sensor.ID.String(), key: out.APIKey, tools: []string{"semgrep"}}
	h.verifyTools(s)
	return s
}

// newCommand creates a scan command in tenantID, pinned to sensorID unless
// it is "".
func (h *ctlHarness) newCommand(tenantID, sensorID string) string {
	h.t.Helper()
	c, err := h.cmds.Create(context.Background(), command.CreateInput{TenantID: tenantID, SensorID: sensorID,
		Type: "scan", Priority: "normal", Payload: json.RawMessage(`{"scanner":"semgrep","target":"."}`), ExpiresIn: 3600})
	if err != nil {
		h.t.Fatalf("create command: %v", err)
	}
	return c.ID.String()
}

func (h *ctlHarness) call(key, method, path string, body any, hdr ...string) (*http.Response, []byte) {
	h.t.Helper()
	var rdr io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rdr = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, rdr)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if rdr != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "openctem-sdk-go/0.9.0 (openctemio-sensor/0.5.0)")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

// want checks the status, the protocol header on v2 and, when problem is not
// "", the problem type URI (base + name).
func (h *ctlHarness) want(resp *http.Response, raw []byte, status int, problem string) {
	h.t.Helper()
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s: status %d, want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, status, raw)
	}
	if strings.HasPrefix(resp.Request.URL.Path, protov2.PathPrefix) && resp.Header.Get(protov2.HeaderProtocol) != "2" {
		h.t.Fatalf("%s: missing %s header", resp.Request.URL.Path, protov2.HeaderProtocol)
	}
	if problem == "" {
		return
	}
	var p protov2.Problem
	if err := json.Unmarshal(raw, &p); err != nil || p.Type != problem {
		h.t.Fatalf("problem %q, want %q (%s)", p.Type, problem, raw)
	}
}

func sensorProblem(name string) string { return protov2.ProblemTypeBaseSensor + name }
func ingestProblem(name string) string { return protov2.ProblemTypeBase + name }

func decodeAs[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %T: %v (%s)", v, err, raw)
	}
	return v
}

func TestSensorV2Control_HelloListsEveryFeature(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "hello")
	resp, raw := h.call(s.key, http.MethodGet, "/api/v2/sensor/hello", nil)
	h.want(resp, raw, 200, "")
	hello := decodeAs[protov2.Hello](t, raw)
	want := append([]string{protov2.FeatureResults, protov2.FeatureResultsManifest, protov2.FeatureResultsLeaseEpoch}, protov2.ControlFeatures()...)
	if strings.Join(hello.Features, ",") != strings.Join(want, ",") {
		t.Fatalf("features %v, want %v", hello.Features, want)
	}
	if len(hello.Deprecations) != 0 {
		t.Fatalf("protocol v1 is retired, nothing is deprecated: %+v", hello.Deprecations)
	}
	if hello.Limits.MaxFingerprintsPerRequest != protov2.DefaultMaxFingerprintsPerRequest {
		t.Fatalf("limits %+v", hello.Limits)
	}
}

func TestSensorV2Control_HeartbeatAndTelemetry(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "hb")

	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat",
		map[string]any{"status": "running", "version": "0.5.0", "hostname": "ci-01", "unknown_future_field": 1})
	h.want(resp, raw, 200, "")
	hb := decodeAs[protov2.HeartbeatResponse](t, raw)
	if hb.SensorID != s.id || hb.TenantID != h.tenantID || hb.Status != "ok" || hb.Actions == nil ||
		hb.NextHeartbeatSeconds == 0 || len(hb.ConfigVersion) != 16 {
		t.Fatalf("heartbeat %+v (%s)", hb, raw)
	}
	// Every member is always present.
	for _, k := range []string{`"pending_jobs":0`, `"actions":[]`} {
		if !strings.Contains(string(raw), k) {
			t.Fatalf("heartbeat body lacks %s: %s", k, raw)
		}
	}
	got, err := h.repo.GetByID(context.Background(), shared.MustIDFromString(s.id))
	if err != nil {
		t.Fatal(err)
	}
	if got.Protocol == nil || got.Protocol.Version != 2 || got.Protocol.UserAgent != "openctem-sdk-go/0.9.0 (openctemio-sensor/0.5.0)" ||
		got.Version != "0.5.0" || got.Hostname != "ci-01" {
		t.Fatalf("stored telemetry %+v version=%q host=%q", got.Protocol, got.Version, got.Hostname)
	}
}

func TestSensorV2Control_HeartbeatBodies(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "bodies")
	// Empty body is a valid heartbeat.
	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 200, "")
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", []byte(`{"status":`))
	h.want(resp, raw, 400, ingestProblem("invalid-request"))
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", []byte(`status=1`), "Content-Type", "text/plain")
	h.want(resp, raw, 415, ingestProblem("unsupported-media-type"))
	if resp.Header.Get("Accept") != "application/json" {
		t.Fatalf("415 Accept %q", resp.Header.Get("Accept"))
	}
	big := []byte(`{"message":"` + strings.Repeat("a", 1<<20) + `"}`)
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", big)
	h.want(resp, raw, 413, ingestProblem("content-too-large"))
}

func TestSensorV2Control_DisabledAndRevoked(t *testing.T) {
	h := newCtlHarness(t)
	ctx := context.Background()
	s := h.newSensor(h.tenantID, "paused")
	if _, err := h.db.ExecContext(ctx, `UPDATE sensors SET status = 'disabled' WHERE id = $1`, s.id); err != nil {
		t.Fatal(err)
	}
	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 200, "")
	hb := decodeAs[protov2.HeartbeatResponse](t, raw)
	if hb.Status != "paused" || len(hb.Actions) != 1 || hb.Actions[0] != "pause" {
		t.Fatalf("paused heartbeat %+v", hb)
	}
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/commands", nil)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))
	// hello stays reachable, so a paused sensor keeps negotiating v2.
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/hello", nil)
	h.want(resp, raw, 200, "")
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/suppressions", nil)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))

	r := h.newSensor(h.tenantID, "revoked")
	if _, err := h.db.ExecContext(ctx, `UPDATE sensors SET status = 'revoked' WHERE id = $1`, r.id); err != nil {
		t.Fatal(err)
	}
	resp, raw = h.call(r.key, http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))
	resp, raw = h.call("rda_not-a-key", http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))
	// A user token is not a sensor key; a sensor key is not a user token.
	resp, raw = h.call("", http.MethodPost, "/api/v2/sensor/heartbeat", nil, "Authorization", "Bearer "+h.jwtToken)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))
	ok := h.newSensor(h.tenantID, "ok")
	resp, _ = h.call(ok.key, http.MethodGet, "/api/v1/probe/", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sensor key on a user route: %d", resp.StatusCode)
	}
}

func TestSensorV2Control_CommandLifecycleIsIdempotent(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "worker")
	id := h.newCommand(h.tenantID, "")
	base := "/api/v2/sensor/commands/" + id

	// Transitions out of order are refused with the current state.
	resp, raw := h.call(s.key, http.MethodPost, base+"/start", nil)
	h.want(resp, raw, 409, sensorProblem("invalid-transition"))
	if p := decodeAs[protov2.Problem](t, raw); p.State != "pending" {
		t.Fatalf("state %q", p.State)
	}

	// The poll claims what it lists, with or without the capacity feature:
	// the claim by id that follows is a replay.
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/commands?limit=5", nil)
	h.want(resp, raw, 200, "")
	list := decodeAs[protov2.CommandList](t, raw)
	if len(list.Commands) != 1 || list.Commands[0].ID != id || list.Commands[0].SensorID == nil ||
		*list.Commands[0].SensorID != s.id || list.Commands[0].Status != "acknowledged" {
		t.Fatalf("poll %s", raw)
	}

	for _, step := range []struct {
		action, status string
		body           any
	}{
		{"claim", "acknowledged", nil},
		{"start", "running", nil},
		{"complete", "completed", map[string]any{"result": map[string]any{"findings": 2, "tool": "semgrep"}}},
	} {
		resp, raw = h.call(s.key, http.MethodPost, base+"/"+step.action, step.body)
		h.want(resp, raw, 200, "")
		c := decodeAs[protov2.Command](t, raw)
		if c.Status != step.status || c.SensorID == nil || *c.SensorID != s.id {
			t.Fatalf("%s: %s", step.action, raw)
		}
		// The same request again is a replay: 200, same state.
		resp, raw = h.call(s.key, http.MethodPost, base+"/"+step.action, step.body)
		h.want(resp, raw, 200, "")
		if c := decodeAs[protov2.Command](t, raw); c.Status != step.status {
			t.Fatalf("%s replay: %s", step.action, raw)
		}
	}
	// claim replay after start: no longer the current state.
	resp, raw = h.call(s.key, http.MethodPost, base+"/claim", nil)
	h.want(resp, raw, 409, sensorProblem("invalid-transition"))

	// A replay with keys in another order and other spacing is the same JSON.
	resp, raw = h.call(s.key, http.MethodPost, base+"/complete", []byte(`{ "result" : {"tool":"semgrep", "findings":2} }`))
	h.want(resp, raw, 200, "")
	resp, raw = h.call(s.key, http.MethodPost, base+"/complete", map[string]any{"result": map[string]any{"findings": 3}})
	h.want(resp, raw, 409, sensorProblem("transition-conflict"))
	resp, raw = h.call(s.key, http.MethodPost, base+"/fail", map[string]any{"error_message": "late"})
	h.want(resp, raw, 409, sensorProblem("invalid-transition"))
	if p := decodeAs[protov2.Problem](t, raw); p.State != "completed" {
		t.Fatalf("state %q", p.State)
	}
	// The poll no longer offers it.
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/commands", nil)
	h.want(resp, raw, 200, "")
	if l := decodeAs[protov2.CommandList](t, raw); len(l.Commands) != 0 {
		t.Fatalf("finished command still offered: %s", raw)
	}
}

func TestSensorV2Control_FailIsIdempotent(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "failer")
	id := h.newCommand(h.tenantID, s.id) // pinned: may be failed while pending
	base := "/api/v2/sensor/commands/" + id
	resp, raw := h.call(s.key, http.MethodPost, base+"/fail", map[string]any{"error_message": "scanner not installed"})
	h.want(resp, raw, 200, "")
	if c := decodeAs[protov2.Command](t, raw); c.Status != "failed" || c.ErrorMessage != "scanner not installed" {
		t.Fatalf("fail: %s", raw)
	}
	resp, raw = h.call(s.key, http.MethodPost, base+"/fail", map[string]any{"error_message": "scanner not installed"})
	h.want(resp, raw, 200, "")
	resp, raw = h.call(s.key, http.MethodPost, base+"/fail", map[string]any{"error_message": "something else"})
	h.want(resp, raw, 409, sensorProblem("transition-conflict"))
	resp, raw = h.call(s.key, http.MethodPost, base+"/claim", nil)
	h.want(resp, raw, 409, sensorProblem("invalid-transition"))
}

func TestSensorV2Control_CommandIsolation(t *testing.T) {
	h := newCtlHarness(t)
	a := h.newSensor(h.tenantID, "a")
	b := h.newSensor(h.tenantID, "b")
	other := h.newTenant()
	x := h.newSensor(other, "x")

	pinnedToB := h.newCommand(h.tenantID, b.id)
	unassigned := h.newCommand(h.tenantID, "")

	// Another sensor's command, another tenant's command, an unknown id: 404.
	for _, tc := range []struct {
		key, path string
	}{
		{a.key, "/api/v2/sensor/commands/" + pinnedToB + "/claim"},
		{x.key, "/api/v2/sensor/commands/" + unassigned + "/claim"},
		{a.key, "/api/v2/sensor/commands/" + strings.ToLower(shared.NewID().String()) + "/claim"},
	} {
		resp, raw := h.call(tc.key, http.MethodPost, tc.path, nil)
		h.want(resp, raw, 404, ingestProblem("command-not-found"))
	}
	resp, raw := h.call(a.key, http.MethodPost, "/api/v2/sensor/commands/not-a-uuid/claim", nil)
	h.want(resp, raw, 400, ingestProblem("invalid-id"))

	// b claims the unassigned command; it becomes b's and a sees 404.
	resp, raw = h.call(b.key, http.MethodPost, "/api/v2/sensor/commands/"+unassigned+"/claim", nil)
	h.want(resp, raw, 200, "")
	resp, raw = h.call(a.key, http.MethodPost, "/api/v2/sensor/commands/"+unassigned+"/claim", nil)
	h.want(resp, raw, 404, ingestProblem("command-not-found"))
	// The other tenant's sensor is never offered it.
	resp, raw = h.call(x.key, http.MethodGet, "/api/v2/sensor/commands", nil)
	h.want(resp, raw, 200, "")
	if l := decodeAs[protov2.CommandList](t, raw); len(l.Commands) != 0 {
		t.Fatalf("cross-tenant poll: %s", raw)
	}
}

func TestSensorV2Control_ExpiredCommand(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "late")
	id := h.newCommand(h.tenantID, "")
	if _, err := h.db.ExecContext(context.Background(), `UPDATE commands SET expires_at = NOW() - interval '1 minute' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/commands/"+id+"/claim", nil)
	h.want(resp, raw, 409, sensorProblem("invalid-transition"))
	if p := decodeAs[protov2.Problem](t, raw); p.State != "expired" {
		t.Fatalf("state %q", p.State)
	}
}

// Protocol v1 is retired: none of its sensor routes, nor the /api/v1/agents
// management redirect, is served any more, whatever the credential.
func TestSensorV2Control_ProtocolV1RoutesAreGone(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "v1")
	id := h.newCommand(h.tenantID, "")
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/agent/heartbeat"},
		{http.MethodPost, "/api/v1/agent/ingest"},
		{http.MethodGet, "/api/v1/agent/commands"},
		{http.MethodPost, "/api/v1/agent/commands/" + id + "/acknowledge"},
		{http.MethodGet, "/api/v1/agent/suppressions"},
		{http.MethodPost, "/api/v1/agent/credentials/ingest"},
		{http.MethodGet, "/api/v1/agents/"},
	} {
		resp, _ := h.call(s.key, c.method, c.path, nil)
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 404", c.method, c.path, resp.StatusCode)
		}
	}
	// The command was not touched through the old route.
	var status string
	if err := h.db.QueryRowContext(context.Background(), `SELECT status FROM commands WHERE id = $1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("command status %q after a v1 call, want pending", status)
	}
}

func TestSensorV2Control_Suppressions(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "gate")
	resp, raw := h.call(s.key, http.MethodGet, "/api/v2/sensor/suppressions", nil)
	h.want(resp, raw, 200, "")
	if string(bytes.TrimSpace(raw)) != `{"count":0,"rules":[]}` {
		t.Fatalf("suppressions %s", raw)
	}
	etag := resp.Header.Get("ETag")
	if len(etag) != 18 || etag[0] != '"' {
		t.Fatalf("ETag %q", etag)
	}
	resp, raw = h.call(s.key, http.MethodGet, "/api/v2/sensor/suppressions", nil, "If-None-Match", etag)
	if resp.StatusCode != http.StatusNotModified || len(raw) != 0 || resp.Header.Get("ETag") != etag {
		t.Fatalf("revalidation: %d %q", resp.StatusCode, raw)
	}
	resp, _ = h.call(s.key, http.MethodGet, "/api/v2/sensor/suppressions", nil, "If-None-Match", `"0000000000000000"`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stale tag: %d", resp.StatusCode)
	}
}

func TestSensorV2Control_FingerprintQueries(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "fp")
	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/fingerprints/check", map[string]any{"fingerprints": []string{}})
	h.want(resp, raw, 200, "")
	if string(bytes.TrimSpace(raw)) != `{"existing":[],"missing":[]}` {
		t.Fatalf("empty check %s", raw)
	}
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/fingerprints/check", map[string]any{"fingerprints": []string{"fp-a", "fp-b"}})
	h.want(resp, raw, 200, "")
	if c := decodeAs[protov2.FingerprintsCheckResponse](t, raw); len(c.Missing) != 2 || len(c.Existing) != 0 {
		t.Fatalf("check %s", raw)
	}
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/fingerprints/baseline-diff",
		map[string]any{"repository": "github.com/acme/app", "base_branch": "main", "fingerprints": []string{"fp-a"}})
	h.want(resp, raw, 200, "")
	if d := decodeAs[protov2.BaselineDiffResponse](t, raw); len(d.NewFingerprints) != 1 || d.PreExistingFingerprints == nil {
		t.Fatalf("baseline-diff %s", raw)
	}
	many := make([]string, protov2.DefaultMaxFingerprintsPerRequest+1)
	for i := range many {
		many[i] = "f"
	}
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/fingerprints/check", map[string]any{"fingerprints": many})
	h.want(resp, raw, 422, sensorProblem("too-many-items"))
	if p := decodeAs[protov2.Problem](t, raw); p.Limit == nil || *p.Limit != protov2.DefaultMaxFingerprintsPerRequest {
		t.Fatalf("limit %s", raw)
	}
}

func TestSensorV2Control_KeyRenewal(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSensor(h.tenantID, "renew")
	resp, raw := h.call(s.key, http.MethodPost, "/api/v2/sensor/keys", nil)
	h.want(resp, raw, 201, "")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control %q", resp.Header.Get("Cache-Control"))
	}
	k := decodeAs[protov2.KeyResponse](t, raw)
	if k.APIKey == "" || k.APIKey == s.key {
		t.Fatalf("new key %s", raw)
	}
	resp, raw = h.call(k.APIKey, http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 200, "")
	// Without a key TTL the presented key is replaced (as v1).
	resp, raw = h.call(s.key, http.MethodPost, "/api/v2/sensor/heartbeat", nil)
	h.want(resp, raw, 401, ingestProblem("unauthenticated"))
}

// A sensor sees only its own tenant's active (approved, unexpired) rules; a
// sensor of another tenant never sees them.
func TestSensorV2Control_SuppressionsOwnTenantOnly(t *testing.T) {
	h := newCtlHarness(t)
	other := h.newTenant()
	userID := shared.NewID().String()
	if _, err := h.db.ExecContext(context.Background(), `INSERT INTO users (id, email, name) VALUES ($1, $2, 'sup')`,
		userID, "sup-"+userID+"@openctem-test.local"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM suppression_rules WHERE requested_by = $1`, userID)
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, userID)
	})
	seed := func(tenantID, label string) {
		for _, rule := range []struct{ ruleID, status, expiry string }{
			{label + "-approved", "approved", "NOW() + interval '30 days'"},
			{label + "-pending", "pending", "NOW() + interval '30 days'"},
			{label + "-expired", "approved", "NOW() - interval '1 day'"},
		} {
			if _, err := h.db.ExecContext(context.Background(), `INSERT INTO suppression_rules
				(tenant_id, rule_id, tool_name, name, status, requested_by, expires_at)
				VALUES ($1, $2, 'semgrep', $2, $3, $4, `+rule.expiry+`)`, tenantID, rule.ruleID, rule.status, userID); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed(h.tenantID, "tenant-a")
	seed(other, "tenant-b")
	for _, c := range []struct{ tenant, want string }{{h.tenantID, "tenant-a-approved"}, {other, "tenant-b-approved"}} {
		s := h.newSensor(c.tenant, "sup")
		resp, raw := h.call(s.key, http.MethodGet, "/api/v2/sensor/suppressions", nil)
		h.want(resp, raw, 200, "")
		l := decodeAs[protov2.SuppressionList](t, raw)
		if l.Count != 1 || len(l.Rules) != 1 || l.Rules[0].RuleID != c.want {
			t.Fatalf("tenant %s sensor got %s, want only %s", c.tenant, raw, c.want)
		}
	}
}

// A sensor that polls without the capacity feature is not shown queued work
// it does not take: the poll claims for it, up to its free slots, and the
// rest stays queued for its peers. Another organization's sensor sees none
// of it.
func TestSensorV2Control_PollWithoutCapacityClaimsOnlyFreeSlots(t *testing.T) {
	h := newCtlHarness(t)
	a := h.newSensor(h.tenantID, "hoarder")
	b := h.newSensor(h.tenantID, "peer")
	x := h.newSensor(h.newTenant(), "stranger")
	for _, id := range []string{a.id, b.id} {
		if _, err := h.db.ExecContext(context.Background(), `UPDATE sensors SET max_concurrent_jobs = 2 WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	queued := map[string]bool{}
	for range 5 {
		queued[h.newCommand(h.tenantID, "")] = true
	}
	poll := func(s ctlSensor) []protov2.Command {
		t.Helper()
		resp, raw := h.call(s.key, http.MethodGet, "/api/v2/sensor/commands?limit=50", nil)
		h.want(resp, raw, 200, "")
		return decodeAs[protov2.CommandList](t, raw).Commands
	}
	if got := poll(x); len(got) != 0 {
		t.Fatalf("another organization's sensor was shown %d commands", len(got))
	}
	got := poll(a)
	if len(got) != 2 {
		t.Fatalf("poll listed %d commands to a sensor with 2 free slots", len(got))
	}
	for _, c := range got {
		if !queued[c.ID] || c.Status != "acknowledged" || c.SensorID == nil || *c.SensorID != a.id {
			t.Fatalf("listed command not claimed for the sensor: %+v", c)
		}
		delete(queued, c.ID)
	}
	// Polling again shows nothing more: its slots are full.
	if again := poll(a); len(again) != 0 {
		t.Fatalf("a full sensor was shown %d more commands", len(again))
	}
	// Nor can it take more by id.
	for id := range queued {
		resp, raw := h.call(a.key, http.MethodPost, "/api/v2/sensor/commands/"+id+"/claim", nil)
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("a full sensor claimed %s by id: %s", id, raw)
		}
	}
	// The peer gets the rest, up to its own slots.
	if peer := poll(b); len(peer) != 2 {
		t.Fatalf("peer got %d commands, want 2", len(peer))
	}
}
