package routes

// A shared sensor registers its manifest and config report on its own rows
// (docs/specs/shared-sensor-manifest.md): stored without an organization,
// never served to one, and changing nothing about the work or the secrets
// the sensor may get. Requires DATABASE_URL.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/tasksecret"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// confinedManifest is manifestBody of a sensor that says its sandbox is
// required, in use and enforces the network.
func confinedManifest() map[string]any {
	m := manifestBody("3.4.10")
	m["capabilities"] = []string{"validate", sensordom.CapabilityNetConfined}
	m["posture"] = map[string]any{"sandbox": map[string]any{"mode": sensordom.SandboxModeRequired, "sandboxed": true, "network_enforced": true}}
	return m
}

// sharedRows counts the manifest and config report rows of s, and those of
// them that name an organization.
func (h *ctlHarness) sharedRows(table string, s ctlSensor) (n, withTenant int) {
	h.t.Helper()
	q := map[string]string{
		"sensor_manifests":      `SELECT count(*), count(tenant_id) FROM sensor_manifests WHERE sensor_id = $1`,
		"sensor_config_reports": `SELECT count(*), count(tenant_id) FROM sensor_config_reports WHERE sensor_id = $1`,
	}[table]
	if err := h.db.QueryRowContext(context.Background(), q, s.id).Scan(&n, &withTenant); err != nil {
		h.t.Fatal(err)
	}
	return n, withTenant
}

func TestSharedSensorManifest_StoredOnItsOwnRows_DB(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSharedSensor("shared-manifest-" + shared.NewID().String()[24:])
	get := func() (*http.Response, []byte) {
		return h.call(s.key, http.MethodGet, protov2.PathPrefix+protov2.ManifestPath, nil)
	}

	resp, raw := get()
	h.want(resp, raw, http.StatusNotFound, sensorProblem("manifest-not-found"))

	first := h.putManifest(s, manifestBody("3.4.10"))
	if !first.Changed || !slices.Contains(first.Accepted.Tools, "semgrep") || slices.Contains(first.Accepted.Tools, "not-a-catalog-tool") {
		t.Fatalf("answer %+v", first)
	}
	again := h.putManifest(s, manifestBody("3.4.10"))
	if again.Changed || again.ManifestDigest != first.ManifestDigest {
		t.Fatalf("repeat answer %+v", again)
	}
	resp, raw = get()
	h.want(resp, raw, 200, "")
	if got := decodeAs[protov2.ManifestStateResponse](t, raw); got.ManifestDigest != first.ManifestDigest {
		t.Fatalf("state %+v", got)
	}
	if n, withTenant := h.sharedRows("sensor_manifests", s); n != 1 || withTenant != 0 {
		t.Fatalf("manifest rows %d, of which with an organization %d", n, withTenant)
	}

	report := h.putConfigReport(s, configReportBody("2026-10-05T10:00:00Z"))
	repeat := h.putConfigReport(s, configReportBody("2026-10-05T11:00:00Z"))
	if !report.Changed || repeat.Changed || repeat.ConfigReportDigest != report.ConfigReportDigest {
		t.Fatalf("config answers %+v %+v", report, repeat)
	}
	if n, withTenant := h.sharedRows("sensor_config_reports", s); n != 1 || withTenant != 0 {
		t.Fatalf("config rows %d, of which with an organization %d", n, withTenant)
	}
	stored, _, _, _ := h.configRow(s)
	if strings.Contains(stored, configCanary) {
		t.Fatalf("stored report keeps a setting value: %s", stored)
	}
	if d, health, _ := h.configPointers(s); d.String != report.ConfigReportDigest || health.String != "attention" {
		t.Fatalf("pointers %v %v", d, health)
	}
	// The stored digests ask for nothing.
	a := h.heartbeatActions(s, map[string]any{"status": "running", "manifest_digest": first.ManifestDigest,
		"config_report": map[string]any{"digest": report.ConfigReportDigest, "health": "attention"}})
	if slices.Contains(a, protov2.ActionSendManifest) || slices.Contains(a, protov2.ActionSendConfigReport) {
		t.Fatalf("actions %v", a)
	}

	// No organization got a tool or an event from it.
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM sensor_events WHERE sensor_id = $1`, s.id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("events %d %v", n, err)
	}
}

func TestSharedSensorManifest_LimitsAndOtherSensors_DB(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSharedSensor("shared-limits-" + shared.NewID().String()[24:])
	other := h.newSensor(h.tenantID, "shared-limits-other")

	for path, body := range map[string]func() map[string]any{
		protov2.ManifestPath:     func() map[string]any { return manifestBody("3.4.10") },
		protov2.ConfigReportPath: func() map[string]any { return configReportBody("2026-10-05T10:00:00Z") },
	} {
		big := body()
		big["padding"] = strings.Repeat("a", 2*sensordom.MaxManifestBytes)
		resp, raw := h.call(s.key, http.MethodPut, protov2.PathPrefix+path, big)
		h.want(resp, raw, http.StatusRequestEntityTooLarge, ingestProblem("content-too-large"))

		named := body()
		named["sensor_id"] = other.id
		resp, raw = h.call(s.key, http.MethodPut, protov2.PathPrefix+path, named)
		h.want(resp, raw, http.StatusForbidden, ingestProblem("scope-denied"))
		named["sensor_id"] = 42
		resp, raw = h.call(s.key, http.MethodPut, protov2.PathPrefix+path, named)
		h.want(resp, raw, http.StatusForbidden, ingestProblem("scope-denied"))
	}
	for _, table := range []string{"sensor_manifests", "sensor_config_reports"} {
		for _, row := range []ctlSensor{s, other} {
			if n, _ := h.sharedRows(table, row); n != 0 {
				t.Fatalf("%s: %d rows after refused bodies", table, n)
			}
		}
	}
	own := manifestBody("3.4.10")
	own["sensor_id"] = s.id
	h.putManifest(s, own)

	// Routes of an organization stay refused.
	resp, raw := h.call(s.key, http.MethodGet, protov2.PathPrefix+protov2.SuppressionsPath, nil)
	h.want(resp, raw, http.StatusForbidden, ingestProblem("scope-denied"))
}

// A shared sensor's posture is not read, by decision: a shared sensor that
// calls itself confined must not become eligible for provider-class
// secrets.
func TestSharedSensorManifest_PostureGivesNothing_DB(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSharedSensor("shared-posture-" + shared.NewID().String()[24:])
	h.putManifest(s, confinedManifest())

	got := h.load(s)
	if !slices.Contains(got.Reported.Capabilities, sensordom.CapabilityNetConfined) {
		t.Fatalf("capabilities %v: the test proves nothing", got.Reported.Capabilities)
	}
	if got.Posture != nil || tasksecret.Confined(got) {
		t.Fatalf("shared sensor posture %+v, confined %v", got.Posture, tasksecret.Confined(got))
	}

	// Nor is it stored.
	stored := func(id string) (posture sql.NullString) {
		t.Helper()
		if err := h.db.QueryRowContext(context.Background(),
			`SELECT manifest->>'posture' FROM sensor_manifests WHERE sensor_id = $1`, id).Scan(&posture); err != nil {
			t.Fatal(err)
		}
		return posture
	}
	if p := stored(s.id); p.Valid {
		t.Fatalf("shared sensor posture stored: %s", p.String)
	}

	// An organization's sensor is read as before.
	own := h.newSensor(h.tenantID, "own-posture")
	h.putManifest(own, confinedManifest())
	if p := stored(own.id); !p.Valid {
		t.Fatal("organization sensor posture not stored")
	}
	if got := h.load(own); got.Posture == nil || !tasksecret.Confined(got) {
		t.Fatalf("organization sensor posture %+v", got.Posture)
	}
}

// No organization route or read returns a shared sensor's manifest or report.
func TestSharedSensorManifest_NoOrganizationReadsIt_DB(t *testing.T) {
	h := newCtlHarness(t)
	m := newActivityRouteHarness(t)
	s := h.newSharedSensor("shared-hidden-" + shared.NewID().String()[24:])
	digest := h.putManifest(s, manifestBody("3.4.10")).ManifestDigest
	body := configReportBody("2026-11-06T08:00:00Z")
	body["checks"] = append(body["checks"].([]any), map[string]any{"id": "network.core_addresses", "status": "pass",
		"severity": "info", "code": "listed", "params": map[string]any{"gateways": map[string]any{"names": []string{"10.9.9.9"}}}})
	h.putConfigReport(s, body)

	admin := m.member(h.tenantID, "admin")
	for _, path := range []string{"/manifest", "/manifests", "/config-report", "/tool-settings"} {
		if got := m.expect(admin, http.MethodGet, "/api/v1/sensors/"+s.id+path, "", http.StatusNotFound); strings.Contains(got, digest) {
			t.Fatalf("%s: %s", path, got)
		}
	}
	if got := m.expect(admin, http.MethodGet, "/api/v1/sensors/core-addresses", "", http.StatusOK); strings.Contains(got, "10.9.9.9") || strings.Contains(got, s.id) {
		t.Fatalf("core addresses: %s", got)
	}

	ctx := context.Background()
	tenantID, id := shared.MustIDFromString(h.tenantID), shared.MustIDFromString(s.id)
	if _, err := h.repo.GetByTenantAndID(ctx, tenantID, id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("GetByTenantAndID: %v", err)
	}
	if v, err := h.repo.CurrentManifest(ctx, &tenantID, id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("CurrentManifest: %+v %v", v, err)
	}
	if vs, err := h.repo.ListManifests(ctx, &tenantID, id, 10); err != nil || len(vs) != 0 {
		t.Fatalf("ListManifests: %v %v", vs, err)
	}
	if all, err := h.repo.CurrentManifestsByTenant(ctx, tenantID); err != nil || all[id] != nil {
		t.Fatalf("CurrentManifestsByTenant: %v %v", all, err)
	}
	if v, err := h.repo.GetConfigReport(ctx, tenantID, id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("GetConfigReport: %+v %v", v, err)
	}
	checks, err := h.repo.ListConfigChecks(ctx, tenantID, "network.core_addresses", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if c.SensorID == id {
			t.Fatalf("ListConfigChecks: %+v", c)
		}
	}
}

// Registering, then heartbeating slim, leaves the sensor's work and relay
// eligibility as its full heartbeat left them: it opens no job and closes none.
func TestSharedSensorManifest_EligibilityUnchanged_DB(t *testing.T) {
	limits := testSharedLimits{}
	h := sharedHarness(t, limits)
	limits[h.tenantID] = -1
	s := h.newSharedSensor("shared-eligible-" + shared.NewID().String()[24:])
	h.setMaxJobs(s.id, 10)
	const relay = "feed.relay@1"
	// The manifest's projection counts an installed tool's name among the
	// capabilities (as for any sensor), so the heartbeat names it too.
	caps := []string{"sast", "shared.isolation@1", relay, uniqueTool()}
	tools := []any{map[string]any{"name": uniqueTool(), "installed": true}}
	h.heartbeatActions(s, map[string]any{"status": "running", "tools": tools, "capabilities": caps})

	type state struct {
		tools, caps string
		relay       bool
	}
	read := func() state {
		got := h.load(s)
		names := []string{}
		for _, t := range got.Reported.Tools {
			if t.Installed {
				names = append(names, t.Name)
			}
		}
		c := slices.Clone(got.Reported.Capabilities)
		slices.Sort(c)
		return state{strings.Join(names, ","), strings.Join(c, ","), got.HasCapability(relay)}
	}
	before := read()
	if !before.relay || before.tools != uniqueTool() {
		t.Fatalf("heartbeat state %+v", before)
	}

	// A claim takes the job, so each step claims a job of its own.
	// shared.isolation@1, which the shared claim requires, is not yet taken
	// from a sensor's report (reported_gates_test.go, notAcceptedYet), so the
	// test sets it on the row as the other shared claim tests do.
	claims := func(step string) {
		t.Helper()
		h.addIsolation(s)
		job := h.pendingSharedJob(h.tenantID, uniqueTool())
		if _, ok := idsOf(h.sharedClaim(s.key))[job]; !ok {
			t.Fatalf("%s: the shared job was not claimed", step)
		}
	}
	claims("before registration")

	body := manifestBody("3.4.10")
	body["capabilities"] = caps
	body["tools"] = tools
	digest := h.putManifest(s, body).ManifestDigest
	if got := read(); got != before {
		t.Fatalf("after registration %+v, before %+v", got, before)
	}
	h.heartbeatActions(s, map[string]any{"status": "running", "manifest_digest": digest})
	if got := read(); got != before {
		t.Fatalf("after a slim heartbeat %+v, before %+v", got, before)
	}

	claims("after registration")
	var manifest sql.NullString
	if err := h.db.QueryRowContext(context.Background(), `SELECT manifest_digest FROM sensors WHERE id = $1`, s.id).Scan(&manifest); err != nil || manifest.String != digest {
		t.Fatalf("manifest pointer %v %v", manifest, err)
	}
}

// addIsolation puts shared.isolation@1 on the sensor's stored list.
func (h *ctlHarness) addIsolation(s ctlSensor) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), `UPDATE sensors
		SET reported_capabilities = array_append(array_remove(reported_capabilities, 'shared.isolation@1'), 'shared.isolation@1')
		WHERE id = $1`, s.id); err != nil {
		h.t.Fatal(err)
	}
}

// The grant of a shared sensor is the upper bound of its capability list:
// what it registers or heartbeats beyond it is not in the list.
func TestSharedSensorManifest_GrantBoundsCapabilities_DB(t *testing.T) {
	h := newCtlHarness(t)
	s := h.newSharedSensor("shared-grant-" + shared.NewID().String()[24:])
	if _, err := h.db.ExecContext(context.Background(),
		`UPDATE sensor_grants SET capabilities = '{sast}' WHERE sensor_id = $1 AND tenant_id IS NULL`, s.id); err != nil {
		t.Fatal(err)
	}
	const relay = "feed.relay@1"
	body := manifestBody("3.4.10")
	body["capabilities"] = []string{"sast", "validate", relay}

	got := h.putManifest(s, body)
	if !slices.Equal(got.Accepted.Capabilities, []string{"sast"}) {
		t.Fatalf("accepted %v", got.Accepted.Capabilities)
	}
	check := func(step string) {
		t.Helper()
		a := h.load(s)
		if !slices.Equal(a.Reported.Capabilities, []string{"sast"}) || a.HasCapability(relay) {
			t.Fatalf("%s: capabilities %v", step, a.Reported.Capabilities)
		}
	}
	check("registered")
	h.heartbeatActions(s, map[string]any{"status": "running", "capabilities": []string{"sast", "validate", relay},
		"tools": []any{map[string]any{"name": "semgrep", "installed": true}}})
	check("heartbeat")
}

// A capability grant limits the work of a shared sensor. The features the
// platform reads about how it runs stay in the list, so it still gets the jobs
// its grant allows; a grant widened later counts at the next registration.
func TestSharedSensorManifest_GrantKeepsPlatformFeatures_DB(t *testing.T) {
	limits := testSharedLimits{}
	h := sharedHarness(t, limits)
	limits[h.tenantID] = -1
	s := h.newSharedSensor("shared-narrow-" + shared.NewID().String()[24:])
	h.setMaxJobs(s.id, 10)
	grant := func(value string) {
		t.Helper()
		if _, err := h.db.ExecContext(context.Background(),
			`UPDATE sensor_grants SET capabilities = $2::text[] WHERE sensor_id = $1 AND tenant_id IS NULL`,
			s.id, sql.NullString{String: value, Valid: value != ""}); err != nil {
			t.Fatal(err)
		}
	}
	grant("{sast}")
	const relay = "feed.relay@1"
	tool := uniqueTool()
	body := manifestBody("3.4.10")
	body["capabilities"] = []string{"sast", "shared.isolation@1", sensordom.CapabilityNetConfined, relay}
	body["tools"] = []any{map[string]any{"name": tool, "installed": true}}
	h.putManifest(s, body)

	got := h.load(s)
	if !slices.Contains(got.Reported.Capabilities, sensordom.CapabilityNetConfined) || got.HasCapability(relay) {
		t.Fatalf("capabilities %v", got.Reported.Capabilities)
	}
	h.addIsolation(s)
	job := h.pendingSharedJob(h.tenantID, tool)
	if _, ok := idsOf(h.sharedClaim(s.key))[job]; !ok {
		t.Fatal("a shared sensor with a capability grant was handed no job")
	}

	grant("")
	h.putManifest(s, body)
	if got := h.load(s); !got.HasCapability(relay) {
		t.Fatalf("after the grant was widened: capabilities %v", got.Reported.Capabilities)
	}
}
