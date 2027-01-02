package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/contract/secretref"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// "This platform" for Tenable.sc, through the real claim and the sealed
// fetch (docs/architecture/tenable-sc-connector.md): the Tenable.sc keys an
// organization entered are listed (connector_key c1) and delivered only to
// the installation's designated connector, for a connector job of an
// integration placed on this platform. Every other sensor, job and
// organization gets neither the ref nor the value, and no value reaches the
// payload, the raw answer, the audit trail or the logs.

const (
	ckAccess = "0123456789abcdef0123456789abcdef"
	ckSecret = "fedcba9876543210fedcba9876543210"
)

// designatedConnector is the installation's connector for one sensor of one
// organization (its designation is unit-tested in bundledconnector).
type designatedConnector struct {
	sensors  *postgres.SensorRepository
	tenantID shared.ID
	sensorID shared.ID
	closed   bool
}

func (d *designatedConnector) Sensor(ctx context.Context, tenantID shared.ID) (*sensordom.Sensor, error) {
	if d.closed {
		return nil, &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonNotOffered}
	}
	if !tenantID.Equals(d.tenantID) {
		return nil, &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonNotInstalled}
	}
	return d.sensors.GetByTenantAndID(ctx, tenantID, d.sensorID)
}

func (d *designatedConnector) IsBundled(_ context.Context, tenantID, sensorID shared.ID) bool {
	return !d.closed && tenantID.Equals(d.tenantID) && sensorID.Equals(d.sensorID)
}

// connectorGrant gives s the connector grant designation writes.
func (h *ctlHarness) connectorGrant(s ctlSensor) {
	h.t.Helper()
	h.trustSensor(s)
	if _, err := h.db.ExecContext(context.Background(), `UPDATE sensor_grants SET profile = 'custom',
		job_types = '{connector_sync,connector_scan}', tools = '{tenable_sc}', allow_credentials = true, tier_ceiling = 1,
		zone_ids = NULL WHERE sensor_id = $1`, s.id); err != nil {
		h.t.Fatal(err)
	}
}

func TestTaskSecrets_ConnectorKeyOnlyToTheDesignatedConnector(t *testing.T) {
	h := newCtlHarnessConfig(t, ctlHarnessConfig{secrets: true})
	ctx := context.Background()
	pdb := &postgres.DB{DB: h.db}
	tid, _ := shared.IDFromString(h.tenantID)

	platform := h.newSensor(h.tenantID, "platform-tenable-sc")
	platform.tools = []string{"tenable_sc"}
	h.verifyTools(platform)
	h.connectorGrant(platform)
	own := h.newSensor(h.tenantID, "own-tenable-sc")
	own.tools = []string{"tenable_sc"}
	h.verifyTools(own)
	h.connectorGrant(own)
	pkey, okey := h.keyBind(platform, h.tenantID), h.keyBind(own, h.tenantID)

	enc, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := enc.EncryptString(`{"access_key":"` + ckAccess + `","secret_key":"` + ckSecret + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	intRepo := postgres.NewIntegrationRepository(pdb)
	newIntg := func(name string, cfg map[string]any, creds string) *integration.Integration {
		i := integration.NewIntegration(shared.NewID(), tid, name, integration.CategorySecurity, integration.ProviderTenable, integration.AuthTypeAPIKey)
		i.SetConfig(cfg)
		if creds != "" {
			i.SetBaseURL("https://sc.example.com")
			i.SetCredentials(creds)
		}
		if err := intRepo.Create(ctx, i); err != nil {
			t.Fatalf("create integration: %v", err)
		}
		return i
	}
	placed := newIntg("sc-platform", map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "placement": "platform",
		"repositories": []any{5.0}}, stored)
	ownIntg := newIntg("sc-own", map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "sensor_id": own.id,
		"instance": "sc-prod"}, "")

	sid, _ := shared.IDFromString(platform.id)
	sensors := postgres.NewSensorRepository(pdb)
	des := &designatedConnector{sensors: sensors, tenantID: tid, sensorID: sid}
	tsc := tenablesc.NewService(intRepo, sensors, postgres.NewCommandRepository(pdb), postgres.NewFindingRepository(pdb), nil, logger.NewNop())
	tsc.SetBundledConnector(des, enc)
	h.secrets.SetConnectorKeys(tsc)

	// The platform placement's sync: pinned to the designated connector,
	// endpoint in the payload, connector_key c1 listed at claim.
	res, err := tsc.RequestSync(ctx, tid, placed.ID(), tenablesc.TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, raw := h.signedDo(pkey, http.MethodGet, "/api/v2/sensor/commands?limit=10", nil, protov2.HeaderSensorFeatures, protov2.FeatureCapacity)
	h.want(resp, raw, http.StatusOK, "")
	got := decodeAs[protov2.CommandList](t, raw).Commands
	if len(got) != 1 || got[0].ID != res.CommandID.String() {
		t.Fatalf("claim: %s", raw)
	}
	noValues(t, "the job payload", string(got[0].Payload), ckAccess, ckSecret)
	set := secretsOf(t, got[0].Payload)
	c1, ok := set.Lookup("c1")
	if !ok || c1.Kind != secretref.KindConnectorKey || c1.Class != secretref.ClassTarget || c1.Ref != placed.ID().String() ||
		c1.Consumer != secretref.ConsumerConnector || !c1.Required || c1.Local != secretref.LocalNever {
		t.Fatalf("job secrets: %+v", set)
	}
	var p tenablesc.SyncPayload
	if err := json.Unmarshal(got[0].Payload, &p); err != nil || p.Endpoint == nil || p.Endpoint.URL != "https://sc.example.com" {
		t.Fatalf("endpoint: %+v %v", p.Endpoint, err)
	}
	epoch := int64(got[0].LeaseEpoch)
	f := h.fetchSecrets(pkey, platform.id, got[0].ID, epoch, "c1")
	if f.resp.StatusCode != http.StatusOK {
		t.Fatalf("designated connector's fetch: %d %s", f.resp.StatusCode, f.raw)
	}
	if err := f.ans.Check(set, got[0].ID, epoch, []string{"c1"}, f.ans.IssuedAt); err != nil {
		t.Fatalf("answer fails the sensor's check: %v", err)
	}
	if v := f.value(t, "c1"); !strings.Contains(v, ckAccess) || !strings.Contains(v, ckSecret) {
		t.Fatalf("value: %s", v)
	}
	noValues(t, "the raw answer", string(f.raw), ckAccess, ckSecret)

	// The organization's own connector: its job carries no secrets member
	// (released connectors decode strictly) and its fetch of c1 is refused.
	if _, err := tsc.RequestSync(ctx, tid, ownIntg.ID(), tenablesc.TriggerManual, nil); err != nil {
		t.Fatal(err)
	}
	resp, raw = h.signedDo(okey, http.MethodGet, "/api/v2/sensor/commands?limit=10", nil, protov2.HeaderSensorFeatures, protov2.FeatureCapacity)
	h.want(resp, raw, http.StatusOK, "")
	ownJobs := decodeAs[protov2.CommandList](t, raw).Commands
	if len(ownJobs) != 1 || strings.Contains(string(ownJobs[0].Payload), `"secrets"`) {
		t.Fatalf("own connector's job: %s", raw)
	}
	if f := h.fetchSecrets(okey, own.id, ownJobs[0].ID, int64(ownJobs[0].LeaseEpoch), "c1"); f.resp.StatusCode == http.StatusOK {
		t.Fatal("a sensor other than the designated connector fetched a connector key")
	}
	// Another sensor cannot fetch the designated connector's job either.
	if f := h.fetchSecrets(okey, own.id, got[0].ID, epoch, "c1"); f.resp.StatusCode == http.StatusOK {
		t.Fatal("another sensor fetched the designated connector's key")
	}

	// A sensor of another organization asking with this job's id is refused,
	// and its own organization's log says so.
	otherTenant := h.newTenant()
	stranger := h.newSensor(otherTenant, "stranger-tenable-sc")
	stranger.tools = []string{"tenable_sc"}
	h.verifyTools(stranger)
	h.connectorGrant(stranger)
	skey := h.keyBind(stranger, otherTenant)
	if f := h.fetchSecrets(skey, stranger.id, got[0].ID, epoch, "c1"); f.resp.StatusCode == http.StatusOK {
		t.Fatal("another organization's sensor fetched the connector key")
	}
	var refused int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'secret.refused'`,
		otherTenant).Scan(&refused); err != nil || refused == 0 {
		t.Fatalf("the refusal is not audited: %d %v", refused, err)
	}

	// The connector no longer offered: a second fetch of the same claim gets
	// nothing.
	des.closed = true
	again := h.fetchSecrets(pkey, platform.id, got[0].ID, epoch, "c1")
	if again.resp.StatusCode == http.StatusOK && again.missing("c1") != secretref.MissingNotTrusted {
		t.Fatalf("no longer offered: %d %s", again.resp.StatusCode, again.raw)
	}

	// Audit and logs name refs, never values.
	var events string
	if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(string_agg(action || ' ' || metadata::text || ' ' || COALESCE(message, ''), E'\n'), '')
		FROM audit_logs WHERE tenant_id = $1`, h.tenantID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(events, "secret.delivered") {
		t.Fatalf("delivery not audited: %s", events)
	}
	noValues(t, "the audit trail", events, ckAccess, ckSecret)
	noValues(t, "the logs", h.logs.String(), ckAccess, ckSecret)
}
