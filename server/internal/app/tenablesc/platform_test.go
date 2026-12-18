package tenablesc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/contract/secretref"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const testCA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"

type fakeBundled struct {
	sensor *sensordom.Sensor
	err    error
}

func (f *fakeBundled) Sensor(_ context.Context, tenantID shared.ID) (*sensordom.Sensor, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.sensor == nil || !f.sensor.TenantID.Equals(tenantID) {
		return nil, &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonNotInstalled}
	}
	return f.sensor, nil
}

func (f *fakeBundled) IsBundled(_ context.Context, tenantID, sensorID shared.ID) bool {
	return f.err == nil && f.sensor != nil && f.sensor.ID == sensorID && f.sensor.TenantID.Equals(tenantID)
}

type fakeDecrypter struct{ fail bool }

func (f fakeDecrypter) DecryptString(c string) (string, error) {
	if f.fail {
		return "", errors.New("cannot decrypt")
	}
	return strings.TrimPrefix(c, "enc:"), nil
}

const testKeys = `{"access_key":"0123456789abcdef0123456789abcdef","secret_key":"fedcba9876543210fedcba9876543210"}`

// platformEnv is newEnv with the installation's own connector and an
// integration placed on this platform.
type platformEnv struct {
	*env
	bundled *fakeBundled
	pintg   *integration.Integration
	conn    *sensordom.Sensor
}

func newPlatformEnv(t *testing.T) *platformEnv {
	t.Helper()
	e := newEnv(t)
	conn := connectorSensor(e.tenant, ToolName)
	e.sensors.rows[conn.ID] = conn
	b := &fakeBundled{sensor: conn}
	e.svc.SetBundledConnector(b, fakeDecrypter{})
	i := integration.NewIntegration(shared.NewID(), e.tenant, "sc-platform", integration.CategorySecurity,
		integration.ProviderTenable, integration.AuthTypeAPIKey)
	i.SetConfig(map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "placement": "platform",
		"ca_pem": testCA, "repositories": []any{5.0}, "allow_scans": true, "scan_policies": []any{1000003.0},
		"scan_repositories": []any{5.0}, "scan_zones": []any{0.0, 2.0}})
	i.SetBaseURL("https://sc.example.com")
	i.SetCredentials("enc:" + testKeys)
	e.ints.rows[i.ID()] = i
	return &platformEnv{env: e, bundled: b, pintg: i, conn: conn}
}

func TestParsePlatformPlacement(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "placement": "platform", "repositories": []any{5.0}}
	}
	cc, err := ParseConnectorConfigMap(base())
	if err != nil || !cc.Platform() || !cc.SensorID.IsZero() || cc.Instance != "" || len(cc.Repositories) != 1 {
		t.Fatalf("%+v %v", cc, err)
	}
	for name, mod := range map[string]func(map[string]any){
		"sensor_id set":           func(m map[string]any) { m["sensor_id"] = shared.NewID().String() },
		"no repositories":         func(m map[string]any) { delete(m, "repositories") },
		"scans without policies":  func(m map[string]any) { m["allow_scans"] = true },
		"not a CA":                func(m map[string]any) { m["ca_pem"] = "hello" },
		"negative repository":     func(m map[string]any) { m["repositories"] = []any{-1.0} },
		"unknown placement":       func(m map[string]any) { m["placement"] = "cloud" },
		"zero repository":         func(m map[string]any) { m["repositories"] = []any{0.0} },
		"zones not a list":        func(m map[string]any) { m["scan_zones"] = "2" },
		"allow_scans not boolean": func(m map[string]any) { m["allow_scans"] = "yes" },
	} {
		m := base()
		mod(m)
		if _, err := ParseConnectorConfigMap(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// SECURITY: the address an organization enters may be private, never a
// loopback, link-local (metadata), CGNAT, multicast or unspecified literal,
// and always https without user, query or fragment.
func TestValidateEndpointURL(t *testing.T) {
	for _, ok := range []string{"https://sc.example.com", "https://10.44.0.5", "https://10.44.0.5:8443", "https://[fd00::5]"} {
		if err := ValidateEndpointURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://sc.example.com", "https://u:p@sc.example.com", "https://sc.example.com/?x=1",
		"https://127.0.0.1", "https://169.254.169.254", "https://100.64.1.1", "https://0.0.0.0", "https://[::1]",
		"https://224.0.0.1", "sc.example.com", ""} {
		if err := ValidateEndpointURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// A sync of an integration placed on this platform goes to the
// installation's connector with the endpoint in the signed payload and no
// instance; it is refused, with no command, when "This platform" is not
// available (several organizations).
func TestPlatformSync(t *testing.T) {
	e := newPlatformEnv(t)
	res, err := e.svc.RequestSync(context.Background(), e.tenant, e.pintg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := e.cmds.rows[res.CommandID]
	if cmd.SensorID == nil || *cmd.SensorID != e.conn.ID {
		t.Fatalf("pinned to %v, want the installation's connector", cmd.SensorID)
	}
	var p SyncPayload
	if err := json.Unmarshal(cmd.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Instance != "" || p.Endpoint == nil || p.Endpoint.URL != "https://sc.example.com" || p.Endpoint.CAPEM != testCA ||
		len(p.Endpoint.Repositories) != 1 || len(p.Endpoint.Operations) != 2 {
		t.Fatalf("payload %+v endpoint %+v", p, p.Endpoint)
	}
	if strings.Contains(string(cmd.Payload), "0123456789abcdef") {
		t.Fatal("the keys are in the command payload")
	}

	several := newPlatformEnv(t)
	several.bundled.err = &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonSeveralOrganizations}
	_, err = several.svc.RequestSync(context.Background(), several.tenant, several.pintg.ID(), TriggerManual, nil)
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != "PLATFORM_CONNECTOR_UNAVAILABLE" || len(several.cmds.rows) != 0 {
		t.Fatalf("several organizations: %v, %d commands", err, len(several.cmds.rows))
	}
	// Without the bundled connector wired, the placement is refused.
	unwired := newEnv(t)
	unwired.ints.rows[e.pintg.ID()] = e.pintg
	if _, err := unwired.svc.RequestSync(context.Background(), e.tenant, e.pintg.ID(), TriggerManual, nil); err == nil {
		t.Fatal("a platform placement synced without the installation's connector")
	}
}

// SECURITY: the connector key ref and value exist only for a connector job
// of an integration placed on this platform, claimed by the designated
// connector of the job's organization.
func TestConnectorKeyGate(t *testing.T) {
	e := newPlatformEnv(t)
	ctx := context.Background()
	res, err := e.svc.RequestSync(ctx, e.tenant, e.pintg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := e.cmds.rows[res.CommandID]
	id, ok := e.svc.ConnectorKeyFor(ctx, cmd, e.conn.ID)
	if !ok || id != e.pintg.ID().String() {
		t.Fatalf("designated connector: %q %v", id, ok)
	}
	v, reason := e.svc.ConnectorKeyValue(ctx, cmd, e.conn.ID, id)
	if reason != "" || string(v) != testKeys {
		t.Fatalf("value %q reason %q", v, reason)
	}

	// Another sensor of the organization (its own connector) gets nothing.
	if _, ok := e.svc.ConnectorKeyFor(ctx, cmd, e.sensorID); ok {
		t.Fatal("a sensor other than the designated connector got the ref")
	}
	if _, reason := e.svc.ConnectorKeyValue(ctx, cmd, e.sensorID, id); reason != secretref.MissingNotTrusted {
		t.Fatalf("other sensor's fetch: %q", reason)
	}
	// The same command read in another organization finds no integration.
	other := *cmd
	other.TenantID = shared.NewID()
	if _, ok := e.svc.ConnectorKeyFor(ctx, &other, e.conn.ID); ok {
		t.Fatal("a command of another organization got the ref")
	}
	// Not a connector job, or an integration with a connector of its own.
	scan := *cmd
	scan.Type = command.CommandTypeScan
	if _, ok := e.svc.ConnectorKeyFor(ctx, &scan, e.conn.ID); ok {
		t.Fatal("a scan job got the ref")
	}
	own, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.ConnectorKeyFor(ctx, e.cmds.rows[own.CommandID], e.sensorID); ok {
		t.Fatal("a connector of the organization's own got a connector_key ref")
	}
	// Asked for another integration id than the job's.
	if _, reason := e.svc.ConnectorKeyValue(ctx, cmd, e.conn.ID, shared.NewID().String()); reason != secretref.MissingNotTrusted {
		t.Fatalf("another integration's key: %q", reason)
	}
	// Several organizations: the gate closes.
	e.bundled.err = &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonSeveralOrganizations}
	if _, ok := e.svc.ConnectorKeyFor(ctx, cmd, e.conn.ID); ok {
		t.Fatal("the gate stayed open with several organizations")
	}
}

func TestConnectorKeyValue_Missing(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		mod  func(e *platformEnv)
		want string
	}{
		"undecryptable": {func(e *platformEnv) { e.svc.SetBundledConnector(e.bundled, fakeDecrypter{fail: true}) }, secretref.MissingUndecryptable},
		"not set":       {func(e *platformEnv) { e.pintg.SetCredentials("") }, secretref.MissingNotSet},
		"not a key":     {func(e *platformEnv) { e.pintg.SetCredentials(`enc:{"token":"x"}`) }, secretref.MissingNotSet},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPlatformEnv(t)
			res, err := e.svc.RequestSync(ctx, e.tenant, e.pintg.ID(), TriggerManual, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.mod(e)
			v, reason := e.svc.ConnectorKeyValue(ctx, e.cmds.rows[res.CommandID], e.conn.ID, e.pintg.ID().String())
			if reason != c.want || v != nil {
				t.Fatalf("reason %q value %q, want %q", reason, v, c.want)
			}
		})
	}
}

func TestPlatformScanAllowed(t *testing.T) {
	cc := ConnectorConfig{AllowScans: true, ScanPolicies: []int{1000003}, ScanRepositories: []int{5}, ScanZones: []int{2}}
	ok := ScanConfig{PolicyID: 1000003, RepositoryID: 5, ZoneID: 2}
	if err := platformScanAllowed(cc, ok); err != nil {
		t.Fatal(err)
	}
	for name, sc := range map[string]ScanConfig{
		"policy":     {PolicyID: 9, RepositoryID: 5},
		"repository": {PolicyID: 1000003, RepositoryID: 7},
		"zone":       {PolicyID: 1000003, RepositoryID: 5, ZoneID: 3},
		"rotation":   {PolicyID: 1000003, RepositoryID: 5, rotation: true},
	} {
		if err := platformScanAllowed(cc, sc); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	if err := platformScanAllowed(ConnectorConfig{}, ok); err == nil {
		t.Error("scans allowed without allow_scans")
	}
}

func TestValidatePlatformPlacement(t *testing.T) {
	ctx := context.Background()
	e := newPlatformEnv(t)
	keys := testKeys
	if err := e.svc.ValidatePlatformPlacement(ctx, e.tenant, "https://sc.example.com", &keys); err != nil {
		t.Fatal(err)
	}
	bad := `{"access_key":"a; secretkey=x","secret_key":"b"}`
	if err := e.svc.ValidatePlatformPlacement(ctx, e.tenant, "https://sc.example.com", &bad); err == nil ||
		strings.Contains(err.Error(), "secretkey=x") {
		t.Fatalf("bad keys: %v", err)
	}
	if err := e.svc.ValidatePlatformPlacement(ctx, e.tenant, "https://127.0.0.1", nil); err == nil {
		t.Fatal("loopback address accepted")
	}
	// Offline is still saved; several organizations is not.
	e.bundled.err = &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonOffline}
	if err := e.svc.ValidatePlatformPlacement(ctx, e.tenant, "https://sc.example.com", nil); err != nil {
		t.Fatalf("offline: %v", err)
	}
	e.bundled.err = &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonSeveralOrganizations}
	if err := e.svc.ValidatePlatformPlacement(ctx, e.tenant, "https://sc.example.com", nil); err == nil {
		t.Fatal("several organizations: accepted")
	}
}
