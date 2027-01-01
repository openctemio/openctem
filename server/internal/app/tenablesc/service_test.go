package tenablesc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// ---- fakes (tenant-scoped like the real repositories) ----

type fakeIntegrations struct {
	rows    map[shared.ID]*integration.Integration
	updates int
}

func (f *fakeIntegrations) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*integration.Integration, error) {
	i, ok := f.rows[id]
	if !ok || i.TenantID() != tenantID {
		return nil, integration.ErrIntegrationNotFound
	}
	return i, nil
}

func (f *fakeIntegrations) RecordSync(_ context.Context, i *integration.Integration, _ string) error {
	f.updates++
	f.rows[i.ID()] = i
	return nil
}

type fakeSensors struct {
	rows map[shared.ID]*sensordom.Sensor
}

func (f *fakeSensors) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error) {
	s, ok := f.rows[id]
	if !ok || s.TenantID == nil || *s.TenantID != tenantID {
		return nil, shared.ErrNotFound
	}
	return s, nil
}

type fakeCommands struct {
	rows map[shared.ID]*command.Command
}

func (f *fakeCommands) Create(_ context.Context, c *command.Command) error {
	f.rows[c.ID] = c
	return nil
}

func (f *fakeCommands) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*command.Command, error) {
	c, ok := f.rows[id]
	if !ok || c.TenantID != tenantID {
		return nil, shared.ErrNotFound
	}
	return c, nil
}

type fakeReports struct {
	reports map[shared.ID][]ingestreport.CoverageReport
}

func (f *fakeReports) CommandCoverage(_ context.Context, _, commandID shared.ID) (*ingestreport.CommandCoverage, error) {
	return &ingestreport.CommandCoverage{Reports: f.reports[commandID]}, nil
}

type fakeClaimer struct {
	win   bool
	calls int
}

func (f *fakeClaimer) ClaimSyncDue(context.Context, shared.ID, shared.ID, *time.Time, time.Time) (bool, error) {
	f.calls++
	return f.win, nil
}

type env struct {
	svc      *Service
	ints     *fakeIntegrations
	sensors  *fakeSensors
	cmds     *fakeCommands
	reports  *fakeReports
	tenant   shared.ID
	sensorID shared.ID
	intg     *integration.Integration
	now      time.Time
}

func connectorSensor(tenant shared.ID, tools ...string) *sensordom.Sensor {
	t := tenant
	s := &sensordom.Sensor{ID: shared.NewID(), TenantID: &t, Status: sensordom.SensorStatusActive}
	reported := make([]sensordom.ReportedTool, 0, len(tools))
	for _, name := range tools {
		reported = append(reported, sensordom.ReportedTool{Name: name, Installed: true})
	}
	s.Reported.Tools = reported
	return s
}

func connectorIntegration(tenant, sensorID shared.ID, extra map[string]any) *integration.Integration {
	i := integration.NewIntegration(shared.NewID(), tenant, "sc", integration.CategorySecurity,
		integration.ProviderTenable, integration.AuthTypeAPIKey)
	cfg := map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "sensor_id": sensorID.String(), "instance": "sc-prod"}
	for k, v := range extra {
		cfg[k] = v
	}
	i.SetConfig(cfg)
	return i
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{
		ints:    &fakeIntegrations{rows: map[shared.ID]*integration.Integration{}},
		sensors: &fakeSensors{rows: map[shared.ID]*sensordom.Sensor{}},
		cmds:    &fakeCommands{rows: map[shared.ID]*command.Command{}},
		reports: &fakeReports{reports: map[shared.ID][]ingestreport.CoverageReport{}},
		tenant:  shared.NewID(),
		now:     time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC),
	}
	sn := connectorSensor(e.tenant, ToolName, "nuclei")
	e.sensorID = sn.ID
	e.sensors.rows[sn.ID] = sn
	e.intg = connectorIntegration(e.tenant, sn.ID, nil)
	e.ints.rows[e.intg.ID()] = e.intg
	e.svc = NewService(e.ints, e.sensors, e.cmds, e.reports, nil, logger.NewNop())
	e.svc.now = func() time.Time { return e.now }
	return e
}

// ---- config ----

func TestParseConnectorConfigMap(t *testing.T) {
	sid := shared.NewID().String()
	base := func() map[string]any {
		return map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "sensor_id": sid}
	}
	ok, err := ParseConnectorConfigMap(base())
	if err != nil || ok.Instance != "default" || ok.MinSeverity != DefaultMinSeverity || ok.FullSyncDays != DefaultFullSyncDays {
		t.Fatalf("defaults: %+v %v", ok, err)
	}
	cases := map[string]func(map[string]any){
		"nessus_pro engine":   func(m map[string]any) { m["engine"] = "nessus_pro" },
		"direct mode":         func(m map[string]any) { m["execution_mode"] = "direct" },
		"no sensor":           func(m map[string]any) { delete(m, "sensor_id") },
		"bad sensor":          func(m map[string]any) { m["sensor_id"] = "nope" },
		"bad instance":        func(m map[string]any) { m["instance"] = "../etc" },
		"severity range":      func(m map[string]any) { m["min_severity"] = float64(5) },
		"full days range":     func(m map[string]any) { m["full_sync_days"] = float64(0) },
		"repositories shape":  func(m map[string]any) { m["repositories"] = "5" },
		"repository negative": func(m map[string]any) { m["repositories"] = []any{float64(-1)} },
		"unknown engine":      func(m map[string]any) { m["engine"] = "tenable_io" },
	}
	for name, mut := range cases {
		m := base()
		mut(m)
		if _, err := ParseConnectorConfigMap(m); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: want a validation error, got %v", name, err)
		}
	}
	if !ok.AssetsInScope {
		t.Fatal("assets_in_scope defaults to on")
	}
	off := base()
	off["assets_in_scope"] = false
	if cc, err := ParseConnectorConfigMap(off); err != nil || cc.AssetsInScope {
		t.Fatalf("assets_in_scope off: %+v %v", cc, err)
	}
	bad := base()
	bad["assets_in_scope"] = "yes"
	if _, err := ParseConnectorConfigMap(bad); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("assets_in_scope must be a boolean: %v", err)
	}
	m := base()
	m["repositories"] = []any{float64(5), float64(7), float64(5)}
	m["min_severity"] = float64(0)
	cc, err := ParseConnectorConfigMap(m)
	if err != nil || len(cc.Repositories) != 2 || cc.MinSeverity != 0 {
		t.Fatalf("repositories dedup / info severity: %+v %v", cc, err)
	}
}

func TestSyncWindow(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	cfg := ConnectorConfig{FullSyncDays: 7}
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }

	if m, _ := syncWindow(SyncState{}, cfg, now); m != ModeFull {
		t.Fatal("first sync must be full")
	}
	m, w := syncWindow(SyncState{LastSuccessfulSync: ago(30 * time.Hour), LastFullSync: ago(48 * time.Hour)}, cfg, now)
	if m != ModeIncremental || w != 3 {
		t.Fatalf("30h gap: %s %d, want incremental 3 (2 days + 1 overlap)", m, w)
	}
	if m, w := syncWindow(SyncState{LastSuccessfulSync: ago(time.Minute), LastFullSync: ago(time.Hour)}, cfg, now); m != ModeIncremental || w != 2 {
		t.Fatalf("1m gap: %s %d", m, w)
	}
	if m, _ := syncWindow(SyncState{LastSuccessfulSync: ago(time.Hour), LastFullSync: ago(8 * 24 * time.Hour)}, cfg, now); m != ModeFull {
		t.Fatal("stale full sync must trigger a full sync")
	}
}

// ---- request ----

func TestRequestSync_QueuesPinnedCommand(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.RequestSync(context.Background(), e.tenant, e.intg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := e.cmds.rows[res.CommandID]
	if cmd == nil || cmd.Type != command.CommandTypeConnectorSync || cmd.TenantID != e.tenant {
		t.Fatalf("command %+v", cmd)
	}
	if cmd.SensorID == nil || *cmd.SensorID != e.sensorID {
		t.Fatal("command must be pinned to the integration's sensor")
	}
	if cmd.ExpiresAt == nil || !cmd.ExpiresAt.Equal(e.now.Add(SyncCommandTTL)) {
		t.Fatalf("expiry %v", cmd.ExpiresAt)
	}
	var p SyncPayload
	if err := json.Unmarshal(cmd.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Scanner != ToolName || p.Instance != "sc-prod" || p.Mode != ModeFull || p.IntegrationID != e.intg.ID().String() || p.MinSeverity != 1 {
		t.Fatalf("payload %+v", p)
	}
	// No credential or URL ever travels in the payload.
	var raw map[string]any
	_ = json.Unmarshal(cmd.Payload, &raw)
	for _, k := range []string{"url", "base_url", "access_key", "secret_key", "credentials"} {
		if _, ok := raw[k]; ok {
			t.Fatalf("payload carries %q", k)
		}
	}
	if State(e.intg).OpenCommandID != res.CommandID.String() {
		t.Fatal("open command not recorded")
	}

	// A second request returns the open one.
	again, err := e.svc.RequestSync(context.Background(), e.tenant, e.intg.ID(), TriggerManual, nil)
	if err != nil || !again.AlreadyOpen || again.CommandID != res.CommandID || len(e.cmds.rows) != 1 {
		t.Fatalf("second request: %+v %v (commands %d)", again, err, len(e.cmds.rows))
	}
}

func TestRequestSync_CrossTenantAndRefusals(t *testing.T) {
	ctx := context.Background()

	t.Run("another tenant's integration is not found", func(t *testing.T) {
		e := newEnv(t)
		_, err := e.svc.RequestSync(ctx, shared.NewID(), e.intg.ID(), TriggerManual, nil)
		if !errors.Is(err, shared.ErrNotFound) || len(e.cmds.rows) != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("another tenant's sensor is refused", func(t *testing.T) {
		e := newEnv(t)
		foreign := connectorSensor(shared.NewID(), ToolName)
		e.sensors.rows[foreign.ID] = foreign
		e.intg.SetConfig(connectorIntegration(e.tenant, foreign.ID, nil).Config())
		_, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
		if !errors.Is(err, shared.ErrValidation) || len(e.cmds.rows) != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a platform sensor is refused", func(t *testing.T) {
		e := newEnv(t)
		e.sensors.rows[e.sensorID].Scope = sensordom.ScopeInstance
		_, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
		if !errors.Is(err, ErrPlatformSensor) || len(e.cmds.rows) != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a sensor without the connector is refused", func(t *testing.T) {
		e := newEnv(t)
		e.sensors.rows[e.sensorID].Reported.Tools = []sensordom.ReportedTool{{Name: "nuclei", Installed: true}}
		_, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
		if !errors.Is(err, ErrSensorUnavailable) || len(e.cmds.rows) != 0 {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("an inactive sensor is refused", func(t *testing.T) {
		e := newEnv(t)
		e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusDisabled
		if _, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil); !errors.Is(err, ErrSensorUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a disabled integration does not sync", func(t *testing.T) {
		e := newEnv(t)
		e.intg.SetStatus(integration.StatusDisabled)
		if _, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil); !errors.Is(err, ErrDisabled) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a non-connector integration is not handled", func(t *testing.T) {
		e := newEnv(t)
		e.intg.SetConfig(map[string]any{"engine": "nessus_pro", "execution_mode": "sensor"})
		if _, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil); !errors.Is(err, ErrNotConnector) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestValidateConnector(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.svc.ValidateConnector(ctx, e.tenant, e.intg.Config()); err != nil {
		t.Fatalf("own sensor: %v", err)
	}
	if err := e.svc.ValidateConnector(ctx, shared.NewID(), e.intg.Config()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("other tenant: %v", err)
	}
	e.sensors.rows[e.sensorID].Scope = sensordom.ScopeInstance
	if err := e.svc.ValidateConnector(ctx, e.tenant, e.intg.Config()); !errors.Is(err, ErrPlatformSensor) {
		t.Fatalf("platform sensor: %v", err)
	}
}

// ---- reconcile ----

func complete(t *testing.T, e *env, id shared.ID, status command.CommandStatus, meta map[string]any) {
	t.Helper()
	cmd := e.cmds.rows[id]
	cmd.Status = status
	started := e.now.Add(-10 * time.Minute)
	cmd.StartedAt = &started
	if meta != nil {
		b, _ := json.Marshal(map[string]any{"status": "completed", "metadata": meta})
		cmd.Result = b
	}
	if status == command.CommandStatusFailed {
		cmd.ErrorMessage = "credentials_rejected: Tenable.sc refused the API keys of instance sc-prod"
	}
}

func TestReconcile_SuccessMovesCursor(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	res, _ := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	complete(t, e, res.CommandID, command.CommandStatusCompleted, map[string]any{
		"tenable_version": "6.4.0", "licensed_ips": float64(1000), "active_ips": float64(420),
		"hosts": float64(12), "open": float64(80), "mitigated": float64(3), "plugins": float64(40),
		"url": "https://sc.corp", // never read
	})
	e.reports.reports[res.CommandID] = []ingestreport.CoverageReport{
		{State: protov2.StateCompleted, ToolName: ToolName},
		{State: protov2.StateProcessing, ToolName: ToolName},
	}
	if changed, err := e.svc.Reconcile(ctx, e.intg); err != nil || changed {
		t.Fatalf("pending report: changed=%v err=%v", changed, err)
	}
	if State(e.intg).LastSuccessfulSync != nil {
		t.Fatal("cursor moved before every report completed")
	}
	e.reports.reports[res.CommandID][1].State = protov2.StateCompleted
	if changed, err := e.svc.Reconcile(ctx, e.intg); err != nil || !changed {
		t.Fatalf("settled: changed=%v err=%v", changed, err)
	}
	st := State(e.intg)
	want := e.now.Add(-10 * time.Minute)
	if st.LastSuccessfulSync == nil || !st.LastSuccessfulSync.Equal(want) || st.LastFullSync == nil {
		t.Fatalf("cursor %+v, want the command start %v", st, want)
	}
	if st.OpenCommandID != "" || st.LastOutcome != OutcomeCompleted || st.TenableVersion != "6.4.0" ||
		st.LicensedIPs != 1000 || st.ActiveIPs != 420 || st.OpenVulns != 80 || st.MitigatedVulns != 3 {
		t.Fatalf("state %+v", st)
	}
	if e.intg.Status() != integration.StatusConnected || e.intg.SyncError() != "" {
		t.Fatalf("status %s err %q", e.intg.Status(), e.intg.SyncError())
	}
	// The next sync is incremental.
	next, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	if err != nil || next.Mode != ModeIncremental {
		t.Fatalf("next: %+v %v", next, err)
	}
}

func TestReconcile_FailureKeepsCursor(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	prev := e.now.Add(-24 * time.Hour)
	writeState(e.intg, SyncState{LastSuccessfulSync: &prev, LastFullSync: &prev})
	res, _ := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	complete(t, e, res.CommandID, command.CommandStatusFailed, nil)
	if _, err := e.svc.Reconcile(ctx, e.intg); err != nil {
		t.Fatal(err)
	}
	st := State(e.intg)
	if st.LastSuccessfulSync == nil || !st.LastSuccessfulSync.Equal(prev) {
		t.Fatalf("a failed sync moved the cursor: %+v", st)
	}
	if st.LastOutcome != OutcomeFailed || e.intg.SyncError() == "" || st.OpenCommandID != "" {
		t.Fatalf("failure not recorded: %+v err=%q", st, e.intg.SyncError())
	}
}

func TestReconcile_FailedReportFailsSync(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	res, _ := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	complete(t, e, res.CommandID, command.CommandStatusCompleted, map[string]any{})
	e.reports.reports[res.CommandID] = []ingestreport.CoverageReport{{State: protov2.StateFailed, ToolName: ToolName}}
	if _, err := e.svc.Reconcile(ctx, e.intg); err != nil {
		t.Fatal(err)
	}
	if st := State(e.intg); st.LastSuccessfulSync != nil || st.LastOutcome != OutcomeFailed {
		t.Fatalf("state %+v", st)
	}
}

// ---- schedule ----

func TestScheduledSync(t *testing.T) {
	ctx := context.Background()

	t.Run("due and claimed queues one sync", func(t *testing.T) {
		e := newEnv(t)
		c := &fakeClaimer{win: true}
		e.svc.SetSyncClaimer(c)
		ok, err := e.svc.ScheduledSync(ctx, e.intg)
		if err != nil || !ok || len(e.cmds.rows) != 1 {
			t.Fatalf("ok=%v err=%v commands=%d", ok, err, len(e.cmds.rows))
		}
		if next := e.intg.NextSyncAt(); next == nil || !next.Equal(e.now.Add(SyncInterval(e.intg))) {
			t.Fatalf("next %v", next)
		}
		// Open sync: nothing more is queued.
		if ok, _ := e.svc.ScheduledSync(ctx, e.intg); ok || len(e.cmds.rows) != 1 {
			t.Fatal("queued a second sync while one is open")
		}
	})
	t.Run("claim lost queues nothing", func(t *testing.T) {
		e := newEnv(t)
		e.svc.SetSyncClaimer(&fakeClaimer{win: false})
		if ok, err := e.svc.ScheduledSync(ctx, e.intg); ok || err != nil || len(e.cmds.rows) != 0 {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})
	t.Run("not yet due queues nothing", func(t *testing.T) {
		e := newEnv(t)
		later := e.now.Add(time.Hour)
		e.intg.SetNextSyncAt(&later)
		if ok, _ := e.svc.ScheduledSync(ctx, e.intg); ok || len(e.cmds.rows) != 0 {
			t.Fatal("queued before due")
		}
	})
	t.Run("a refusal is recorded and retried later", func(t *testing.T) {
		e := newEnv(t)
		e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusDisabled
		ok, err := e.svc.ScheduledSync(ctx, e.intg)
		if ok || err != nil || e.intg.SyncError() == "" || e.intg.NextSyncAt() == nil {
			t.Fatalf("ok=%v err=%v syncErr=%q", ok, err, e.intg.SyncError())
		}
	})
	t.Run("minimum interval", func(t *testing.T) {
		e := newEnv(t)
		e.intg.SetSyncInterval(5)
		if SyncInterval(e.intg) != MinSyncIntervalMinutes*time.Minute {
			t.Fatalf("interval %v", SyncInterval(e.intg))
		}
	})
}

func TestCapText(t *testing.T) {
	if got := capText("a\x00b\x1bc\ttab", 100); got != "abc\ttab" {
		t.Fatalf("%q", got)
	}
	if got := capText("ééé", 3); got != "é" {
		t.Fatalf("rune boundary: %q", got)
	}
}

// fakeScope records what a sync asked of scope.
type fakeScope struct {
	notified []string
	heldFor  []string
	added    []shared.ID
}

func (f *fakeScope) NotifyConnectorScope(_ context.Context, _ shared.ID, connector string) {
	f.notified = append(f.notified, connector)
}

func (f *fakeScope) NotifyConnectorHeld(_ context.Context, _ shared.ID, connector string) {
	f.heldFor = append(f.heldFor, connector)
}

// fakeHold answers whether the connector is held, or fails.
type fakeHold struct {
	held bool
	err  error
}

func (f *fakeHold) ScopeHeld(context.Context, shared.ID, shared.ID) (bool, error) {
	return f.held, f.err
}

// A held connector adds nothing and says so once; an answer that cannot be
// read, or a check that is not wired, counts as held.
func TestReconcile_ConnectorHeld(t *testing.T) {
	for name, hold := range map[string]ScopeHold{"held": &fakeHold{held: true}, "unread": &fakeHold{err: errors.New("down")}, "not wired": nil} {
		e := newEnv(t)
		sc := &fakeScope{}
		e.svc.SetScopeAdder(sc)
		e.svc.SetScopeHold(hold)
		for range 3 {
			syncOnce(t, e)
		}
		if len(sc.added) != 0 || len(sc.notified) != 0 || len(sc.heldFor) != 1 {
			t.Errorf("%s: added %v notified %v held %v", name, sc.added, sc.notified, sc.heldFor)
		}
	}
}

func (f *fakeScope) AddConnectorAssets(_ context.Context, _ shared.ID, _ string, commandID shared.ID) (int, error) {
	f.added = append(f.added, commandID)
	return 1, nil
}

func syncOnce(t *testing.T, e *env) shared.ID {
	t.Helper()
	ctx := context.Background()
	res, err := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	complete(t, e, res.CommandID, command.CommandStatusCompleted, map[string]any{"hosts": float64(1)})
	e.reports.reports[res.CommandID] = []ingestreport.CoverageReport{{State: protov2.StateCompleted, ToolName: ToolName}}
	if _, err := e.svc.Reconcile(ctx, e.intg); err != nil {
		t.Fatal(err)
	}
	return res.CommandID
}

// TestReconcile_ConnectorAssetsInScope: an existing connector's first sync
// after the change only tells the administrators; the next one adds its
// assets to scope (research/117). A failed sync adds nothing, and the
// connector's switch turns it off.
func TestReconcile_ConnectorAssetsInScope(t *testing.T) {
	e := newEnv(t)
	sc := &fakeScope{}
	e.svc.SetScopeAdder(sc)
	e.svc.SetScopeHold(&fakeHold{})

	syncOnce(t, e)
	if len(sc.notified) != 1 || sc.notified[0] != "sc" || len(sc.added) != 0 {
		t.Fatalf("first sync: notified %v added %v (notice first, nothing added)", sc.notified, sc.added)
	}
	if State(e.intg).ScopeNoticeAt == nil {
		t.Fatal("the notice was not recorded")
	}
	second := syncOnce(t, e)
	if len(sc.notified) != 1 || len(sc.added) != 1 || sc.added[0] != second {
		t.Fatalf("second sync: notified %v added %v", sc.notified, sc.added)
	}

	// A failed sync adds nothing.
	ctx := context.Background()
	res, _ := e.svc.RequestSync(ctx, e.tenant, e.intg.ID(), TriggerManual, nil)
	complete(t, e, res.CommandID, command.CommandStatusFailed, nil)
	if _, err := e.svc.Reconcile(ctx, e.intg); err != nil {
		t.Fatal(err)
	}
	if len(sc.added) != 1 {
		t.Fatalf("a failed sync added assets: %v", sc.added)
	}

	// Switched off: nothing is added or announced.
	off := newEnv(t)
	off.intg.SetConfig(map[string]any{"engine": "tenable_sc", "execution_mode": "sensor",
		"sensor_id": off.sensorID.String(), "instance": "sc-prod", "assets_in_scope": false})
	offScope := &fakeScope{}
	off.svc.SetScopeAdder(offScope)
	syncOnce(t, off)
	syncOnce(t, off)
	if len(offScope.notified)+len(offScope.added) != 0 {
		t.Fatalf("switched off: %+v", offScope)
	}
}

// ---- the notice of a stopped connection ----

type fakeManagers struct {
	byTenant map[shared.ID][]scopedom.Approver
}

func (f *fakeManagers) ConnectorManagers(_ context.Context, tenantID shared.ID) ([]scopedom.Approver, error) {
	return f.byTenant[tenantID], nil
}

type fakeInbox struct {
	sent []notificationdom.NotificationParams
}

func (f *fakeInbox) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	f.sent = append(f.sent, p)
	return nil
}

// wireNotice gives the connector's organization one manager and another
// organization one, and returns the inbox and the first manager.
func wireNotice(e *env) (*fakeInbox, shared.ID) {
	manager := shared.NewID()
	inbox := &fakeInbox{}
	e.svc.SetStoppedNotice(&fakeManagers{byTenant: map[shared.ID][]scopedom.Approver{
		e.tenant:       {{UserID: manager.String()}},
		shared.NewID(): {{UserID: shared.NewID().String()}},
	}}, inbox)
	return inbox, manager
}

// scheduledStep runs one due scheduled sync, six hours after the last.
func scheduledStep(t *testing.T, e *env, intg *integration.Integration) {
	t.Helper()
	e.now = e.now.Add(6 * time.Hour)
	intg.SetNextSyncAt(nil)
	if _, err := e.svc.ScheduledSync(context.Background(), intg); err != nil {
		t.Fatal(err)
	}
}

func TestScheduledSync_TellsOnceWhenTheConnectionStops(t *testing.T) {
	e := newEnv(t)
	inbox, manager := wireNotice(e)
	syncOnce(t, e)

	e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusDisabled
	scheduledStep(t, e, e.intg)
	scheduledStep(t, e, e.intg)
	if len(inbox.sent) != 1 {
		t.Fatalf("two refusals in a row sent %d notices, want 1", len(inbox.sent))
	}
	n := inbox.sent[0]
	if n.TenantID != e.tenant || n.Audience != notificationdom.AudienceUser || n.AudienceID == nil || *n.AudienceID != manager {
		t.Fatalf("sent to the wrong person: %+v", n)
	}
	// The text is fixed: no name, number or address of anything.
	if n.Title != "Tenable.sc stopped syncing" || n.Body != "Open to see how to reconnect." ||
		n.Message == nil || n.Message.Code != "connector.sync_stopped" || len(n.Message.Params) != 0 ||
		n.URL != "/settings/integrations/scanners" {
		t.Fatalf("notice %+v message %+v", n, n.Message)
	}

	// Working again, then stopping again, is a new change.
	e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusActive
	syncOnce(t, e)
	e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusDisabled
	scheduledStep(t, e, e.intg)
	if len(inbox.sent) != 2 {
		t.Fatalf("stopped again sent %d notices in total, want 2", len(inbox.sent))
	}
}

// The refusal that names several organizations tells the same fixed text.
func TestScheduledSync_StoppedNoticeOnThisPlatform(t *testing.T) {
	e := newPlatformEnv(t)
	inbox, _ := wireNotice(e.env)
	res, err := e.svc.RequestSync(context.Background(), e.tenant, e.pintg.ID(), TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	complete(t, e.env, res.CommandID, command.CommandStatusCompleted, map[string]any{})
	e.reports.reports[res.CommandID] = []ingestreport.CoverageReport{{State: protov2.StateCompleted, ToolName: ToolName}}
	if _, err := e.svc.Reconcile(context.Background(), e.pintg); err != nil {
		t.Fatal(err)
	}
	e.bundled.err = &bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonSeveralOrganizations}
	scheduledStep(t, e.env, e.pintg)
	if len(inbox.sent) != 1 || inbox.sent[0].Body != "Open to see how to reconnect." {
		t.Fatalf("notices %+v", inbox.sent)
	}
}

// A connection that never worked did not stop.
func TestScheduledSync_NoNoticeBeforeTheFirstSuccess(t *testing.T) {
	e := newEnv(t)
	inbox, _ := wireNotice(e)
	e.sensors.rows[e.sensorID].Status = sensordom.SensorStatusDisabled
	scheduledStep(t, e, e.intg)
	if len(inbox.sent) != 0 {
		t.Fatalf("notices %+v", inbox.sent)
	}
}
