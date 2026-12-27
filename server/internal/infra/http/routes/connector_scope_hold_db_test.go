package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	integrationapp "github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/validator"
)

const integrationsPath = "/api/v1/integrations"

// connectorSyncs stands in for the sensor side of a sync: one sensor, the
// commands, and the scope additions a finished sync asked for.
type connectorSyncs struct {
	org, sensor shared.ID
	cmds        map[shared.ID]*command.Command
	added, held int
}

type (
	holdSensors  struct{ *connectorSyncs }
	holdCommands struct{ *connectorSyncs }
	holdReports  struct{ *connectorSyncs }
	holdScope    struct{ *connectorSyncs }
)

func (f holdSensors) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error) {
	if tenantID != f.org || id != f.sensor {
		return nil, shared.ErrNotFound
	}
	s := &sensordom.Sensor{ID: f.sensor, TenantID: &tenantID, Status: sensordom.SensorStatusActive}
	s.Reported.Tools = []sensordom.ReportedTool{{Name: tenablesc.ToolName, Installed: true}}
	return s, nil
}

func (f holdCommands) Create(_ context.Context, c *command.Command) error {
	f.cmds[c.ID] = c
	return nil
}

func (f holdCommands) GetByTenantAndID(_ context.Context, _, id shared.ID) (*command.Command, error) {
	if c, ok := f.cmds[id]; ok {
		return c, nil
	}
	return nil, shared.ErrNotFound
}

func (f holdReports) CommandCoverage(context.Context, shared.ID, shared.ID) (*ingestreport.CommandCoverage, error) {
	return &ingestreport.CommandCoverage{Reports: []ingestreport.CoverageReport{{State: protov2.StateCompleted, ToolName: tenablesc.ToolName}}}, nil
}

func (f holdScope) NotifyConnectorScope(context.Context, shared.ID, string) {}
func (f holdScope) NotifyConnectorHeld(context.Context, shared.ID, string)  { f.held++ }
func (f holdScope) AddConnectorAssets(context.Context, shared.ID, string, shared.ID) (int, error) {
	f.added++
	return 1, nil
}

type connectorWorld struct {
	*reachWorld
	*connectorSyncs
	sc   *tenablesc.Service
	repo *postgres.IntegrationRepository
}

type connectorView struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Confirmers []string       `json:"scope_confirmers"`
	HeldAt     *time.Time     `json:"scope_held_at"`
	CanConfirm bool           `json:"scope_can_confirm"`
	Config     map[string]any `json:"config"`
}

func newConnectorWorld(t *testing.T) *connectorWorld {
	t.Helper()
	w := &connectorWorld{connectorSyncs: &connectorSyncs{sensor: shared.NewID(), cmds: map[shared.ID]*command.Command{}}}
	var svc *integrationapp.IntegrationService
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		w.repo = postgres.NewIntegrationRepository(db)
		w.sc = tenablesc.NewService(w.repo, holdSensors{w.connectorSyncs}, holdCommands{w.connectorSyncs}, holdReports{w.connectorSyncs}, nil, logger.NewNop())
		w.sc.SetScopeAdder(holdScope{w.connectorSyncs})
		svc = integrationapp.NewIntegrationService(w.repo, postgres.NewIntegrationSCMExtensionRepository(db, w.repo), crypto.NewNoOpEncryptor(), logger.NewNop())
		svc.SetTenableConnector(w.sc)
		hs.Integration = handler.NewIntegrationHandler(svc, validator.New(), logger.NewNop())
		hs.Integration.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), logger.NewNop()))
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	w.reachWorld, _ = newApprovalWorld(t)
	w.connectorSyncs.org, _ = shared.IDFromString(w.reachWorld.org)
	w.sc.SetScopeHold(w.repo)
	svc.SetConnectorScope(w.svc, postgres.NewScopeActorRepository(&postgres.DB{DB: w.db}), w.repo)
	for _, u := range []*policyUser{&w.limited, &w.full} {
		w.exec(`UPDATE users SET name = 'Member ' || left(id::text, 8) WHERE id = $1`, u.id)
		w.grantCustomRole(u, w.reachWorld.org, permission.IntegrationsRead.String(), permission.IntegrationsManage.String())
	}
	return w
}

func (w *connectorWorld) nameOf(u policyUser) string {
	return w.insert(`SELECT name FROM users WHERE id = $1`, u.id)
}

func (w *connectorWorld) config(extra string) string {
	return fmt.Sprintf(`{"engine":"tenable_sc","execution_mode":"sensor","sensor_id":%q,"instance":"sc-prod"%s}`, w.sensor.String(), extra)
}

func (w *connectorWorld) create(t *testing.T, u policyUser, name string) connectorView {
	t.Helper()
	var got connectorView
	w.answer(t, u, http.MethodPost, integrationsPath, fmt.Sprintf(
		`{"name":%q,"category":"security","provider":"tenable","auth_type":"api_key","config":%s}`, name, w.config("")), &got)
	return got
}

func (w *connectorWorld) read(t *testing.T, u policyUser, id string) connectorView {
	t.Helper()
	var got connectorView
	w.answer(t, u, http.MethodGet, integrationsPath+"/"+id, "", &got)
	return got
}

func (w *connectorWorld) change(t *testing.T, u policyUser, id, body string) connectorView {
	t.Helper()
	w.expect(u, http.MethodPut, integrationsPath+"/"+id, body, http.StatusOK)
	return w.read(t, u, id)
}

// sync runs one sync to its end and returns its mode and whether it added to
// the scope.
func (w *connectorWorld) sync(t *testing.T, id string) (string, bool) {
	t.Helper()
	mode, end := w.startSync(t, id)
	return mode, end()
}

// startSync starts a sync. The end of it works on the connector as read now,
// as the background job does, whatever is changed until then; end reports
// whether it added to the scope.
func (w *connectorWorld) startSync(t *testing.T, id string) (mode string, end func() bool) {
	t.Helper()
	ctx := context.Background()
	iid, _ := shared.IDFromString(id)
	res, err := w.sc.RequestSync(ctx, w.connectorSyncs.org, iid, tenablesc.TriggerManual, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := w.cmds[res.CommandID]
	cmd.Status = command.CommandStatusCompleted
	started := time.Now().Add(-time.Minute)
	cmd.StartedAt = &started
	cmd.Result, _ = json.Marshal(map[string]any{"status": "completed", "metadata": map[string]any{"hosts": 1}})
	intg, err := w.repo.GetByTenantAndID(ctx, w.connectorSyncs.org, iid)
	if err != nil {
		t.Fatal(err)
	}
	return res.Mode, func() bool {
		t.Helper()
		before := w.added
		if _, err := w.sc.Reconcile(ctx, intg); err != nil {
			t.Fatal(err)
		}
		return w.added > before
	}
}

func confirmBody(at *time.Time) string {
	b, _ := json.Marshal(map[string]any{"scope_held_at": at})
	return string(b)
}

// What a connector syncs is added to scope only when somebody with access to
// all assets decided what it syncs, or confirmed it.
func TestConnectorScopeHold_DB(t *testing.T) {
	t.Run("a connector of a limited member waits, then adds everything", func(t *testing.T) {
		w := newConnectorWorld(t)
		c := w.create(t, w.limited, "sc")
		if c.HeldAt == nil {
			t.Fatal("the connector is not held")
		}
		if v := w.read(t, w.limited, c.ID); v.HeldAt == nil || v.CanConfirm {
			t.Fatalf("limited member reads %+v", v)
		}
		if v := w.read(t, w.full, c.ID); !v.CanConfirm {
			t.Fatal("a member with access to all assets may confirm")
		}
		if names := w.read(t, w.limited, c.ID).Confirmers; !slices.Contains(names, w.nameOf(w.full)) ||
			!slices.Contains(names, w.nameOf(w.admin)) || slices.Contains(names, w.nameOf(w.limited)) {
			t.Fatalf("who can confirm: %v", names)
		}
		for range 3 {
			if _, added := w.sync(t, c.ID); added {
				t.Fatal("a held connector added to the scope")
			}
		}
		if w.held != 1 {
			t.Fatalf("%d notices, want one", w.held)
		}

		path := integrationsPath + "/" + c.ID + "/scope/approve"
		w.expect(w.limited, http.MethodPost, path, confirmBody(c.HeldAt), http.StatusForbidden)
		old := c.HeldAt.Add(-time.Hour)
		w.expect(w.full, http.MethodPost, path, confirmBody(&old), http.StatusConflict)
		foreign := w.member(w.tenant(), "owner")
		w.expect(foreign, http.MethodPost, path, confirmBody(c.HeldAt), http.StatusNotFound)
		if w.read(t, w.full, c.ID).HeldAt == nil {
			t.Fatal("a refused confirmation ended the hold")
		}
		w.expect(w.full, http.MethodPost, path, confirmBody(c.HeldAt), http.StatusOK)

		// The first sync only tells the administrators, as for every
		// connector; both are full, so nothing synced while held is left out.
		if mode, added := w.sync(t, c.ID); mode != tenablesc.ModeFull || added {
			t.Fatalf("first sync after the confirmation: %s, added %v", mode, added)
		}
		if mode, added := w.sync(t, c.ID); mode != tenablesc.ModeFull || !added {
			t.Fatalf("second sync: %s, added %v", mode, added)
		}
		if mode, _ := w.sync(t, c.ID); mode != tenablesc.ModeIncremental {
			t.Fatalf("later syncs are %s", mode)
		}
		if n := w.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2
			AND metadata->>'change' IN ('connector_scope_held', 'connector_scope_confirmed')`, w.reachWorld.org, c.ID); n != 2 {
			t.Fatalf("%d audit entries, want held and confirmed", n)
		}
	})

	t.Run("who changes what it syncs", func(t *testing.T) {
		w := newConnectorWorld(t)
		c := w.create(t, w.full, "sc")
		if c.HeldAt != nil {
			t.Fatal("a connector of a member with access to all assets is held")
		}
		w.sync(t, c.ID)
		if _, added := w.sync(t, c.ID); !added {
			t.Fatal("nothing was added")
		}
		// Not what it syncs, or narrower.
		for _, body := range []string{
			`{"name":"renamed"}`,
			`{"config":` + w.config(`,"full_sync_days":3`) + `}`,
			`{"config":` + w.config(`,"full_sync_days":3,"assets_in_scope":false`) + `}`,
		} {
			if w.change(t, w.limited, c.ID, body).HeldAt != nil {
				t.Fatalf("held by %s", body)
			}
		}
		// Each of these changes what enters the scope.
		for i, extra := range []string{`,"full_sync_days":3,"assets_in_scope":true`, `,"repositories":[7]`, `,"min_severity":0`} {
			v := w.change(t, w.limited, c.ID, `{"config":`+w.config(extra)+`}`)
			if v.HeldAt == nil {
				t.Fatalf("not held by %s", extra)
			}
			if _, added := w.sync(t, c.ID); added {
				t.Fatalf("added after %s", extra)
			}
			// Somebody with access to all assets who sets it decides it.
			if w.change(t, w.full, c.ID, fmt.Sprintf(`{"config":%s}`, w.config(fmt.Sprintf(`%s,"safety_margin":%d`, extra, i+1)))).HeldAt != nil {
				t.Fatal("still held after a change by a member with access to all assets")
			}
		}
	})

	// A sync works on the connector it read when it started. Whatever a person
	// changes until it ends stays as they left it.
	t.Run("a change while a sync runs", func(t *testing.T) {
		w := newConnectorWorld(t)
		settings := func(id string) string {
			return w.insert(`SELECT jsonb_build_array(name, config, scope_held_at)::text FROM integrations WHERE id = $1`, id)
		}
		ended := func(when, id string, end func() bool, mayAdd bool) {
			t.Helper()
			before := settings(id)
			if added := end(); added && !mayAdd {
				t.Errorf("%s: the sync added to the scope", when)
			}
			if after := settings(id); after != before {
				t.Errorf("%s: the sync wrote older settings back\nbefore %s\nafter  %s", when, before, after)
			}
			if w.insert(`SELECT metadata->'tenable_sync'->>'last_outcome' FROM integrations WHERE id = $1`, id) != "completed" {
				t.Errorf("%s: the sync did not record that it ended", when)
			}
		}

		held := w.create(t, w.limited, "held")
		_, end := w.startSync(t, held.ID)
		w.change(t, w.full, held.ID, `{"name":"mine","config":`+w.config(`,"repositories":[7]`)+`}`)
		ended("replaced by a member with full access", held.ID, end, false)
		if w.read(t, w.full, held.ID).HeldAt != nil {
			t.Error("the hold came back")
		}
		_, end = w.startSync(t, held.ID)
		w.change(t, w.limited, held.ID, `{"config":`+w.config(`,"repositories":[8]`)+`}`)
		ended("changed by a limited member", held.ID, end, false)
		at := w.read(t, w.full, held.ID).HeldAt
		if at == nil {
			t.Fatal("the sync ended the hold")
		}
		_, end = w.startSync(t, held.ID)
		w.expect(w.full, http.MethodPost, integrationsPath+"/"+held.ID+"/scope/approve", confirmBody(at), http.StatusOK)
		ended("confirmed", held.ID, end, false)

		_, end = w.startSync(t, held.ID)
		w.expect(w.full, http.MethodPost, integrationsPath+"/"+held.ID+"/disable", "", http.StatusOK)
		ended("turned off", held.ID, end, true)
		if s := w.read(t, w.full, held.ID).Status; s != "disabled" {
			t.Errorf("the sync turned the connector on again: %s", s)
		}
	})

	t.Run("a connector that was there before", func(t *testing.T) {
		w := newConnectorWorld(t)
		id := w.insert(`INSERT INTO integrations (tenant_id, name, category, provider, auth_type, status, config)
			VALUES ($1, 'old', 'security', 'tenable', 'api_key', 'connected', $2::jsonb) RETURNING id`, w.reachWorld.org, w.config(""))
		w.sync(t, id)
		if _, added := w.sync(t, id); !added {
			t.Fatal("an existing connector stopped adding")
		}
	})
}

// A person's change is stored only over the settings it was decided on.
func TestConnectorSettings_ReplacedMeanwhile_DB(t *testing.T) {
	w := newConnectorWorld(t)
	ctx := context.Background()
	c := w.create(t, w.limited, "sc")
	iid, _ := shared.IDFromString(c.ID)
	stale, err := w.repo.GetByTenantAndID(ctx, w.connectorSyncs.org, iid)
	if err != nil {
		t.Fatal(err)
	}
	before := stale.ConnectorSettings()
	w.change(t, w.full, c.ID, `{"config":`+w.config(`,"repositories":[7]`)+`}`)
	row := w.row("integrations", c.ID)
	stale.SetName("renamed")
	if _, ok, err := w.repo.SaveConnectorSettings(ctx, stale, before, integration.ScopeHoldKeep); ok || err != nil {
		t.Fatalf("stored over newer settings: %v %v", ok, err)
	}
	if w.row("integrations", c.ID) != row {
		t.Fatal("the row changed")
	}
}
