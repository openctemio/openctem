package routes

// The commands list, a command's logs and a sensor's timeline follow the rule
// of target names in scans and runs (docs/architecture/scan-run-names.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

const (
	cmdVisible = "visible.commands.example.com"
	cmdHidden  = "hidden.commands.example.com"
	cmdRange   = "198.51.100.0/24"
)

func newCommandNamesHarness(t *testing.T) *authzPolicyHarness {
	t.Helper()
	base := newAuthzPolicyHarness(t) // skips without a test database
	db, log, v := &postgres.DB{DB: base.db}, logger.NewNop(), validator.New()
	scope := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log)
	names := handler.NewReaderNames(scope, postgres.NewDataScopeRepository(db))

	ch := handler.NewCommandHandler(commandapp.NewService(postgres.NewCommandRepository(db), log), v, log)
	ch.SetCommandLogs(commandlog.NewService(postgres.NewCommandLogRepository(db)))
	ch.SetFindingScope(scope)
	ch.SetReaderNames(names)

	events := postgres.NewSensorEventRepository(db)
	sensors := sensorapp.NewSensorService(postgres.NewSensorRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
	sensors.SetEventRepository(events, sensor.DefaultEventLimits())
	sensors.SetActivityReader(events)
	sh := handler.NewSensorHandler(sensors, v, log)
	sh.SetReaderNames(names)

	cfg := &config.Config{}
	cfg.Auth.Provider = config.AuthProviderLocal
	router := infrahttp.NewChiRouter()
	Register(router, Handlers{Command: ch, Sensor: sh}, cfg, log, AuthConfig{Provider: config.AuthProviderLocal, LocalValidator: base.gen},
		postgres.NewTenantRepository(db), tenantapp.NewUserService(postgres.NewUserRepository(db), log), nil, nil, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	base.srv = srv
	return base
}

// targetNames reads a list of names; targets of another shape, which a stored
// command may have, read as none.
type targetNames []string

func (n *targetNames) UnmarshalJSON(b []byte) error {
	var list []string
	if json.Unmarshal(b, &list) == nil {
		*n = list
	}
	return nil
}

// commandView is what a reader is shown of a command.
type commandView struct {
	ID      string `json:"id"`
	Payload *struct {
		Scanner string          `json:"scanner"`
		Targets targetNames     `json:"targets"`
		Context json.RawMessage `json:"context"`
		Config  json.RawMessage `json:"config"`
	} `json:"payload"`
	Result       json.RawMessage `json:"result"`
	ErrorMessage string          `json:"error_message"`
	NamesHidden  int             `json:"names_hidden"`
	TextHidden   bool            `json:"text_hidden"`
}

func (h *authzPolicyHarness) commandViews(u policyUser) (map[string]commandView, string) {
	h.t.Helper()
	body := h.expect(u, http.MethodGet, "/api/v1/commands?per_page=100", "", http.StatusOK)
	var page struct {
		Data []commandView `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		h.t.Fatal(err)
	}
	out := map[string]commandView{}
	for _, c := range page.Data {
		out[c.ID] = c
	}
	return out, body
}

func TestCommandNames_FollowTheReadersDataScope_DB(t *testing.T) {
	h := newCommandNamesHarness(t)
	tid, other := h.tenant(), h.tenant()
	t.Cleanup(func() {
		for _, id := range []string{tid, other} {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM commands WHERE tenant_id = $1`, id)
		}
	})
	admin, member, viewer := h.member(tid, "admin"), h.member(tid, "member"), h.member(tid, "viewer")
	outsider := h.member(other, "admin")
	sid := h.sensor(tid)

	assets := map[string]string{}
	for _, name := range []string{cmdVisible, cmdHidden} {
		assets[name] = uuid.NewString()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, assets[name], tid, name)
	}
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, member.id, tid, assets[cmdVisible])

	// Every command has a log line, a result and an error that name what it
	// works on; its context is the run's and names a target of another task.
	command := func(cmdType, payload, text string) string {
		id := h.logsCommand(tid, cmdType, payload, "log of "+text)
		h.exec(`UPDATE commands SET sensor_id = $2, status = 'failed', completed_at = now(), acknowledged_at = now(),
		        result = jsonb_build_object('note', 'result of ' || $3::text), error_message = 'error of ' || $3::text WHERE id = $1`, id, sid, text)
		return id
	}
	runContext := `"context":{"uncovered_targets":[{"target":"` + cmdHidden + `"}]},"config":{"rate":5}`
	mixed := command("scan", `{"scanner":"dnsx","targets":["`+cmdVisible+`","`+cmdHidden+`"],`+runContext+`}`, cmdHidden)
	hidden := command("scan", `{"scanner":"dnsx","target":"`+cmdHidden+`",`+runContext+`}`, cmdHidden)
	ranged := command("scan", `{"scanner":"naabu","targets":["`+cmdRange+`"]}`, cmdRange)
	odd := command("scan", `{"scanner":"dnsx","targets":{"list":["`+cmdHidden+`"]}}`, cmdHidden)
	sync := command("connector_sync", `{"scanner":"tenable-sc","hosts":["`+cmdHidden+`"]}`, cmdHidden)
	visible := command("scan", `{"scanner":"httpx","targets":["https://`+cmdVisible+`:8443/x"],`+runContext+`}`, "VISIBLE-TEXT")
	health := command("health_check", `{"probe":"HEALTH-PAYLOAD"}`, "HEALTH-TEXT")
	all := []string{mixed, hidden, ranged, odd, sync, visible, health}
	closed := []string{mixed, hidden, ranged, odd, sync}

	logs := func(id string) string { return "/api/v1/commands/" + id + "/logs" }
	activity := "/api/v1/sensors/" + sid + "/activity?limit=100"

	// People with access to everything see everything, as before.
	views, body := h.commandViews(admin)
	for _, id := range all {
		if v, ok := views[id]; !ok || v.Payload == nil || v.Result == nil || v.ErrorMessage == "" || v.NamesHidden != 0 || v.TextHidden {
			t.Errorf("administrator, command %s: %+v", id, v)
		}
	}
	if !strings.Contains(body, cmdHidden) || !strings.Contains(h.expect(admin, http.MethodGet, activity, "", http.StatusOK), "error of "+cmdHidden) {
		t.Error("an administrator misses names")
	}
	if got := h.expect(admin, http.MethodGet, logs(mixed), "", http.StatusOK); !strings.Contains(got, "log of "+cmdHidden) {
		t.Errorf("administrator, log: %s", got)
	}

	for _, u := range []policyUser{member, viewer} {
		views, body := h.commandViews(u)
		if len(views) != len(all) {
			t.Fatalf("%s: %d commands listed, want %d", u.role, len(views), len(all))
		}
		for _, secret := range []string{cmdHidden, cmdRange} {
			if strings.Contains(body, secret) {
				t.Errorf("%s: the list names %s", u.role, secret)
			}
		}
		for _, id := range closed {
			if v := views[id]; v.Result != nil || v.ErrorMessage != "" || !v.TextHidden || v.Payload == nil || v.Payload.Config != nil {
				t.Errorf("%s, command %s: %+v", u.role, id, v)
			}
			got := h.expect(u, http.MethodGet, logs(id), "", http.StatusOK)
			if !strings.Contains(got, `"closed_reason":"targets_outside_scope"`) || strings.Contains(got, "log of") {
				t.Errorf("%s, log: %s", u.role, got)
			}
		}
		if v := views[health]; v.Payload == nil || v.ErrorMessage != "error of HEALTH-TEXT" || v.TextHidden {
			t.Errorf("%s: a command that works on no target changed: %+v", u.role, v)
		}
		got := h.expect(u, http.MethodGet, activity, "", http.StatusOK)
		if strings.Contains(got, cmdHidden) || strings.Contains(got, cmdRange) || !strings.Contains(got, `"job_failed"`) {
			t.Errorf("%s, timeline: %s", u.role, got)
		}
	}

	views, _ = h.commandViews(member)
	if v := views[mixed]; v.NamesHidden != 1 || !slices.Equal(v.Payload.Targets, []string{cmdVisible}) || v.Payload.Scanner != "dnsx" {
		t.Errorf("a command in part in sight: %+v", v)
	}
	if v := views[hidden]; v.NamesHidden != 1 || len(v.Payload.Targets) != 0 {
		t.Errorf("a command out of sight: %+v", v)
	}
	// All its targets in sight: open, without the run's context.
	if v := views[visible]; v.NamesHidden != 0 || v.TextHidden || v.ErrorMessage != "error of VISIBLE-TEXT" || v.Result == nil ||
		v.Payload.Config == nil || v.Payload.Context != nil {
		t.Errorf("a command in sight: %+v", v)
	}
	if got := h.expect(member, http.MethodGet, logs(visible), "", http.StatusOK); !strings.Contains(got, "log of VISIBLE-TEXT") || strings.Contains(got, "closed_reason") {
		t.Errorf("log in sight: %s", got)
	}
	if v, _ := h.commandViews(viewer); v[visible].NamesHidden != 1 || !v[visible].TextHidden {
		t.Errorf("a viewer without assets: %+v", v[visible])
	}

	// Another organization: nothing in its list, and not found.
	if views, _ := h.commandViews(outsider); len(views) != 0 {
		t.Errorf("another organization lists %d commands", len(views))
	}
	for _, id := range all {
		h.expect(outsider, http.MethodGet, logs(id), "", http.StatusNotFound)
	}
	h.expect(outsider, http.MethodGet, activity, "", http.StatusNotFound)
	h.expect(member, http.MethodGet, logs(uuid.NewString()), "", http.StatusNotFound)
}

// A command about a finding keeps the rule of the finding; when that finding
// is closed to the reader, the command's error is closed too.
func TestCommandNames_CommandAboutAFinding_DB(t *testing.T) {
	h := newCommandNamesHarness(t)
	tid := h.tenant()
	reader := h.member(tid, "member")
	h.customRoleMember(reader, tid, permission.CommandsRead, permission.FindingsRead)
	h.mintToken(&reader, tid)
	finding, asset := h.scopedFinding(tid)
	id := h.logsCommand(tid, "validate", `{"finding_id":"`+finding+`","target":"FINDING-TARGET"}`, "FINDING-LOG")
	h.exec(`UPDATE commands SET status = 'failed', error_message = 'FINDING-ERROR' WHERE id = $1`, id)

	if _, body := h.commandViews(reader); strings.Contains(body, "FINDING-TARGET") || strings.Contains(body, "FINDING-ERROR") {
		t.Errorf("finding out of sight: %s", body)
	}
	h.expect(reader, http.MethodGet, "/api/v1/commands/"+id+"/logs", "", http.StatusNotFound)

	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, reader.id, tid, asset)
	if _, body := h.commandViews(reader); !strings.Contains(body, "FINDING-TARGET") || !strings.Contains(body, "FINDING-ERROR") {
		t.Errorf("finding in sight: %s", body)
	}
	if got := h.expect(reader, http.MethodGet, "/api/v1/commands/"+id+"/logs", "", http.StatusOK); !strings.Contains(got, "FINDING-LOG") {
		t.Errorf("log of a finding in sight: %s", got)
	}
}
