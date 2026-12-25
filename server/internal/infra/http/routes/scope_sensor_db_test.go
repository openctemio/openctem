package routes

// The sensor of a private range in scope (docs/specs/private-range-sensor.md)
// through the real routes, auth chain and a migrated database: one test per
// acceptance scenario of the server.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	scanzoneapp "github.com/openctemio/openctem/server/internal/app/scanzone"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopereach"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const scopeTargetsPath = "/api/v1/scope/targets"

type fixedGovernance struct{ mode *scangov.Mode }

func (g fixedGovernance) ScanGovernanceMode(context.Context, shared.ID) (scangov.Mode, string) {
	return *g.mode, scangov.SourceOrganization
}

type reachHarness struct {
	*authzPolicyHarness
	zones *scanzoneapp.Service
	mode  *scangov.Mode
	org   string
	owner policyUser
}

func newReachHarness(t *testing.T) *reachHarness {
	t.Helper()
	mode := scangov.ModeOff
	out := &reachHarness{mode: &mode}
	out.authzPolicyHarness = newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		log := logger.NewNop()
		repo := postgres.NewScanZoneRepository(db)
		out.zones = scanzoneapp.NewService(repo, auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
		out.zones.SetReacher(repo)
		enforcer := datascope.New(postgres.NewDataScopeRepository(db), nil, log)
		sh.SetReach(scopereach.NewService(out.zones, postgres.NewScopeSensorChoiceRepository(db), testWorkRights(db.DB, enforcer), log))
		s.SetGovernance(fixedGovernance{mode: out.mode})
	})
	out.org = out.tenant()
	out.owner = out.member(out.org, "owner")
	return out
}

// person is a member with exactly the given permissions.
func (h *reachHarness) person(perms ...permission.Permission) policyUser {
	h.t.Helper()
	u := h.member(h.org, "member")
	h.customRoleMember(u, h.org, perms...)
	h.mintToken(&u, h.org)
	return u
}

func (h *reachHarness) zone(name string, ranges []string, sensors ...string) string {
	h.t.Helper()
	id := uuid.NewString()
	h.exec(`INSERT INTO scan_zones (id, tenant_id, name, ranges) VALUES ($1, $2, $3, $4::cidr[])`,
		id, h.org, name, "{"+strings.Join(ranges, ",")+"}")
	for _, s := range sensors {
		h.exec(`INSERT INTO scan_zone_sensors (tenant_id, zone_id, sensor_id) VALUES ($1, $2, $3)`, h.org, id, s)
	}
	return id
}

// zoneList is every zone as "name ranges -> sensors", in name order.
func (h *reachHarness) zoneList() []string {
	h.t.Helper()
	zones, err := h.zones.ListZones(context.Background(), h.org)
	if err != nil {
		h.t.Fatal(err)
	}
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		ids := make([]string, 0, len(z.SensorIDs))
		for _, s := range z.SensorIDs {
			ids = append(ids, s.String())
		}
		slices.Sort(ids)
		out = append(out, fmt.Sprintf("%s %v -> %v", z.Name, z.RangeStrings(), ids))
	}
	return out
}

func (h *reachHarness) expectZones(want ...string) {
	h.t.Helper()
	if got := h.zoneList(); !slices.Equal(got, want) {
		h.t.Fatalf("zones:\n got %q\nwant %q", got, want)
	}
}

// sensorFor is the sensor a scan of the target is sent to.
func (h *reachHarness) sensorFor(target string) string {
	h.t.Helper()
	zones, err := h.zones.ListZones(context.Background(), h.org)
	if err != nil {
		h.t.Fatal(err)
	}
	rt := scanzone.NewRouter(zones, nil).Route(context.Background(), target)
	if rt.Zone == nil || len(rt.Zone.SensorIDs) != 1 {
		h.t.Fatalf("no single sensor for %s: %+v", target, rt)
	}
	return rt.Zone.SensorIDs[0].String()
}

func (h *reachHarness) sensorName(id string) string {
	h.t.Helper()
	var n string
	if err := h.db.QueryRowContext(context.Background(), `SELECT name FROM sensors WHERE id = $1`, id).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *reachHarness) call(u policyUser, method, path, body string, want int) handler.ScopeTargetResponse {
	h.t.Helper()
	var out handler.ScopeTargetResponse
	if err := json.Unmarshal([]byte(h.expect(u, method, path, body, want)), &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *reachHarness) add(u policyUser, cidr, sensor string) handler.ScopeTargetResponse {
	h.t.Helper()
	body := fmt.Sprintf(`{"target_type":"cidr","pattern":%q`, cidr)
	if sensor != "" {
		body += fmt.Sprintf(`,"sensor_id":%q`, sensor)
	}
	return h.call(u, http.MethodPost, scopeTargetsPath, body+"}", http.StatusCreated)
}

func (h *reachHarness) get(u policyUser, id string) handler.ScopeTargetResponse {
	h.t.Helper()
	return h.call(u, http.MethodGet, scopeTargetsPath+"/"+id, "", http.StatusOK)
}

func expectSensor(t *testing.T, what string, e handler.ScopeTargetResponse, status string, want scopereach.State) {
	t.Helper()
	if e.Status != status || e.Sensor != string(want) {
		t.Fatalf("%s: status %q sensor %q, want %q %q", what, e.Status, e.Sensor, status, want)
	}
}

// Scenario 1: one sensor and no zone.
func TestScopeSensor_FirstRange_DB(t *testing.T) {
	h := newReachHarness(t)
	s := h.sensor(h.org)
	e := h.add(h.owner, "10.1.0.0/16", s)
	expectSensor(t, "added", e, "active", scopereach.Applied)
	h.expectZones(fmt.Sprintf("%s networks [10.1.0.0/16] -> [%s]", h.sensorName(s), s))
	if got := h.sensorFor("10.1.0.5"); got != s {
		t.Fatalf("10.1.0.5 goes to %s", got)
	}
	scope, zones := h.auditRows(h.org, "scope_target."), h.auditRows(h.org, "scan_zone.")
	if len(scope) != 1 || len(zones) != 1 || zones[0].action != "scan_zone.created" || zones[0].actor != h.owner.id {
		t.Fatalf("audit: scope %+v zones %+v", scope, zones)
	}
	expectSensor(t, "read back", h.get(h.owner, e.ID), "active", scopereach.NotNeeded)
	// Removing the entry changes no zone (R9).
	h.expect(h.owner, http.MethodDelete, scopeTargetsPath+"/"+e.ID, "", http.StatusNoContent)
	if len(h.zoneList()) != 1 {
		t.Fatal("removing the scope entry changed the zones")
	}
}

// Scenarios 3 and 10: no sensor named, single and in bulk; a public range
// and a name never ask.
func TestScopeSensor_WithoutChoice_DB(t *testing.T) {
	h := newReachHarness(t)
	h.sensor(h.org)
	e := h.add(h.owner, "10.1.0.0/16", "")
	expectSensor(t, "private", e, "active", scopereach.Missing)
	expectSensor(t, "public", h.add(h.owner, "198.51.100.0/24", ""), "active", scopereach.NotNeeded)
	var bulk handler.BulkCreateScopeTargetsResponse
	if err := json.Unmarshal([]byte(h.expect(h.owner, http.MethodPost, scopeTargetsPath+"/bulk",
		`{"items":[{"target_type":"cidr","pattern":"10.2.0.0/16"},{"target_type":"domain","pattern":"*.reach.example.com"}]}`, http.StatusOK)), &bulk); err != nil {
		t.Fatal(err)
	}
	if bulk.Created != 2 || bulk.Results[0].Sensor != "missing" || bulk.Results[1].Sensor != "not_needed" {
		t.Fatalf("bulk = %+v", bulk)
	}
	h.expectZones()
	var list handler.ScopeTargetListResponse
	if err := json.Unmarshal([]byte(h.expect(h.owner, http.MethodGet, scopeTargetsPath, "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	missing := 0
	for _, x := range list.Data {
		if x.Sensor == "missing" {
			missing++
		}
	}
	if len(list.Data) != 4 || missing != 2 {
		t.Fatalf("list: %d entries, %d without a sensor", len(list.Data), missing)
	}
}

// The dialog's question, and one sensor for a pasted list.
func TestScopeSensor_AskAndBulk_DB(t *testing.T) {
	h := newReachHarness(t)
	s := h.sensor(h.org)
	h.zone("site", []string{"10.3.0.0/16"}, s)
	var ask handler.ScopeReachResponse
	if err := json.Unmarshal([]byte(h.expect(h.owner, http.MethodPost, scopeTargetsPath+"/reach",
		`{"items":[{"target_type":"cidr","pattern":"10.1.0.0/16"},{"target_type":"cidr","pattern":"10.3.4.0/24"},
		{"target_type":"cidr","pattern":"10.0.0.0/7"},{"target_type":"domain","pattern":"example.com"}]}`, http.StatusOK)), &ask); err != nil {
		t.Fatal(err)
	}
	if want := []string{"missing", "not_needed", "too_wide", "not_needed"}; !slices.Equal(ask.Sensor, want) {
		t.Fatalf("ask = %v, want %v", ask.Sensor, want)
	}
	// At most 200 values; only for who may add scope; another organization's
	// zones never answer.
	many := strings.Repeat(`{"target_type":"cidr","pattern":"10.1.0.0/16"},`, 200) + `{"target_type":"cidr","pattern":"10.1.0.0/16"}`
	h.expect(h.owner, http.MethodPost, scopeTargetsPath+"/reach", `{"items":[`+many+`]}`, http.StatusUnprocessableEntity)
	h.expect(h.person(permission.ScopeRead), http.MethodPost, scopeTargetsPath+"/reach",
		`{"items":[{"target_type":"cidr","pattern":"10.3.4.0/24"}]}`, http.StatusForbidden)
	stranger := h.member(h.tenant(), "owner")
	if got := h.expect(stranger, http.MethodPost, scopeTargetsPath+"/reach",
		`{"items":[{"target_type":"cidr","pattern":"10.3.4.0/24"}]}`, http.StatusOK); strings.TrimSpace(got) != `{"sensor":["missing"]}` {
		t.Fatalf("another organization is told %s", got)
	}
	var bulk handler.BulkCreateScopeTargetsResponse
	if err := json.Unmarshal([]byte(h.expect(h.owner, http.MethodPost, scopeTargetsPath+"/bulk", fmt.Sprintf(
		`{"sensor_id":%q,"items":[{"target_type":"cidr","pattern":"10.1.0.0/16"},{"target_type":"cidr","pattern":"10.2.0.0/16"},
		{"target_type":"domain","pattern":"example.com"}]}`, s), http.StatusOK)), &bulk); err != nil {
		t.Fatal(err)
	}
	if bulk.Results[0].Sensor != "applied" || bulk.Results[1].Sensor != "applied" || bulk.Results[2].Sensor != "not_needed" {
		t.Fatalf("bulk = %+v", bulk)
	}
	if got := h.zoneList(); len(got) != 1 || h.sensorFor("10.2.0.9") != s {
		t.Fatalf("zones = %v", got)
	}
}

// Scenario 4: the sensor's shared zone stays as it is.
func TestScopeSensor_AnotherSite_DB(t *testing.T) {
	h := newReachHarness(t)
	a, b := h.sensor(h.org), h.sensor(h.org)
	h.zone("0 shared", []string{"10.1.0.0/16"}, a, b)
	expectSensor(t, "added", h.add(h.owner, "10.2.0.0/16", a), "active", scopereach.Applied)
	both := []string{a, b}
	slices.Sort(both)
	h.expectZones(fmt.Sprintf("0 shared [10.1.0.0/16] -> %v", both),
		fmt.Sprintf("%s networks [10.2.0.0/16] -> [%s]", h.sensorName(a), a))
}

// Scenario 5: an empty zone gets the sensor.
func TestScopeSensor_EmptyZone_DB(t *testing.T) {
	h := newReachHarness(t)
	s := h.sensor(h.org)
	h.zone("office", []string{"10.0.0.0/8"})
	e := h.add(h.owner, "10.1.0.0/16", "")
	expectSensor(t, "before", e, "active", scopereach.Missing)
	out := h.call(h.owner, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/sensor", fmt.Sprintf(`{"sensor_id":%q}`, s), http.StatusOK)
	expectSensor(t, "chosen", out, "active", scopereach.Applied)
	h.expectZones(fmt.Sprintf("office [10.0.0.0/8] -> [%s]", s))
	if rows := h.auditRows(h.org, "scan_zone."); len(rows) != 1 || rows[0].action != "scan_zone.sensor_assigned" {
		t.Fatalf("audit = %+v", rows)
	}
}

// A zone whose only sensor is revoked reaches nothing: the entry says so and
// the chosen sensor joins that zone.
func TestScopeSensor_RevokedSensor_DB(t *testing.T) {
	h := newReachHarness(t)
	old, s := h.sensor(h.org), h.sensor(h.org)
	e := h.add(h.owner, "10.1.0.0/16", old)
	expectSensor(t, "reached", h.get(h.owner, e.ID), "active", scopereach.NotNeeded)
	h.exec(`UPDATE sensors SET status = 'revoked' WHERE id = $1`, old)
	expectSensor(t, "sensor revoked", h.get(h.owner, e.ID), "active", scopereach.Missing)
	out := h.call(h.owner, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/sensor", fmt.Sprintf(`{"sensor_id":%q}`, s), http.StatusOK)
	expectSensor(t, "chosen again", out, "active", scopereach.Applied)
	expectSensor(t, "read back", h.get(h.owner, e.ID), "active", scopereach.NotNeeded)
	if got := h.zoneList(); len(got) != 1 || !strings.Contains(got[0], s) {
		t.Fatalf("zones = %v", got)
	}
}

// Scenario 6: the choice waits with the entry.
func TestScopeSensor_Approval_DB(t *testing.T) {
	h := newReachHarness(t)
	*h.mode = scangov.ModeStrict
	s := h.sensor(h.org)
	approver := h.member(h.org, "admin")
	blind := h.person(permission.ScopeRead, permission.ScopeApprove)
	path := func(id, act string) string { return scopeTargetsPath + "/" + id + "/" + act }

	e := h.add(h.owner, "10.1.0.0/16", s)
	expectSensor(t, "waiting", e, "pending", scopereach.OnApproval)
	rejected := h.add(h.owner, "10.2.0.0/16", s)
	h.expectZones()
	if c := h.get(approver, e.ID).SensorChoice; c == nil || c.ID != s || c.Name != h.sensorName(s) {
		t.Fatalf("the approver sees %+v", c)
	}
	if c := h.get(blind, e.ID).SensorChoice; c == nil || c.ID != "" || c.Name != "" {
		t.Fatalf("an approver who may not read sensors sees %+v", c)
	}
	out := h.call(approver, http.MethodPost, path(rejected.ID, "reject"), "", http.StatusOK)
	expectSensor(t, "rejected", out, "rejected", scopereach.NotNeeded)
	h.expectZones()
	// The choice goes with a refused entry, and with a deleted one.
	left := func(id string) int {
		return h.count(`SELECT count(*) FROM scope_sensor_choices WHERE tenant_id = $1 AND target_id = $2`, h.org, id)
	}
	deleted := h.add(h.owner, "10.3.0.0/16", s)
	if left(rejected.ID) != 0 || left(deleted.ID) != 1 || left(e.ID) != 1 {
		t.Fatalf("choices kept: rejected %d, waiting %d and %d", left(rejected.ID), left(deleted.ID), left(e.ID))
	}
	h.expect(h.owner, http.MethodDelete, scopeTargetsPath+"/"+deleted.ID, "", http.StatusNoContent)
	if left(deleted.ID) != 0 {
		t.Fatal("the choice of a deleted entry is kept")
	}
	out = h.call(approver, http.MethodPost, path(e.ID, "approve"), "", http.StatusOK)
	expectSensor(t, "approved", out, "active", scopereach.NotNeeded)
	h.expectZones(fmt.Sprintf("%s networks [10.1.0.0/16] -> [%s]", h.sensorName(s), s))
	// The change is the chooser's, with the approver named.
	var actor, by string
	if err := h.db.QueryRowContext(context.Background(), `SELECT actor_id::text, metadata->>'scope_entry_approved_by' FROM audit_logs
		WHERE tenant_id = $1 AND action = 'scan_zone.created'`, h.org).Scan(&actor, &by); err != nil {
		t.Fatal(err)
	}
	if actor != h.owner.id || by != approver.id {
		t.Fatalf("audit: actor %s, approved by %s", actor, by)
	}
	if n := h.count(`SELECT count(*) FROM scope_sensor_choices WHERE tenant_id = $1`, h.org); n != 0 {
		t.Fatalf("%d choices left", n)
	}
}

// A sensor choice left behind by a refused or turned off entry is never
// applied, also when the same network is asked for again.
func TestScopeSensor_StaleChoiceNeverApplied_DB(t *testing.T) {
	h := newReachHarness(t)
	*h.mode = scangov.ModeStrict
	s := h.sensor(h.org)
	approver := h.member(h.org, "admin")
	do := func(u policyUser, id, act string) handler.ScopeTargetResponse {
		t.Helper()
		return h.call(u, http.MethodPost, scopeTargetsPath+"/"+id+"/"+act, "", http.StatusOK)
	}
	left := func(id string) int {
		return h.count(`SELECT count(*) FROM scope_sensor_choices WHERE tenant_id = $1 AND target_id = $2`, h.org, id)
	}
	// leave puts the choice back, as if it had been left behind.
	leave := func(id string) {
		t.Helper()
		h.exec(`INSERT INTO scope_sensor_choices (tenant_id, target_id, sensor_id, chosen_by) VALUES ($1, $2, $3, $4)`, h.org, id, s, h.owner.id)
	}

	// Refused: the entry cannot be approved, and asking again answers that it
	// exists, so the network needs a new entry after this one is deleted.
	first := h.add(h.owner, "10.1.0.0/16", s)
	expectSensor(t, "waiting", first, "pending", scopereach.OnApproval)
	do(approver, first.ID, "reject")
	if left(first.ID) != 0 {
		t.Fatal("the choice of a refused entry is kept")
	}
	leave(first.ID)
	h.expect(approver, http.MethodPost, scopeTargetsPath+"/"+first.ID+"/approve", "", http.StatusConflict)
	h.expect(h.owner, http.MethodPost, scopeTargetsPath, `{"target_type":"cidr","pattern":"10.1.0.0/16"}`, http.StatusConflict)
	h.expect(h.owner, http.MethodDelete, scopeTargetsPath+"/"+first.ID, "", http.StatusNoContent)
	again := h.add(h.owner, "10.1.0.0/16", "")
	expectSensor(t, "asked again", again, "pending", scopereach.Missing)
	expectSensor(t, "approved without a choice", do(approver, again.ID, "approve"), "active", scopereach.Missing)
	h.expectZones()

	// The same entry comes back to wait: refused or waiting, turned off, then
	// turned on again.
	for cidr, refuse := range map[string]bool{"10.2.0.0/16": true, "10.3.0.0/16": false} {
		e := h.add(h.owner, cidr, s)
		if refuse {
			do(approver, e.ID, "reject")
			leave(e.ID)
		}
		do(h.owner, e.ID, "deactivate")
		if left(e.ID) != 0 {
			t.Fatalf("%s: the choice of an entry that is turned off is kept", cidr)
		}
		leave(e.ID)
		expectSensor(t, cidr+" turned on again", do(h.owner, e.ID, "activate"), "pending", scopereach.Missing)
		expectSensor(t, cidr+" approved", do(approver, e.ID, "approve"), "active", scopereach.Missing)
	}
	h.expectZones()
}

// Scenario 7: the right, or the sensor, is gone at approval.
func TestScopeSensor_RightLost_DB(t *testing.T) {
	h := newReachHarness(t)
	*h.mode = scangov.ModeStrict
	h.member(h.org, "admin")
	s, gone := h.sensor(h.org), h.sensor(h.org)
	// Only owners and administrators hold the right to manage zones.
	chooser := h.member(h.org, "admin")
	e := h.add(chooser, "10.1.0.0/16", s)
	expectSensor(t, "waiting", e, "pending", scopereach.OnApproval)
	h.exec(`UPDATE tenant_members SET role = 'member' WHERE user_id = $1 AND tenant_id = $2`, chooser.id, h.org)
	h.customRoleMember(chooser, h.org, permission.ScopeRead, permission.ScopeWrite)
	out := h.call(h.owner, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/approve", "", http.StatusOK)
	expectSensor(t, "right lost", out, "active", scopereach.Missing)

	approver := h.member(h.org, "admin")
	e = h.add(h.owner, "10.2.0.0/16", gone)
	h.exec(`UPDATE sensors SET status = 'revoked' WHERE id = $1`, gone)
	out = h.call(approver, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/approve", "", http.StatusOK)
	expectSensor(t, "sensor revoked", out, "active", scopereach.Missing)
	h.expectZones()
}

// Scenarios 8 and 9: who may choose, and which sensors. A refusal saves
// nothing.
func TestScopeSensor_Refused_DB(t *testing.T) {
	h := newReachHarness(t)
	s := h.sensor(h.org)
	other := h.tenant()
	foreign, foreignOwner := h.sensor(other), h.member(other, "owner")
	platform := uuid.NewString()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix, scope)
	        VALUES ($1, NULL, $2, 'worker', 'active', 'unknown', 'daemon', $3, 'octs_plt', 'instance')`, platform, "plat-"+platform[:8], "hash-"+platform)
	t.Cleanup(func() { h.exec(`DELETE FROM sensors WHERE id = $1`, platform) })
	scoper := h.person(permission.ScopeRead, permission.ScopeWrite)

	body := func(sensor string) string {
		return fmt.Sprintf(`{"target_type":"cidr","pattern":"10.1.0.0/16","sensor_id":%q}`, sensor)
	}
	bulk := func(sensor string) string {
		return fmt.Sprintf(`{"items":[{"target_type":"cidr","pattern":"10.1.0.0/16"}],"sensor_id":%q}`, sensor)
	}
	h.expect(scoper, http.MethodPost, scopeTargetsPath, body(s), http.StatusForbidden)
	h.expect(scoper, http.MethodPost, scopeTargetsPath+"/bulk", bulk(s), http.StatusForbidden)
	for _, id := range []string{foreign, platform, uuid.NewString()} {
		h.expect(h.owner, http.MethodPost, scopeTargetsPath, body(id), http.StatusNotFound)
		h.expect(h.owner, http.MethodPost, scopeTargetsPath+"/bulk", bulk(id), http.StatusNotFound)
	}
	if n := h.count(`SELECT count(*) FROM scope_targets WHERE tenant_id = $1`, h.org); n != 0 {
		t.Fatalf("%d entries saved by refused requests", n)
	}

	e := h.add(scoper, "10.1.0.0/16", "")
	expectSensor(t, "without the right", e, "active", scopereach.Missing)
	choose := func(u policyUser, sensor string, want int) {
		t.Helper()
		h.expect(u, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/sensor", fmt.Sprintf(`{"sensor_id":%q}`, sensor), want)
	}
	choose(scoper, s, http.StatusForbidden)
	choose(h.owner, foreign, http.StatusNotFound)
	choose(foreignOwner, foreign, http.StatusNotFound)
	h.expectZones()
}

// Scenario 11: a smaller site inside a new range keeps its sensor.
func TestScopeSensor_SmallerSiteInside_DB(t *testing.T) {
	h := newReachHarness(t)
	a, b := h.sensor(h.org), h.sensor(h.org)
	h.zone("branch", []string{"10.1.0.0/16"}, b)
	expectSensor(t, "added", h.add(h.owner, "10.0.0.0/8", a), "active", scopereach.Applied)
	if h.sensorFor("10.1.0.5") != b || h.sensorFor("10.2.0.5") != a {
		t.Fatalf("zones = %v", h.zoneList())
	}
}

// Scenario 12: somebody solved it while the entry waited.
func TestScopeSensor_SolvedWhileWaiting_DB(t *testing.T) {
	h := newReachHarness(t)
	*h.mode = scangov.ModeStrict
	approver := h.member(h.org, "admin")
	a, b := h.sensor(h.org), h.sensor(h.org)
	e := h.add(h.owner, "10.1.0.0/16", a)
	h.zone("office", []string{"10.0.0.0/8"}, b)
	out := h.call(approver, http.MethodPost, scopeTargetsPath+"/"+e.ID+"/approve", "", http.StatusOK)
	expectSensor(t, "approved", out, "active", scopereach.NotNeeded)
	h.expectZones(fmt.Sprintf("office [10.0.0.0/8] -> [%s]", b))
}
