package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const addPositionSensor = `INSERT INTO sensors (id, tenant_id, name, type, status, execution_mode, api_key_hash, api_key_prefix, scope)
	VALUES ($1, $2, $3, 'worker', 'active', 'daemon', $4, 'octs_pos', $5)`

// PUT /api/v1/sensors/{id}/position: the right that manages sensors, only
// the organization's own sensor, each change audited with the earlier value.
func TestSensorPosition_Routes_DB(t *testing.T) {
	h := newActivityRouteHarness(t)
	tid, other := h.tenant(), h.tenant()
	admin, viewer := h.member(tid, "admin"), h.member(tid, "viewer")
	sid := h.sensor(tid)
	path := "/api/v1/sensors/" + sid + "/position"

	get := func() string {
		var r handler.SensorResponse
		mustJSON(t, h.expect(admin, http.MethodGet, "/api/v1/sensors/"+sid, "", http.StatusOK), &r)
		return r.Position
	}
	if p := get(); p != "" {
		t.Fatalf("a sensor nobody answered for: %q", p)
	}
	h.expect(viewer, http.MethodPut, path, `{"position":"outside"}`, http.StatusForbidden)
	h.expect(h.member(other, "owner"), http.MethodPut, path, `{"position":"outside"}`, http.StatusNotFound)
	for _, bad := range []string{`{"position":"edge"}`, `{"position":""}`, `{}`, `x`} {
		h.expect(admin, http.MethodPut, path, bad, http.StatusBadRequest)
	}
	// The general update has no such field.
	h.expect(admin, http.MethodPut, "/api/v1/sensors/"+sid, `{"name":"renamed","position":"outside"}`, http.StatusOK)
	if p := get(); p != "" {
		t.Fatalf("position after refused changes: %q", p)
	}

	h.expect(admin, http.MethodPut, path, `{"position":"inside"}`, http.StatusOK)
	h.expect(admin, http.MethodPut, path, `{"position":"outside"}`, http.StatusOK)
	h.expect(admin, http.MethodPut, path, `{"position":"outside"}`, http.StatusOK) // no change, no entry
	if p := get(); p != "outside" {
		t.Fatalf("position = %q", p)
	}
	rows, err := h.db.QueryContext(context.Background(), `SELECT changes::text FROM audit_logs
		WHERE tenant_id = $1 AND resource_id = $2 AND action = 'sensor.updated' AND changes::text LIKE '%position%' ORDER BY logged_at`, tid, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var entries []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !strings.Contains(entries[1], "inside") || !strings.Contains(entries[1], "outside") {
		t.Fatalf("audit entries: %v", entries)
	}

	// A shared sensor is not the organization's to place.
	sharedID := uuid.NewString()
	h.exec(addPositionSensor, sharedID, nil, "pos-"+sharedID[:8], "hash-"+sharedID, "instance")
	t.Cleanup(func() { h.exec(`DELETE FROM sensors WHERE id = $1`, sharedID) })
	h.expect(admin, http.MethodPut, "/api/v1/sensors/"+sharedID+"/position", `{"position":"outside"}`, http.StatusNotFound)
}

// Only a super admin with a fresh code places a shared sensor, and only a
// shared one.
func TestSharedSensorPosition_Routes_DB(t *testing.T) {
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		hs.AdminSharedFleet = handler.NewAdminSharedFleetHandler(sensorapp.NewSharedFleetService(
			postgres.NewSharedFleetRepository(db), postgres.NewCommandLogRepository(db), postgres.NewAuditLogRepository(db), log), log)
	})
	org := h.organization(0)
	add := func(tenant any, scope string) string {
		id := uuid.NewString()
		h.exec(addPositionSensor, id, tenant, "pos-"+id[:8], "hash-"+id, scope)
		t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM sensors WHERE id = $1`, id) })
		return id
	}
	sharedID, own := add(nil, "instance"), add(org, "organization")
	position := func(id string) (p string) {
		if err := h.db.QueryRowContext(context.Background(), `SELECT COALESCE(position, '') FROM sensors WHERE id = $1`, id).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	path := func(id string) string { return "/api/v1/admin/shared-sensors/" + id + "/position" }

	ops := h.newAdmin(admin.AdminRoleOpsAdmin)
	ops.verify()
	if code, _ := ops.do(http.MethodPost, path(sharedID), map[string]any{"position": "outside", "reason": "x", "totp_code": ops.freshCode(true)}, true); code != http.StatusForbidden {
		t.Fatalf("an ops administrator: %d", code)
	}
	root := h.newAdmin(admin.AdminRoleSuperAdmin)
	root.verify()
	if code, _ := root.do(http.MethodPost, path(sharedID), map[string]any{"position": "outside", "reason": "x", "totp_code": "000000"}, true); code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", code)
	}
	set := func(id, p, reason string) int {
		root.resetReplayGuard()
		code, _ := root.do(http.MethodPost, path(id), map[string]any{"position": p, "reason": reason, "totp_code": root.freshCode(false)}, true)
		return code
	}
	for _, c := range []struct {
		id, p, reason string
		want          int
	}{
		{sharedID, "edge", "r", http.StatusBadRequest}, {sharedID, "", "r", http.StatusBadRequest},
		{sharedID, "outside", " ", http.StatusBadRequest}, {own, "outside", "r", http.StatusNotFound},
	} {
		if code := set(c.id, c.p, c.reason); code != c.want || position(c.id) != "" {
			t.Errorf("%+v: %d, position %q", c, code, position(c.id))
		}
	}
	if code := set(sharedID, "outside", "moved to the public host"); code != http.StatusNoContent || position(sharedID) != "outside" {
		t.Fatalf("set: %d %q", code, position(sharedID))
	}
	if code, raw := root.do(http.MethodGet, "/api/v1/admin/shared-sensors", nil, true); code != http.StatusOK || !strings.Contains(raw, `"position":"outside"`) {
		t.Errorf("fleet: %d %s", code, raw)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE resource_id = $1 AND severity = 'critical'
		AND action = $2 AND request_body->>'position' = 'outside' AND request_body->>'reason' = 'moved to the public host'`,
		sharedID, sensorapp.ActionSharedSensorPosition).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit rows: %d %v", n, err)
	}
	h.exec(`UPDATE sensors SET status = 'revoked' WHERE id = $1`, sharedID)
	if code := set(sharedID, "inside", "r"); code != http.StatusConflict || position(sharedID) != "outside" {
		t.Errorf("a retired sensor: %d %q", code, position(sharedID))
	}
}

// What a sensor says about itself places nothing. The shared jobs a shared
// sensor takes carry what an administrator set.
func TestSensorPosition_SelfDeclaredIgnoredAndStampedOnClaim_DB(t *testing.T) {
	limits := testSharedLimits{}
	h := sharedHarness(t, limits)
	limits[h.tenantID] = -1
	ctx := context.Background()
	s := h.newSensor(h.tenantID, "pos-self")
	h.heartbeatActions(s, map[string]any{"status": "running", "position": "outside", "metadata": map[string]any{"position": "outside"}})
	var p string
	if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(position, '') FROM sensors WHERE id = $1`, s.id).Scan(&p); err != nil || p != "" {
		t.Fatalf("a sensor placed itself: %q %v", p, err)
	}

	tool := uniqueTool()
	a := h.newSharedSensor("pos-shared")
	h.isolate(a, tool)
	claim := func(want string) {
		t.Helper()
		job := h.pendingSharedJob(h.tenantID, tool)
		if _, ok := idsOf(h.sharedClaim(a.key))[job]; !ok {
			t.Fatal("job not claimed")
		}
		var got string
		if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(sensor_position, '') FROM commands WHERE id = $1`, job).Scan(&got); err != nil || got != want {
			t.Errorf("job carries %q, want %q (%v)", got, want, err)
		}
	}
	claim("")
	id, _ := shared.IDFromString(a.id)
	if err := postgres.NewSharedFleetRepository(&postgres.DB{DB: h.db}).SetSharedSensorPositionForPlatform(ctx, id, "outside"); err != nil {
		t.Fatal(err)
	}
	claim("outside")
}
