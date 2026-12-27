package routes

// A bulk change by filter reads its author's rights again before every
// chunk, over the real route, services and a migrated database. Each case
// takes something away (or gives it back) when the first chunk is recorded,
// and reads what the rest of the change did.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb/sqlcount"
	"github.com/openctemio/openctem/server/pkg/domain/operation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	brOwnerRole  = "00000000-0000-0000-0000-000000000001"
	brAdminRole  = "00000000-0000-0000-0000-000000000002"
	brViewerRole = "00000000-0000-0000-0000-000000000004"
)

// hookedOperations calls after when the n-th chunk (from 1) is recorded.
type hookedOperations struct {
	operation.Store
	mu    sync.Mutex
	n     int
	after func(n int)
}

func (s *hookedOperations) Advance(ctx context.Context, tenantID, id shared.ID, p operation.Progress) error {
	err := s.Store.Advance(ctx, tenantID, id, p)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if s.after != nil {
		s.after(s.n)
	}
	return err
}

type brOperation struct {
	bfOperation
	Remaining  int    `json:"remaining"`
	StopReason string `json:"stop_reason"`
	Error      string `json:"error"`
	Items      []struct {
		Outcome string `json:"outcome"`
		Reason  string `json:"reason"`
	} `json:"items"`
}

type brHarness struct {
	*gsHarness
	ops           *hookedOperations
	author        shared.ID
	assetC        shared.ID
	teamRole      shared.ID // the author's own role when they are a member
	start         string    // the findings' status before the change
	afterFirst    int       // findings changed when the first chunk was recorded
	afterFirstOnC int
}

// newBulkRightsHarness: n findings, half on A1 and half on C1. An
// administrator author holds the system role; a member author holds a role
// with brPerms and the scope rows of A1 and C1.
func newBulkRightsHarness(t *testing.T, admin bool, n int) *brHarness {
	t.Helper()
	h := &brHarness{gsHarness: newBulkByFilterHarness(t), author: shared.NewID(), assetC: shared.NewID(), teamRole: shared.NewID(), start: "new"}
	h.ops = &hookedOperations{Store: postgres.NewOperationRepository(&postgres.DB{DB: h.db})}
	h.vuln.SetOperationStore(h.ops)

	tid, uid := h.tenant.String(), h.author.String()
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'author')`, uid, uid+"@ds.test")
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, uid) })
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
		h.assetC.String(), tid, "br-"+h.assetC.String()+".example.com")
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($1, $2, $3, 'Bulk author', 30)`,
		h.teamRole.String(), tid, "br-"+h.teamRole.String()[:8])
	for _, p := range brPerms() {
		h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, h.teamRole.String(), p)
	}
	if admin {
		h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, uid, tid)
		h.systemRole(brAdminRole, "admin")
	} else {
		h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, uid, tid)
		h.systemRole(brViewerRole, "viewer")
		h.giveTeamRole()
		h.giveAsset(h.assetA)
		h.giveAsset(h.assetC)
	}
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT g.id, $1, CASE WHEN g.i % 2 = 0 THEN $2::uuid ELSE $3::uuid END, 'sast', 'br', 'br', 'low', g.id::text, 'new'
		FROM (SELECT uuid_generate_v7() AS id, i FROM generate_series(1, $4) i) g`,
		tid, h.assetA.String(), h.assetC.String(), n)
	return h
}

func brPerms() []string {
	return []string{
		permission.FindingsRead.String(), permission.FindingsBulkUpdate.String(), permission.FindingsStatus.String(),
		permission.FindingsAssign.String(), permission.FindingsVerify.String(),
	}
}

// systemRole makes role the author's only system role.
func (h *brHarness) systemRole(role, name string) {
	uid, tid := h.author.String(), h.tenant.String()
	h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2 AND role_id IN ($3, $4, $5)`, uid, tid, brOwnerRole, brAdminRole, brViewerRole)
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, uid, tid, role)
	h.exec(`UPDATE tenant_members SET role = $3 WHERE user_id = $1 AND tenant_id = $2`, uid, tid, name)
}

func (h *brHarness) giveTeamRole() {
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, h.author.String(), h.tenant.String(), h.teamRole.String())
}

func (h *brHarness) giveAsset(id shared.ID) {
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.author.String(), h.tenant.String(), id.String())
}

func (h *brHarness) takeAsset(id shared.ID) {
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, h.author.String(), id.String())
}

func (h *brHarness) memberStatus(tenant, status string) {
	h.exec(`UPDATE tenant_members SET status = $3 WHERE user_id = $1 AND tenant_id = $2`, h.author.String(), tenant, status)
}

func (h *brHarness) changed(assets ...shared.ID) int {
	h.t.Helper()
	n := 0
	for _, a := range assets {
		var k int
		if err := h.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND asset_id = $2 AND tool_name = 'br'
			AND (status <> $3 OR assigned_to IS NOT NULL)`, h.tenant.String(), a.String(), h.start).Scan(&k); err != nil {
			h.t.Fatal(err)
		}
		n += k
	}
	return n
}

// once runs loss when the first chunk is recorded, and remembers how many
// findings that chunk changed.
func (h *brHarness) once(loss func()) {
	h.ops.after = func(n int) {
		if n != 1 {
			return
		}
		h.afterFirst = h.changed(h.assetA, h.assetC)
		h.afterFirstOnC = h.changed(h.assetC)
		loss()
	}
}

// run starts the change by the route as the author and reads the operation
// until it ends.
func (h *brHarness) run(admin bool, verb string, n int, extra map[string]any) brOperation {
	h.t.Helper()
	path := map[string]string{"status": "status", "assign": "assignee"}[verb]
	body := map[string]any{"filter": map[string]any{"tool_name": "br"}, "expected_count": n}
	for k, v := range extra {
		body[k] = v
	}
	var code int
	var raw string
	if admin {
		code, raw = h.do(h.author, true, http.MethodPost, "/api/v1/findings/bulk/by-filter/"+path, body)
	} else {
		code, raw = h.doPerms(h.author, brPerms(), http.MethodPost, "/api/v1/findings/bulk/by-filter/"+path, body)
	}
	if code != http.StatusOK && code != http.StatusAccepted {
		h.t.Fatalf("start = %d %.400s", code, raw)
	}
	var res struct {
		Operation brOperation `json:"operation"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		h.t.Fatal(err)
	}
	op := res.Operation
	for deadline := time.Now().Add(2 * time.Minute); op.Status == "running"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			h.t.Fatal("the change never ended")
		}
		// The stand-in sign-in still lets the author read their operation.
		_, raw = h.do(h.author, true, http.MethodGet, op.Self, nil)
		var next brOperation
		if err := json.Unmarshal([]byte(raw), &next); err != nil {
			h.t.Fatal(err)
		}
		op = next
	}
	return op
}

func (h *brHarness) assertStopped(op brOperation, n int, reason string) {
	h.t.Helper()
	if h.afterFirst != 100 {
		h.t.Fatalf("the first chunk changed %d findings, want 100", h.afterFirst)
	}
	if got := h.changed(h.assetA, h.assetC); got != 100 {
		h.t.Errorf("%d findings changed, want the 100 of the first chunk only", got)
	}
	if op.Status != "stopped" || op.StopReason != reason {
		h.t.Errorf("operation = %s %q, want stopped %q", op.Status, op.StopReason, reason)
	}
	if op.Succeeded != 100 || op.Remaining != n-100 || op.Total != n {
		h.t.Errorf("changed %d, left %d of %d; want 100, %d of %d", op.Succeeded, op.Remaining, op.Total, n-100, n)
	}
	if !strings.HasPrefix(op.Error, "Stopped: ") {
		h.t.Errorf("error = %q, want a plain reason", op.Error)
	}
	var stopped int
	if err := h.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.bulk_updated'
		AND metadata->>'operation_id' = $2 AND metadata->>'phase' = 'stopped' AND metadata->>'stop_reason' = $3`,
		h.tenant.String(), op.ID, reason).Scan(&stopped); err != nil || stopped != 1 {
		h.t.Errorf("%d audit rows say why it stopped (%v), want 1", stopped, err)
	}
}

// assertNarrowed: every finding of A1 changed, those of C1 only as far as
// the first chunk; the rest of C1 is skipped and counted.
func (h *brHarness) assertNarrowed(op brOperation) {
	h.t.Helper()
	a, c := h.changed(h.assetA), h.changed(h.assetC)
	if a != 150 || c != h.afterFirstOnC || c == 150 {
		h.t.Errorf("changed %d of A1 and %d of C1, want 150 and the %d of the first chunk", a, c, h.afterFirstOnC)
	}
	if op.Status != "succeeded" || op.Succeeded != a+c || op.Skipped != 150-c || op.Remaining != 0 {
		h.t.Errorf("operation = %s, changed %d, skipped %d, left %d; want succeeded, %d, %d, 0",
			op.Status, op.Succeeded, op.Skipped, op.Remaining, a+c, 150-c)
	}
}

func toConfirmed() map[string]any { return map[string]any{"status": "confirmed"} }

func TestBulkByFilterRights_AuthorDisabledStops(t *testing.T) {
	for name, loss := range map[string]string{
		"membership disabled": `UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`,
		"membership ended":    `UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE user_id = $1 AND tenant_id = $2`,
		"membership removed":  `DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newBulkRightsHarness(t, true, 300)
			h.once(func() { h.exec(loss, h.author.String(), h.tenant.String()) })
			h.assertStopped(h.run(true, "status", 300, toConfirmed()), 300, "person_inactive")
		})
	}
	t.Run("in the background", func(t *testing.T) {
		h := newBulkRightsHarness(t, true, 1100)
		h.once(func() { h.memberStatus(h.tenant.String(), "suspended") })
		h.assertStopped(h.run(true, "status", 1100, toConfirmed()), 1100, "person_inactive")
	})
}

func TestBulkByFilterRights_AuthorDemotedStops(t *testing.T) {
	for _, verb := range []string{"status", "assign"} {
		t.Run(verb, func(t *testing.T) {
			h := newBulkRightsHarness(t, true, 300)
			h.once(func() { h.systemRole(brViewerRole, "viewer") })
			extra := toConfirmed()
			if verb == "assign" {
				extra = map[string]any{"user_id": h.owner.String()}
			}
			h.assertStopped(h.run(true, verb, 300, extra), 300, "permission_lost")
		})
	}
}

// An administrator who becomes a member with the permission, and with the
// data of A1 only, goes on as that member.
func TestBulkByFilterRights_DemotedAuthorKeepsOnlyTheirData(t *testing.T) {
	h := newBulkRightsHarness(t, true, 300)
	h.once(func() {
		h.systemRole(brViewerRole, "viewer")
		h.giveTeamRole()
		h.giveAsset(h.assetA)
	})
	h.assertNarrowed(h.run(true, "status", 300, toConfirmed()))
}

func TestBulkByFilterRights_OnePermissionRemovedStops(t *testing.T) {
	for _, tc := range []struct {
		perm  permission.Permission
		verb  string
		extra map[string]any
	}{
		{permission.FindingsStatus, "status", toConfirmed()},
		{permission.FindingsBulkUpdate, "status", toConfirmed()},
		{permission.FindingsVerify, "status", map[string]any{"status": "resolved", "resolution": "checked"}},
		{permission.FindingsAssign, "assign", nil},
	} {
		t.Run(tc.perm.String(), func(t *testing.T) {
			h := newBulkRightsHarness(t, false, 300)
			if tc.perm == permission.FindingsVerify {
				// Only a finding whose fix was applied can be resolved.
				h.start = "fix_applied"
				h.exec(`UPDATE findings SET status = $2 WHERE tenant_id = $1 AND tool_name = 'br'`, h.tenant.String(), h.start)
			}
			extra := tc.extra
			if tc.verb == "assign" {
				extra = map[string]any{"user_id": h.owner.String()}
			}
			h.once(func() {
				h.exec(`DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2`, h.teamRole.String(), tc.perm.String())
			})
			h.assertStopped(h.run(false, tc.verb, 300, extra), 300, "permission_lost")
		})
	}
}

func TestBulkByFilterRights_DataAccessNarrowed(t *testing.T) {
	t.Run("one asset taken away", func(t *testing.T) {
		h := newBulkRightsHarness(t, false, 300)
		h.once(func() { h.takeAsset(h.assetC) })
		h.assertNarrowed(h.run(false, "status", 300, toConfirmed()))
	})
	// The answer "sees everything" was read when the request came in; it must
	// not be used again for the next chunk.
	t.Run("full data access taken away", func(t *testing.T) {
		h := newBulkRightsHarness(t, false, 300)
		h.takeAsset(h.assetC)
		h.exec(`UPDATE roles SET has_full_data_access = TRUE WHERE id = $1`, h.teamRole.String())
		h.once(func() { h.exec(`UPDATE roles SET has_full_data_access = FALSE WHERE id = $1`, h.teamRole.String()) })
		h.assertNarrowed(h.run(false, "status", 300, toConfirmed()))
	})
}

func TestBulkByFilterRights_UnchangedAuthorGoesOnToTheEnd(t *testing.T) {
	for name, admin := range map[string]bool{"administrator": true, "member": false} {
		t.Run(name, func(t *testing.T) {
			h := newBulkRightsHarness(t, admin, 300)
			op := h.run(admin, "status", 300, toConfirmed())
			if op.Status != "succeeded" || op.Succeeded != 300 || op.Remaining != 0 || op.StopReason != "" || h.changed(h.assetA, h.assetC) != 300 {
				t.Fatalf("operation = %+v, want 300 changed", op)
			}
		})
	}
}

func TestBulkByFilterRights_LostAndGivenBackGoesOn(t *testing.T) {
	h := newBulkRightsHarness(t, true, 300)
	h.once(func() {
		h.memberStatus(h.tenant.String(), "suspended")
		h.memberStatus(h.tenant.String(), "active")
	})
	if op := h.run(true, "status", 300, toConfirmed()); op.Status != "succeeded" || op.Succeeded != 300 {
		t.Fatalf("operation = %+v, want 300 changed", op)
	}
}

// The author is an administrator of another organization too. Losing access
// there stops nothing here; losing it here changes nothing there, and the
// rights held there do not carry the change on.
func TestBulkByFilterRights_OtherOrganizationUntouched(t *testing.T) {
	setup := func(t *testing.T) (*brHarness, string, func() (int, int)) {
		h := newBulkRightsHarness(t, true, 300)
		other, asset := shared.NewID().String(), shared.NewID().String()
		h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "br-"+other)
		t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
		h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, h.author.String(), other)
		h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, h.author.String(), other, brAdminRole)
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
			asset, other, "br-"+asset+".example.com")
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT g.id, $1, $2, 'sast', 'br', 'br', 'low', g.id::text, 'new'
			FROM (SELECT uuid_generate_v7() AS id FROM generate_series(1, 20)) g`, other, asset)
		return h, other, func() (changed, operations int) {
			if err := h.db.QueryRowContext(context.Background(), `SELECT (SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND status <> 'new'),
				(SELECT COUNT(*) FROM operations WHERE tenant_id = $1)`, other).Scan(&changed, &operations); err != nil {
				t.Fatal(err)
			}
			return changed, operations
		}
	}
	t.Run("access lost here", func(t *testing.T) {
		h, _, there := setup(t)
		h.once(func() { h.memberStatus(h.tenant.String(), "suspended") })
		h.assertStopped(h.run(true, "status", 300, toConfirmed()), 300, "person_inactive")
		if c, o := there(); c != 0 || o != 0 {
			t.Errorf("the other organization: %d findings changed, %d operations", c, o)
		}
	})
	t.Run("access lost there", func(t *testing.T) {
		h, other, there := setup(t)
		h.once(func() { h.memberStatus(other, "suspended") })
		if op := h.run(true, "status", 300, toConfirmed()); op.Status != "succeeded" || op.Succeeded != 300 {
			t.Errorf("operation = %+v, want 300 changed", op)
		}
		if c, o := there(); c != 0 || o != 0 {
			t.Errorf("the other organization: %d findings changed, %d operations", c, o)
		}
	})
}

// The statements of each chunk after the first, for the cost of reading the
// rights: the same for every chunk, whatever came before it.
func TestBulkByFilterRights_Cost(t *testing.T) {
	for name, admin := range map[string]bool{"administrator": true, "member": false} {
		t.Run(name, func(t *testing.T) {
			counter := &sqlcount.Counter{}
			prev := dsOpenDB
			dsOpenDB = func(dsn string) (*sql.DB, error) { return sqlcount.Open(dsn, counter) }
			defer func() { dsOpenDB = prev }()
			h := newBulkRightsHarness(t, admin, 1000)
			var at []int
			h.ops.after = func(int) { at = append(at, counter.Snapshot().Statements) }
			if op := h.run(admin, "status", 1000, toConfirmed()); op.Succeeded != 1000 || len(at) != 10 {
				t.Fatalf("operation = %+v, %d chunks", op, len(at))
			}
			perChunk := make([]int, 0, len(at)-1)
			for i := 1; i < len(at); i++ {
				perChunk = append(perChunk, at[i]-at[i-1])
			}
			t.Logf("statements per chunk of 100, %s: %v", name, perChunk)
		})
	}
}
