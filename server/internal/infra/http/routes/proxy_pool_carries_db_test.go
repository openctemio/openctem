package routes

// docs/specs/proxy-pool-destination.md over the real routes and a migrated
// database: a person says where a pool leads, a job of a sensor with a named
// pool follows the answer, and the platform records the network path of each
// claimed job. Requires DATABASE_URL.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
)

type carriesPool struct {
	ID          string     `json:"id"`
	Revision    int        `json:"revision"`
	Carries     string     `json:"carries"`
	Confirmed   *bool      `json:"carries_confirmed"`
	ConfirmedAt *time.Time `json:"carries_confirmed_at"`
}

func (p carriesPool) says(carries string, confirmed bool) bool {
	return p.Carries == carries && p.Confirmed != nil && *p.Confirmed == confirmed && (p.ConfirmedAt != nil) == confirmed
}

func (h *ppHarness) carries(c ppCaller, method, path string, body any, want int) carriesPool {
	h.t.Helper()
	status, raw := h.do(c, method, path, body)
	if status != want {
		h.t.Fatalf("%s %s = %d %s, want %d", method, path, status, raw, want)
	}
	var p carriesPool
	if status < 300 {
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			h.t.Fatal(err)
		}
	}
	return p
}

func TestProxyPools_WhereAPoolLeads(t *testing.T) {
	h := newPPHarness(t)
	a, b := ppCaller{Tenant: h.tenantA}, ppCaller{Tenant: h.tenantB}
	const list = "http://10.0.0.6:3128"

	// Nobody has said it: public targets only, and the API says so.
	p := h.carries(a, http.MethodPost, "/api/v1/proxy-pools/", map[string]any{"name": "new", "endpoints_text": list}, http.StatusCreated)
	path := "/api/v1/proxy-pools/" + p.ID
	if !p.says("public", false) {
		t.Fatalf("a new pool = %+v", p)
	}
	// Another change is not an answer.
	if p = h.carries(a, http.MethodPatch, path, map[string]any{"description": "x"}, http.StatusOK); !p.says("public", false) {
		t.Fatalf("after another change = %+v", p)
	}
	// Refused: another value, and another organization.
	h.carries(a, http.MethodPatch, path, map[string]any{"carries": "internal"}, http.StatusBadRequest)
	h.carries(a, http.MethodPatch, path, map[string]any{"carries": ""}, http.StatusBadRequest)
	h.carries(a, http.MethodPost, "/api/v1/proxy-pools/", map[string]any{"name": "bad", "endpoints_text": list, "carries": "both"}, http.StatusBadRequest)
	h.carries(b, http.MethodPatch, path, map[string]any{"carries": "all"}, http.StatusNotFound)
	if got := h.carries(a, http.MethodGet, path, nil, http.StatusOK); !got.says("public", false) || got.Revision != p.Revision {
		t.Fatalf("a refused answer changed the pool: %+v", got)
	}

	// The answer: stored with who and when, and jobs see a new revision.
	got := h.carries(a, http.MethodPatch, path, map[string]any{"carries": "all"}, http.StatusOK)
	if !got.says("all", true) || got.Revision <= p.Revision {
		t.Fatalf("after the answer = %+v", got)
	}
	var by sql.NullString
	if err := h.db.QueryRowContext(t.Context(), `SELECT carries_set_by FROM proxy_pools WHERE id = $1`, p.ID).Scan(&by); err != nil || by.String != h.admin.String() {
		t.Fatalf("answered by %q (%v)", by.String, err)
	}
	severity := func(id, action string) string {
		t.Helper()
		var s string
		if err := h.db.QueryRowContext(t.Context(), `SELECT severity FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = $3
			AND row_to_json(audit_logs)::text LIKE '%carries%' ORDER BY logged_at DESC, id DESC LIMIT 1`,
			h.tenantA.String(), id, action).Scan(&s); err != nil {
			t.Fatalf("audit entry of the answer: %v", err)
		}
		return s
	}
	if s := severity(p.ID, "proxy_pool.updated"); s != "high" {
		t.Fatalf("severity of the answer = %s, want high", s)
	}

	// The answer can come with the pool.
	p = h.carries(a, http.MethodPost, "/api/v1/proxy-pools/", map[string]any{"name": "segment", "endpoints_text": list, "carries": "all"}, http.StatusCreated)
	if !p.says("all", true) {
		t.Fatalf("a pool created with the answer = %+v", p)
	}
	if s := severity(p.ID, "proxy_pool.created"); s != "high" {
		t.Fatalf("severity of a pool created with the answer = %s, want high", s)
	}

	// Confirming what the pool does already changes nothing for the jobs,
	// but it is an answer and is in the audit log.
	h.exec(`UPDATE proxy_pools SET carries_set_at = NULL, carries_set_by = NULL WHERE id = $1`, p.ID)
	same := h.carries(a, http.MethodPatch, "/api/v1/proxy-pools/"+p.ID, map[string]any{"carries": "all"}, http.StatusOK)
	if !same.says("all", true) || same.Revision != p.Revision {
		t.Fatalf("after confirming = %+v, revision was %d", same, p.Revision)
	}
	if s := severity(p.ID, "proxy_pool.updated"); s != "high" {
		t.Fatalf("severity of the confirmation = %s, want high", s)
	}
}

func (h *ctlHarness) leads(poolID, carries string) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), `UPDATE proxy_pools SET carries = $2, carries_set_at = now() WHERE id = $1`, poolID, carries); err != nil {
		h.t.Fatalf("say where the pool leads: %v", err)
	}
}

func (h *ctlHarness) namePool(tenantID, sensorID, poolID string) {
	h.t.Helper()
	if err := h.egress.AssignSensor(context.Background(), tenantID, sensorID, proxypool.ModePool, poolID, auditapp.AuditContext{}); err != nil {
		h.t.Fatal(err)
	}
}

// claimOne creates a job for the sensor and claims it.
func (h *ctlHarness) claimOne(tenantID string, s ctlSensor) (string, *egressWire) {
	h.t.Helper()
	id := h.newCommand(tenantID, s.id)
	got := h.pollClaim(s)
	if len(got) != 1 || got[0].ID != id {
		h.t.Fatalf("poll = %+v", got)
	}
	return id, egressOf(h.t, got[0].Payload)
}

func TestProxyEgress_NamedPoolFollowsTheAnswer(t *testing.T) {
	h := newCtlHarnessConfig(t, ctlHarnessConfig{secrets: true})
	named, inherits := h.newSensor(h.tenantID, "carries-named"), h.newSensor(h.tenantID, "carries-inherits")
	h.reportCaps(named, "net.confined@1", "egress.upstream@1")
	h.reportCaps(inherits, "net.confined@1", "egress.upstream@1")
	standard := h.newPool(h.tenantID, "default", "http://10.0.0.6:3128", true)
	seg := h.newPool(h.tenantID, "segment", "socks5://10.9.0.1:1080", false)
	// Named before anybody was asked: the API refuses this now.
	if _, err := h.db.ExecContext(t.Context(), `INSERT INTO proxy_sensor_assignments (sensor_id, tenant_id, mode, pool_id) VALUES ($1, $2, 'pool', $3)`,
		named.id, h.tenantID, seg.ID.String()); err != nil {
		t.Fatal(err)
	}

	if _, eg := h.claimOne(h.tenantID, named); eg == nil || eg.PoolID != seg.ID.String() || eg.AppliesTo != proxypool.AppliesPublic {
		t.Fatalf("nobody answered: %+v, want public targets only", eg)
	}
	h.leads(seg.ID.String(), "all")
	if _, eg := h.claimOne(h.tenantID, named); eg == nil || eg.PoolID != seg.ID.String() || eg.AppliesTo != proxypool.AppliesAll {
		t.Fatalf("the pool leads into the network: %+v, want every target", eg)
	}
	h.leads(standard.ID.String(), "all")
	if _, eg := h.claimOne(h.tenantID, inherits); eg == nil || eg.PoolID != standard.ID.String() || eg.AppliesTo != proxypool.AppliesPublic {
		t.Fatalf("the default pool: %+v, want public targets only", eg)
	}
}

func TestProxyEgress_JobRecordsItsNetworkPath(t *testing.T) {
	h := newCtlHarnessConfig(t, ctlHarnessConfig{secrets: true})
	// path is the recorded path of the job's current claim, "" when unknown.
	path := func(id string) string {
		t.Helper()
		var p sql.NullString
		if err := h.db.QueryRowContext(t.Context(), `SELECT CASE WHEN network_path_epoch = lease_epoch THEN network_path END FROM commands WHERE id = $1`, id).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p.String
	}
	s := h.newSensor(h.tenantID, "path")
	h.reportCaps(s, "net.confined@1", "egress.upstream@1")

	// No pool in the organization: direct, and written down as direct.
	id, _ := h.claimOne(h.tenantID, s)
	if got := path(id); got != "direct" {
		t.Fatalf("direct job: %q", got)
	}

	// Handed back and claimed again through a pool: the later claim counts,
	// and a claim without a record does not show the earlier one.
	pool := h.newPool(h.tenantID, "default", "http://10.0.0.6:3128", true)
	if _, err := h.db.ExecContext(t.Context(), `UPDATE commands SET status = 'pending', acknowledged_at = NULL, lease_expires_at = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if got := h.pollClaim(s); len(got) != 1 || got[0].ID != id {
		t.Fatalf("second claim = %+v", got)
	}
	if got, want := path(id), "public:"+pool.ID.String(); got != want {
		t.Fatalf("second claim: %q, want %q", got, want)
	}
	if _, err := h.db.ExecContext(t.Context(), `UPDATE commands SET lease_epoch = lease_epoch + 1 WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if got := path(id); got != "" {
		t.Fatalf("a claim without a record shows %q", got)
	}

	// A claim by id, and a named pool that leads into the network.
	seg := h.newPool(h.tenantID, "segment", "socks5://10.9.0.1:1080", false)
	h.leads(seg.ID.String(), "all")
	other := h.newSensor(h.tenantID, "path-named")
	h.reportCaps(other, "net.confined@1", "egress.upstream@1")
	h.namePool(h.tenantID, other.id, seg.ID.String())
	byID := h.newCommand(h.tenantID, other.id)
	resp, raw := h.call(other.key, http.MethodPost, "/api/v2/sensor/commands/"+byID+"/claim", nil)
	h.want(resp, raw, 200, "")
	want := "all:" + seg.ID.String()
	if got := path(byID); got != want {
		t.Fatalf("claim by id: %q, want %q", got, want)
	}

	// The record outlives the pool.
	if _, err := h.db.ExecContext(t.Context(), `DELETE FROM proxy_sensor_assignments WHERE pool_id = $1`, seg.ID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.ExecContext(t.Context(), `DELETE FROM proxy_pools WHERE id = $1`, seg.ID.String()); err != nil {
		t.Fatal(err)
	}
	if got := path(byID); got != want {
		t.Fatalf("after the pool is deleted: %q, want %q", got, want)
	}
}

// A pool needs an answer before another sensor uses it, and again when a proxy
// that may be outside joins a pool that carries every target.
func TestProxyPools_AnswerBeforeUse(t *testing.T) {
	h := newPPHarness(t)
	a, b := ppCaller{Tenant: h.tenantA}, ppCaller{Tenant: h.tenantB}
	refused := func(c ppCaller, method, path string, body any, code string) {
		t.Helper()
		status, raw := h.do(c, method, path, body)
		if status != http.StatusConflict || !strings.Contains(raw, code) {
			t.Fatalf("%s %s = %d %s, want 409 %s", method, path, status, raw, code)
		}
	}
	const pools = "/api/v1/proxy-pools/"
	p := h.carries(a, http.MethodPost, pools, map[string]any{"name": "ask", "endpoints_text": "http://10.0.0.6:3128"}, http.StatusCreated)
	assign := pools + "assignments/" + h.sensorA.String()
	use := map[string]any{"mode": "pool", "pool_id": p.ID}

	refused(a, http.MethodPut, assign, use, "PROXY_POOL_REACH_UNANSWERED")
	var n int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM proxy_sensor_assignments WHERE sensor_id = $1`, h.sensorA.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused assignment was stored: %d %v", n, err)
	}
	// Direct and inherit never need an answer.
	h.carries(a, http.MethodPut, assign, map[string]any{"mode": "direct"}, http.StatusOK)

	// A sensor that used the pool before the question keeps it.
	h.exec(`UPDATE proxy_sensor_assignments SET mode = 'pool', pool_id = $2 WHERE sensor_id = $1`, h.sensorA.String(), p.ID)
	h.carries(a, http.MethodPut, assign, use, http.StatusOK)

	// Answered: any sensor of the organization.
	h.exec(`DELETE FROM proxy_sensor_assignments WHERE sensor_id = $1`, h.sensorA.String())
	h.carries(a, http.MethodPatch, pools+p.ID, map[string]any{"carries": "all"}, http.StatusOK)
	h.carries(a, http.MethodPut, assign, use, http.StatusOK)

	list := pools + p.ID + "/endpoints"
	const inside, outside = "http://10.0.0.6:3128\nhttp://10.0.0.7:3128", "http://10.0.0.6:3128\nhttp://198.51.100.9:3128"
	if got := h.carries(a, http.MethodPut, list, map[string]any{"text": inside}, http.StatusOK); !got.says("all", true) {
		t.Fatalf("a proxy inside = %+v", got)
	}
	before := h.carries(a, http.MethodGet, pools+p.ID, nil, http.StatusOK)
	refused(a, http.MethodPut, list, map[string]any{"text": outside}, "PROXY_POOL_REACH_CONFIRM")
	refused(a, http.MethodPut, list, map[string]any{"text": "http://proxy.example.com:3128"}, "PROXY_POOL_REACH_CONFIRM")
	h.carries(a, http.MethodPut, list, map[string]any{"text": outside, "carries": "both"}, http.StatusBadRequest)
	h.carries(b, http.MethodPut, list, map[string]any{"text": outside, "carries": "all"}, http.StatusNotFound)
	after := h.carries(a, http.MethodGet, pools+p.ID, nil, http.StatusOK)
	if after.Revision != before.Revision {
		t.Fatalf("a refused list changed the pool: revision %d, was %d", after.Revision, before.Revision)
	}
	if got := h.carries(a, http.MethodPut, list, map[string]any{"text": outside, "carries": "all"}, http.StatusOK); !got.says("all", true) || got.Revision <= before.Revision {
		t.Fatalf("list with the answer = %+v", got)
	}
	var severity string
	if err := h.db.QueryRowContext(t.Context(), `SELECT severity FROM audit_logs WHERE tenant_id = $1 AND resource_id = $2 AND action = 'proxy_pool.endpoints_changed'
		ORDER BY logged_at DESC, id DESC LIMIT 1`, h.tenantA.String(), p.ID).Scan(&severity); err != nil || severity != "high" {
		t.Fatalf("severity of the list with the answer = %q (%v), want high", severity, err)
	}
	// The same proxies again: no question.
	h.carries(a, http.MethodPut, list, map[string]any{"text": outside}, http.StatusOK)
	// The answer can change with the list.
	if got := h.carries(a, http.MethodPut, list, map[string]any{"text": outside, "carries": "public"}, http.StatusOK); !got.says("public", true) {
		t.Fatalf("an unchanged list with another answer = %+v", got)
	}
	h.carries(a, http.MethodPut, list, map[string]any{"text": outside + "\nhttp://proxy.example.com:3128"}, http.StatusOK)
}

// Two people change a pool at the same moment. An answer is never lost to a
// change that is not one; of two answers the later one stands, both are in
// the audit log, and the revision always goes up.
func TestProxyPools_TwoPeopleAtOnce(t *testing.T) {
	h := newPPHarness(t)
	a := ppCaller{Tenant: h.tenantA}
	at := func(path string, bodies ...map[string]any) {
		t.Helper()
		status := make([]int, len(bodies))
		var wg sync.WaitGroup
		for i, b := range bodies {
			wg.Go(func() { status[i], _ = h.do(a, http.MethodPatch, path, b) })
		}
		wg.Wait()
		for i, s := range status {
			if s != http.StatusOK {
				t.Fatalf("%v = %d", bodies[i], s)
			}
		}
	}
	for i := range 15 {
		p := h.carries(a, http.MethodPost, "/api/v1/proxy-pools/", map[string]any{"name": fmt.Sprintf("both-%d", i), "endpoints_text": "http://10.0.0.6:3128"}, http.StatusCreated)
		path := "/api/v1/proxy-pools/" + p.ID

		at(path, map[string]any{"carries": "all"}, map[string]any{"description": "changed"})
		one := h.carries(a, http.MethodGet, path, nil, http.StatusOK)
		if !one.says("all", true) || one.Revision <= p.Revision {
			t.Fatalf("an answer and another change at once = %+v, before %+v", one, p)
		}

		at(path, map[string]any{"carries": "all"}, map[string]any{"carries": "public"})
		two := h.carries(a, http.MethodGet, path, nil, http.StatusOK)
		if two.Confirmed == nil || !*two.Confirmed || two.Revision < one.Revision || (two.Carries != one.Carries && two.Revision == one.Revision) {
			t.Fatalf("two answers at once = %+v, before %+v", two, one)
		}
		var said string
		if err := h.db.QueryRowContext(t.Context(), `SELECT string_agg(DISTINCT metadata->>'carries', ',' ORDER BY metadata->>'carries') FROM audit_logs
			WHERE tenant_id = $1 AND resource_id = $2 AND action = 'proxy_pool.updated'`, h.tenantA.String(), p.ID).Scan(&said); err != nil || said != "all,public" {
			t.Fatalf("answers in the audit log = %q (%v)", said, err)
		}
		if _, raw := h.do(a, http.MethodDelete, path, nil); raw != "" && i == 0 {
			t.Logf("delete: %s", raw)
		}
	}
}
