package routes

// The proxies page's reliability numbers over the real routes and a
// migrated database, across two tenants. Requires DATABASE_URL.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The pool list says how many of each pool's recent jobs lost hosts to
// proxy faults, and when a proxy that is healthy now was last quarantined:
// the per-proxy health alone read "healthy" while a third of the jobs of a
// one-proxy pool ended partial. Counts are the caller's own tenant's only.
func TestProxyPools_RecentJobsAndLastQuarantined(t *testing.T) {
	h := newPPHarness(t)
	a, b := ppCaller{Tenant: h.tenantA}, ppCaller{Tenant: h.tenantB}
	pools := map[shared.ID]ppPool{}
	for _, c := range []ppCaller{a, b} {
		status, body := h.do(c, http.MethodPost, "/api/v1/proxy-pools/", map[string]any{"name": "p",
			"endpoints_text": "http://10.1.0.5:3128"})
		if status != http.StatusCreated {
			t.Fatalf("create = %d %s", status, body)
		}
		pools[c.Tenant] = decodePool(t, body)
	}
	// Tenant A: 3 jobs ended in the window, 2 of them faulted, and one
	// faulted job from before the window. Tenant B: 5 faulted jobs.
	addJob := func(tenant, sensor shared.ID, verdict, age string) {
		cmd := shared.NewID()
		h.exec(`INSERT INTO commands (id, tenant_id, type, payload, status) VALUES ($1, $2, 'scan', '{}'::jsonb, 'completed')`,
			cmd.String(), tenant.String())
		p := pools[tenant]
		h.exec(`INSERT INTO proxy_command_egress (command_id, lease_epoch, tenant_id, sensor_id, pool_id, pool_revision,
			applies_to, endpoint_ids, verdict, verdict_at)
			VALUES ($1, 1, $2, $3, $4, 1, 'all', ARRAY[$5]::uuid[], $6, now() - $7::interval)`,
			cmd.String(), tenant.String(), sensor.String(), p.ID, p.Endpoints[0].ID, verdict, age)
	}
	addJob(h.tenantA, h.sensorA, "ok", "1 hour")
	addJob(h.tenantA, h.sensorA, "proxy_fault", "2 hours")
	addJob(h.tenantA, h.sensorA, "proxy_fault", "3 hours")
	addJob(h.tenantA, h.sensorA, "proxy_fault", "30 hours")
	for range 5 {
		addJob(h.tenantB, h.sensorB, "proxy_fault", "1 hour")
	}
	h.exec(`UPDATE proxy_endpoints SET last_quarantined_at = now() - interval '2 hours' WHERE id = $1`, pools[h.tenantA].Endpoints[0].ID)

	type listed struct {
		Items []struct {
			ID         string `json:"id"`
			RecentJobs *struct {
				WindowHours int `json:"window_hours"`
				Total       int `json:"total"`
				Faulted     int `json:"faulted"`
			} `json:"recent_jobs"`
			Endpoints []struct {
				Health struct {
					LastQuarantinedAt *string `json:"last_quarantined_at"`
				} `json:"health"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	status, body := h.do(a, http.MethodGet, "/api/v1/proxy-pools/", nil)
	if status != http.StatusOK {
		t.Fatalf("list = %d %s", status, body)
	}
	var l listed
	if err := json.Unmarshal([]byte(body), &l); err != nil || len(l.Items) != 1 {
		t.Fatalf("decode %v: %s", err, body)
	}
	got := l.Items[0]
	if got.ID != pools[h.tenantA].ID || got.RecentJobs == nil || got.RecentJobs.WindowHours != 24 ||
		got.RecentJobs.Total != 3 || got.RecentJobs.Faulted != 2 {
		t.Fatalf("recent jobs = %+v (tenant B's jobs or old jobs counted?)", got.RecentJobs)
	}
	if got.Endpoints[0].Health.LastQuarantinedAt == nil {
		t.Fatalf("last_quarantined_at missing: %s", body)
	}
	// The single pool read says the same.
	status, body = h.do(a, http.MethodGet, "/api/v1/proxy-pools/"+pools[h.tenantA].ID, nil)
	if status != http.StatusOK || !strings.Contains(body, `"recent_jobs":{"window_hours":24,"total":3,"faulted":2}`) {
		t.Fatalf("get = %d %s", status, body)
	}
	// Tenant B sees its own five, never A's.
	status, body = h.do(b, http.MethodGet, "/api/v1/proxy-pools/", nil)
	if status != http.StatusOK || !strings.Contains(body, `"recent_jobs":{"window_hours":24,"total":5,"faulted":5}`) {
		t.Fatalf("tenant B list = %d %s", status, body)
	}
}
