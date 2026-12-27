package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A run never sends a target a URL exclusion covers, however the target is
// written (scan create and run start over the API, on a migrated database).
func TestScanRun_URLExclusions_DB(t *testing.T) {
	h := newSelStack(t)
	sensor := shared.NewID().String()
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix,
		last_seen_at, heartbeat_interval_seconds, heartbeat_due_at, reported_tools, reported_tool_names, reported_at, trust_level, reported_capabilities)
		VALUES ($1::uuid, $2, 's', 'worker', 'active', 'online', 'daemon', 'h-' || $1::text, 'octs_tst', now(), 60, now() + interval '60 seconds',
		'[{"name":"nuclei","version":"3.4.2","installed":true}]', ARRAY['nuclei'], now(), 'trusted', ARRAY['net.confined@1'])`, sensor, h.tenantA.String())
	h.exec(`UPDATE sensor_grants SET job_types = NULL, tools = NULL, capabilities = NULL, tier_ceiling = 2,
		target_network = 'any', target_cidrs = NULL, target_domains = NULL WHERE sensor_id = $1`, sensor)
	for _, pattern := range []string{"https://app.sel.example.com/admin/*", "https://app.sel.example.com/report", "*://old.sel.example.com/*"} {
		h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by)
			VALUES ($1, 'url', $2, 'test', 'active', 'approver', NOW(), 'requester')`, h.tenantA.String(), pattern)
	}
	excluded := []string{
		"https://app.sel.example.com/admin/x",
		"https://app.sel.example.com:443/admin/x",
		"https://user@app.sel.example.com/admin/x",
		"https://app.sel.example.com/a/../admin/x",
		"https://app.sel.example.com//admin/x",
		"https://app.sel.example.com/report/",
		"https://app.sel.example.com/report/2026",
		"https://old.sel.example.com/",
		"http://old.sel.example.com/x",
	}
	kept := []string{"https://app.sel.example.com/login", "https://app.sel.example.com/reporting", "https://app.sel.example.com:8443/admin/x", "https://new.sel.example.com/admin/x"}
	form := map[string]any{"name": "url exclusions", "scan_type": "single", "scanner_name": "nuclei",
		"targets": append(slices.Clone(excluded), kept...), "target_options": map[string]any{"include_unresolved": true}}
	scan := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", form, http.StatusCreated))
	h.want(h.owner, http.MethodPost, "/api/v1/scans/"+scan.ID+"/trigger", map[string]any{}, http.StatusCreated)

	rows, err := h.db.QueryContext(context.Background(), `SELECT payload FROM commands WHERE tenant_id = $1`, h.tenantA.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var sent []string
	for rows.Next() {
		var raw []byte
		var p struct {
			Target  string   `json:"target"`
			Targets []string `json:"targets"`
		}
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if sent = append(sent, p.Targets...); p.Target != "" {
			sent = append(sent, p.Target)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, target := range excluded {
		if slices.Contains(sent, target) {
			t.Errorf("sent although excluded: %s", target)
		}
	}
	for _, target := range kept {
		if !slices.Contains(sent, target) {
			t.Errorf("not sent although not excluded: %s", target)
		}
	}
}
