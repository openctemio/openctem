package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// startAnswer is the answer to a start with an Idempotency-Key.
type startAnswer struct {
	code        int
	replayed    bool
	body        string
	ID          string `json:"id"`
	NamesHidden int    `json:"names_hidden"`
}

func (h *selStack) startWithKey(who selPerson, scan, key string) startAnswer {
	h.t.Helper()
	h.freshProof()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.srv.URL+"/api/v1/scans/"+scan+"/trigger", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+who.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(idempotency.Header, key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	out := startAnswer{code: res.StatusCode, replayed: res.Header.Get("Idempotent-Replayed") == "true", body: string(raw)}
	_ = json.Unmarshal(raw, &out)
	return out
}

// The answer kept for an Idempotency-Key is limited when it is given out, for
// the person asking then: two members with the same key each get their own run
// with the names of their own data scope, and a member whose data scope shrank
// after the first request is not given the names that left it.
func TestScanStartReplay_NamesFollowTheAskersScopeNow_DB(t *testing.T) {
	h := newSelStack(t)
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix,
		last_seen_at, heartbeat_interval_seconds, heartbeat_due_at, reported_tools, reported_tool_names, reported_at, trust_level)
		VALUES ($1::uuid, $2, 's', 'worker', 'active', 'online', 'daemon', 'h-' || $1::text, 'octs_tst', now(), 60, now() + interval '60 seconds',
		'[{"name":"nuclei","version":"3.4.2","installed":true}]', ARRAY['nuclei'], now(), 'trusted')`, shared.NewID().String(), h.tenantA.String())
	h.exec(`UPDATE sensor_grants SET job_types = NULL, tools = NULL, capabilities = NULL, tier_ceiling = 2,
		target_network = 'any', target_cidrs = NULL, target_domains = NULL WHERE sensor_id IN (SELECT id FROM sensors WHERE tenant_id = $1)`, h.tenantA.String())
	const kept, left = "kept.sel.example.com", "left.sel.example.com"
	keptID, leftID := h.asset(h.tenantA, kept), h.asset(h.tenantA, left)
	both, one := h.scoped(scanWriter, keptID, leftID), h.scoped(scanWriter, keptID)
	scan := h.scan(h.want(h.owner, http.MethodPost, "/api/v1/scans", map[string]any{
		"name": "replayed", "scan_type": "single", "scanner_name": "nuclei", "targets": []string{kept, left},
		"target_options": map[string]any{"include_unresolved": true}, // the test names are not in DNS
	}, http.StatusCreated))
	// An excluded target is named in the answer of a start.
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at) VALUES ($1, 'domain', $2, 'test', 'active', 'approver', now())`, h.tenantA.String(), left)

	const key = "one-key-for-two-people"
	first := h.startWithKey(both, scan.ID, key)
	if first.code != http.StatusCreated || first.replayed || !strings.Contains(first.body, left) || first.NamesHidden != 0 {
		t.Fatalf("first start of the member who sees both: %+v", first)
	}
	other := h.startWithKey(one, scan.ID, key)
	if other.code != http.StatusCreated || other.replayed || other.ID == "" || other.ID == first.ID {
		t.Fatalf("the same key of another member: %+v, want a run of their own", other)
	}
	if strings.Contains(other.body, left) || other.NamesHidden == 0 {
		t.Fatalf("the first answer names a target outside the member's data scope: %s", other.body)
	}
	again := h.startWithKey(one, scan.ID, key)
	if !again.replayed || again.ID != other.ID || strings.Contains(again.body, left) || again.NamesHidden == 0 {
		t.Fatalf("repeat of the member who sees one: %+v", again)
	}
	again = h.startWithKey(both, scan.ID, key)
	if !again.replayed || again.body != first.body {
		t.Fatalf("repeat with an unchanged data scope:\n%s\nwant\n%s", again.body, first.body)
	}

	// The data scope shrinks between the first request and the repeat.
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, both.id.String(), leftID.String())
	again = h.startWithKey(both, scan.ID, key)
	if again.code != http.StatusCreated || !again.replayed || again.ID != first.ID {
		t.Fatalf("repeat after the data scope shrank: %+v, want the same run", again)
	}
	if strings.Contains(again.body, left) || again.NamesHidden == 0 {
		t.Fatalf("the repeat names a target that left the member's data scope: %s", again.body)
	}
	// Storage keeps the complete answer: only what is given out changes.
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		both.id.String(), h.tenantA.String(), leftID.String())
	if again = h.startWithKey(both, scan.ID, key); again.body != first.body {
		t.Fatalf("repeat after the data scope came back:\n%s\nwant\n%s", again.body, first.body)
	}

	// Nothing of the scan is left in the data scope: no answer, no name.
	h.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, both.id.String())
	again = h.startWithKey(both, scan.ID, key)
	if again.code < 400 || again.replayed || strings.Contains(again.body, first.ID) || strings.Contains(again.body, left) || strings.Contains(again.body, kept) {
		t.Fatalf("repeat with nothing left in the data scope: %+v", again)
	}
	var runs int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM scan_runs WHERE scan_id = $1`, scan.ID).Scan(&runs); err != nil || runs != 2 {
		t.Fatalf("%d runs (%v), want one per member", runs, err)
	}
}
