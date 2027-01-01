package routes

// Every status change of an asset leaves the same record
// (docs/specs/asset-status-history.md).

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/asset"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type statusHistory struct {
	*dsHarness
	h http.Handler
}

func newStatusHistory(t *testing.T) *statusHistory {
	t.Helper()
	ds := newDSHarness(t)
	db := &postgres.DB{DB: ds.db}
	log := logger.NewNop()
	svc := asset.NewAssetService(postgres.NewAssetRepository(db), log)
	svc.SetDataScope(ds.enforcer)
	svc.SetStateHistoryRepository(postgres.NewAssetStateHistoryRepository(db))
	svc.SetLifecycleRepository(postgres.NewAssetRepository(db))
	svc.SetAttributeSources(nil, postgres.NewTenantRepository(db))
	h := handler.NewAssetHandler(svc, validator.New(), log)
	h.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
	router := infrahttp.NewChiRouter()
	// A caller that names a key carries its label, as the API key check does.
	auth := func(next http.Handler) http.Handler {
		return ds.dsAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if key := r.Header.Get("X-Test-Key"); key != "" {
				r = r.WithContext(vialabel.With(r.Context(), vialabel.APIKey(ds.tenant, &ds.owner, key, "deploy key")))
			}
			next.ServeHTTP(w, r)
		}))
	}
	registerAssetRoutes(router, h, auth, nil)
	return &statusHistory{dsHarness: ds, h: router.(interface{ Handler() http.Handler }).Handler()}
}

func (s *statusHistory) post(header map[string]string, path string, body map[string]any) (int, string) {
	s.t.Helper()
	return s.send(http.MethodPost, header, path, body)
}

func (s *statusHistory) send(method string, header map[string]string, path string, body map[string]any) (int, string) {
	s.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequestWithContext(context.Background(), method, path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (s *statusHistory) status(id shared.ID) string {
	s.t.Helper()
	var v string
	if err := s.db.QueryRowContext(context.Background(), `SELECT status FROM assets WHERE id = $1`, id.String()).Scan(&v); err != nil {
		s.t.Fatal(err)
	}
	return v
}

// entries lists the status entries of an asset, oldest first, as
// "old>new by person: reason (source)".
func (s *statusHistory) entries(id shared.ID) []string {
	s.t.Helper()
	rows, err := s.db.QueryContext(context.Background(), `SELECT COALESCE(old_value, '') || '>' || COALESCE(new_value, '') || ' by ' ||
			COALESCE(changed_by::text, '-') || ': ' || COALESCE(reason, '-') || ' (' || COALESCE(source, '-') || ')'
		FROM asset_state_history WHERE tenant_id = $1 AND asset_id = $2 AND change_type = 'status_changed' AND field = 'status'
		ORDER BY changed_at, id`, s.tenant.String(), id.String())
	if err != nil {
		s.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			s.t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *statusHistory) want(what string, id shared.ID, want ...string) {
	s.t.Helper()
	if got := s.entries(id); strings.Join(got, "\n") != strings.Join(want, "\n") {
		s.t.Errorf("%s: entries\n  %s\nwant\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func (s *statusHistory) as(user shared.ID) map[string]string {
	return map[string]string{"X-Test-User": user.String(), "X-Test-Admin": "1"}
}

func TestAssetStatusHistory_BulkAndSingleAlike_DB(t *testing.T) {
	s := newStatusHistory(t)
	s.exec(`UPDATE assets SET status = 'inactive' WHERE id = $1`, s.assetB.String())
	owner := s.as(s.owner)
	both := []string{s.assetA.String(), s.assetB.String()}
	by := " by " + s.owner.String() + ": "

	for range 2 { // the second time there is nothing to change
		code, body := s.post(owner, "/api/v1/assets/bulk/status", map[string]any{"asset_ids": both, "status": "archived", "reason": " Decommissioned "})
		if code != http.StatusOK || !strings.Contains(body, `"updated":2`) {
			t.Fatalf("bulk = %d %s", code, body)
		}
	}
	a := []string{"active>archived" + by + "Decommissioned (manual)"}
	s.want("bulk, active asset", s.assetA, a...)
	s.want("bulk, inactive asset", s.assetB, "inactive>archived"+by+"Decommissioned (manual)")

	for _, step := range []struct {
		action string
		body   map[string]any
		entry  string
	}{
		{"activate", map[string]any{"reason": "In use again"}, "archived>active" + by + "In use again (manual)"},
		{"deactivate", nil, "active>inactive" + by + "- (manual)"},
		{"archive", map[string]any{"reason": "Decommissioned"}, "inactive>archived" + by + "Decommissioned (manual)"},
		{"archive", map[string]any{"reason": "Decommissioned"}, ""},
	} {
		if code, body := s.post(owner, "/api/v1/assets/"+s.assetA.String()+"/"+step.action, step.body); code != http.StatusOK {
			t.Fatalf("%s = %d %s", step.action, code, body)
		}
		if step.entry != "" {
			a = append(a, step.entry)
		}
		s.want(step.action, s.assetA, a...)
	}

	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND metadata->>'reason' = 'Decommissioned'
		AND action IN ('asset.status_changed', 'asset.bulk_status_changed')`, s.tenant.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("audit entries with the reason = %d, want 4", n)
	}
}

// A person who sets an asset active again, alone or with others, also pauses
// its lifecycle, so the next day's run does not turn it stale.
func TestAssetStatusHistory_ActivatePausesLifecycle_DB(t *testing.T) {
	s := newStatusHistory(t)
	// The pause is for an organization that marks assets stale by itself.
	s.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{asset_lifecycle}', '{"enabled": true}'::jsonb) WHERE id = $1`, s.tenant.String())
	s.exec(`UPDATE assets SET status = 'inactive' WHERE id IN ($1, $2)`, s.assetA.String(), s.assetB.String())
	owner := s.as(s.owner)
	if code, body := s.post(owner, "/api/v1/assets/"+s.assetA.String()+"/activate", nil); code != http.StatusOK {
		t.Fatalf("activate = %d %s", code, body)
	}
	if code, body := s.post(owner, "/api/v1/assets/bulk/status", map[string]any{"asset_ids": []string{s.assetB.String()}, "status": "active"}); code != http.StatusOK {
		t.Fatalf("bulk = %d %s", code, body)
	}
	for name, id := range map[string]shared.ID{"single": s.assetA, "bulk": s.assetB} {
		var paused bool
		if err := s.db.QueryRowContext(context.Background(), `SELECT COALESCE(lifecycle_paused_until > now(), false) FROM assets WHERE id = $1`, id.String()).Scan(&paused); err != nil {
			t.Fatal(err)
		}
		if !paused {
			t.Errorf("%s: the lifecycle is not paused after a person set the asset active", name)
		}
	}
}

func TestAssetStatusHistory_ReasonTooLong_DB(t *testing.T) {
	s := newStatusHistory(t)
	long := strings.Repeat("x", 501)
	for path, body := range map[string]map[string]any{
		"/api/v1/assets/bulk/status":                       {"asset_ids": []string{s.assetA.String()}, "status": "archived", "reason": long},
		"/api/v1/assets/" + s.assetA.String() + "/archive": {"reason": long},
	} {
		if code, _ := s.post(s.as(s.owner), path, body); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", path, code)
		}
	}
	if got := s.status(s.assetA); got != "active" {
		t.Errorf("status = %s, want active", got)
	}
	s.want("refused", s.assetA)
}

func TestAssetStatusHistory_ScopeAndOrganization_DB(t *testing.T) {
	s := newStatusHistory(t)
	body := map[string]any{"asset_ids": []string{s.assetA.String(), s.assetB.String()}, "status": "archived"}

	other := shared.NewID()
	s.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other.String(), "other-"+other.String())
	t.Cleanup(func() {
		_, _ = s.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	foreign := s.as(s.owner)
	foreign["X-Test-Tenant"] = other.String()
	if code, out := s.post(foreign, "/api/v1/assets/bulk/status", body); code != http.StatusOK || !strings.Contains(out, `"updated":0,"failed":2`) {
		t.Errorf("another organization = %d %s", code, out)
	}
	s.want("another organization", s.assetA)

	if code, out := s.post(map[string]string{"X-Test-User": s.memberA.String()}, "/api/v1/assets/bulk/status", body); code != http.StatusOK || !strings.Contains(out, `"updated":1,"failed":1`) {
		t.Errorf("member = %d %s", code, out)
	}
	s.want("in the scope", s.assetA, "active>archived by "+s.memberA.String()+": - (manual)")
	s.want("outside the scope", s.assetB)
	if got := s.status(s.assetB); got != "active" {
		t.Errorf("outside the scope: status = %s, want active", got)
	}
}

func TestAssetStatusHistory_KeyLabel_DB(t *testing.T) {
	s := newStatusHistory(t)
	key := s.as(s.owner)
	key["X-Test-Key"] = shared.NewID().String()
	if code, out := s.post(key, "/api/v1/assets/bulk/status",
		map[string]any{"asset_ids": []string{s.assetA.String(), s.assetB.String()}, "status": "archived"}); code != http.StatusOK || !strings.Contains(out, `"updated":2`) {
		t.Fatalf("key = %d %s", code, out)
	}
	s.want("key", s.assetA, "active>archived by "+s.owner.String()+": - (manual)")
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM asset_state_history x JOIN via_labels l ON l.id = x.via_id AND l.tenant_id = x.tenant_id
		WHERE x.tenant_id = $1 AND x.change_type = 'status_changed' AND l.kind = 'api_key' AND l.name = 'deploy key'`, s.tenant.String()).Scan(&n); err != nil {
		t.Fatalf("labels: %v", err)
	}
	if n != 2 {
		t.Errorf("labeled entries = %d, want 2", n)
	}
	code, body := s.do(s.owner, true, http.MethodGet, "/api/v1/assets/"+s.assetA.String()+"/state-history", nil)
	if code != http.StatusOK || !strings.Contains(body, `"via":{`) || !strings.Contains(body, `"name":"deploy key"`) {
		t.Errorf("history = %d %s", code, body)
	}
}

// An edit writes the former name to the same history, so an API key's edit has
// to carry the label too: it must not be refused for want of one.
func TestAssetStatusHistory_KeyEditsAsset_DB(t *testing.T) {
	s := newStatusHistory(t)
	key := s.as(s.owner)
	key["X-Test-Key"] = shared.NewID().String()
	path := "/api/v1/assets/" + s.assetA.String()
	if code, out := s.send(http.MethodPut, key, path, map[string]any{"description": "edited by a key"}); code != http.StatusOK {
		t.Fatalf("edit = %d %s", code, out)
	}
	name := "renamed-" + s.assetA.String() + ".example.com"
	if code, out := s.send(http.MethodPut, key, path, map[string]any{"name": name}); code != http.StatusOK {
		t.Fatalf("rename = %d %s", code, out)
	}
	var stored, label string
	if err := s.db.QueryRowContext(context.Background(), `SELECT a.name, l.name FROM assets a
		JOIN asset_state_history x ON x.asset_id = a.id AND x.tenant_id = a.tenant_id AND x.change_type = 'renamed'
		JOIN via_labels l ON l.id = x.via_id AND l.tenant_id = x.tenant_id
		WHERE a.tenant_id = $1 AND a.id = $2`, s.tenant.String(), s.assetA.String()).Scan(&stored, &label); err != nil {
		t.Fatalf("labeled rename: %v", err)
	}
	if stored != name || label != "deploy key" {
		t.Errorf("name %q by %q, want %q by the key", stored, label, name)
	}
}
