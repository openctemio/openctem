package handler

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The link handlers write every requested id in one statement: when one
// link fails, none of the request's links is stored. The second id's insert
// is made to fail with a trigger matching only that id (testdb.InjectFault);
// the first id must not be linked either.

func linkRequest(tenantID, id, body string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/link", strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	ctx := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
	ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return req.WithContext(ctx)
}

func countRows(ctx context.Context, t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func TestLinkHandlers_AllOrNothing(t *testing.T) {
	raw, ctx := openHandlerTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, raw)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}

	controlID := shared.NewID().String()
	exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type) VALUES ($1, $2, 'atomic links', 'other')`, controlID, tenantID)
	assets := []string{shared.NewID().String(), shared.NewID().String()}
	findings := []string{shared.NewID().String(), shared.NewID().String()}
	for i, a := range assets {
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, a, tenantID, "atomic-link-"+a)
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
		      VALUES ($1, $2, $3, 'sast', 'atomic', 'link', 'low', 'new', $4)`, findings[i], tenantID, a, "atomic-link-"+findings[i])
	}

	h := NewCompensatingControlHandler(raw, logger.NewNop())
	h.SetFindings(postgres.NewRemediationTaskRepository(&postgres.DB{DB: raw}))

	t.Run("compensating control assets", func(t *testing.T) {
		testdb.InjectFault(t, ctx, "compensating_control_assets", "INSERT", "asset_id", assets[1])
		w := httptest.NewRecorder()
		h.LinkAssets(w, linkRequest(tenantID, controlID, `{"asset_ids":["`+assets[0]+`","`+assets[1]+`"]}`))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
		}
		if n := countRows(ctx, t, raw, `SELECT count(*) FROM compensating_control_assets WHERE control_id = $1`, controlID); n != 0 {
			t.Fatalf("%d asset links stored after a failed request, want 0", n)
		}
	})

	t.Run("compensating control findings", func(t *testing.T) {
		f0, f1 := findings[0], findings[1]
		testdb.InjectFault(t, ctx, "compensating_control_findings", "INSERT", "finding_id", f1)
		w := httptest.NewRecorder()
		h.LinkFindings(w, linkRequest(tenantID, controlID, `{"finding_ids":["`+f0+`","`+f1+`"]}`))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
		}
		if n := countRows(ctx, t, raw, `SELECT count(*) FROM compensating_control_findings WHERE control_id = $1`, controlID); n != 0 {
			t.Fatalf("%d finding links stored after a failed request, want 0", n)
		}
	})

	t.Run("ctem cycle attacker profiles", func(t *testing.T) {
		var cycleID string
		if err := raw.QueryRowContext(ctx,
			`INSERT INTO ctem_cycles (tenant_id, name, status, created_by) VALUES ($1, 'atomic links', 'planning', $2) RETURNING id`,
			tenantID, shared.NewID().String()).Scan(&cycleID); err != nil {
			t.Fatalf("seed cycle: %v", err)
		}
		profiles := []string{shared.NewID().String(), shared.NewID().String()}
		for _, p := range profiles {
			exec(`INSERT INTO attacker_profiles (id, tenant_id, name, profile_type) VALUES ($1, $2, $3, 'custom')`, p, tenantID, "atomic-"+p)
		}
		testdb.InjectFault(t, ctx, "ctem_cycle_attacker_profiles", "INSERT", "profile_id", profiles[1])
		ch := NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(&postgres.DB{DB: raw}), nil, logger.NewNop())
		w := httptest.NewRecorder()
		ch.LinkProfile(w, linkRequest(tenantID, cycleID, `{"profile_ids":["`+profiles[0]+`","`+profiles[1]+`"]}`))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", w.Code, w.Body.String())
		}
		if n := countRows(ctx, t, raw, `SELECT count(*) FROM ctem_cycle_attacker_profiles WHERE cycle_id = $1`, cycleID); n != 0 {
			t.Fatalf("%d profile links stored after a failed request, want 0", n)
		}
	})
}
