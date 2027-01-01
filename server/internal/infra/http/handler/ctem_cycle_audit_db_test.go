package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type cycleAuditRow struct {
	tenantID string
	event    auditapp.AuditEvent
}

type cycleAuditRecorder struct{ rows []cycleAuditRow }

func (a *cycleAuditRecorder) LogEvent(_ context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error {
	a.rows = append(a.rows, cycleAuditRow{tenantID: actx.TenantID, event: event})
	return nil
}

// Every write to a cycle leaves one audit row with what it was and what it
// became; a refused write leaves none.
func TestCTEMCycleHandler_EveryWriteIsAudited(t *testing.T) {
	db := openCycleDB(t)
	ctx := context.Background()
	tenantID := seedHandlerTenant(ctx, t, db)
	otherTenant := seedHandlerTenant(ctx, t, db)
	rec := &cycleAuditRecorder{}
	h := NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(&postgres.DB{DB: db}), nil, logger.NewNop()).
		WithAudit(rec)

	if _, err := db.ExecContext(ctx,
		`INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, 'audit.example.com', 'domain')`,
		tenantID); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	var profileID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO attacker_profiles (tenant_id, name, profile_type) VALUES ($1, 'audit profile', 'custom') RETURNING id`,
		tenantID).Scan(&profileID); err != nil {
		t.Fatalf("seed profile: %v", err)
	}

	var cycleID string
	step := func(name string, fn http.HandlerFunc, tenant string, body any, status int, action string, params ...string) cycleAuditRow {
		t.Helper()
		before := len(rec.rows)
		req := cycleBodyRequest(http.MethodPost, "/", tenant, cycleID, body)
		if len(params) == 2 {
			chi.RouteContext(req.Context()).URLParams.Add(params[0], params[1])
		}
		w := httptest.NewRecorder()
		fn(w, req)
		if w.Code != status {
			t.Fatalf("%s: status %d, want %d: %s", name, w.Code, status, w.Body.String())
		}
		if action == "" {
			if len(rec.rows) != before {
				t.Fatalf("%s: a refused write left an audit row: %+v", name, rec.rows[before:])
			}
			return cycleAuditRow{}
		}
		if len(rec.rows) != before+1 {
			t.Fatalf("%s: %d audit rows, want 1", name, len(rec.rows)-before)
		}
		row := rec.rows[before]
		if string(row.event.Action) != action || row.tenantID != tenant {
			t.Fatalf("%s: action %q tenant %q, want %q %q", name, row.event.Action, row.tenantID, action, tenant)
		}
		if !row.event.Action.IsValid() {
			t.Fatalf("%s: unregistered action %q", name, row.event.Action)
		}
		if cycleID != "" && row.event.ResourceID != cycleID {
			t.Fatalf("%s: resource %q, want %q", name, row.event.ResourceID, cycleID)
		}
		if row.event.Changes == nil {
			t.Fatalf("%s: no before/after", name)
		}
		return row
	}
	changed := func(name string, row cycleAuditRow, key string, before, after any) {
		t.Helper()
		if got := row.event.Changes.Before[key]; got != before {
			t.Errorf("%s: before[%s] = %v, want %v", name, key, got, before)
		}
		if got := row.event.Changes.After[key]; got != after {
			t.Errorf("%s: after[%s] = %v, want %v", name, key, got, after)
		}
	}

	w := httptest.NewRecorder()
	h.Create(w, cycleBodyRequest(http.MethodPost, "/", tenantID, "",
		map[string]any{"name": "first", "start_date": "2027-01-01", "end_date": "2027-03-31"}))
	if w.Code != http.StatusCreated || len(rec.rows) != 1 {
		t.Fatalf("create: status %d, %d audit rows: %s", w.Code, len(rec.rows), w.Body.String())
	}
	row := rec.rows[0]
	if string(row.event.Action) != "ctem_cycle.created" || row.tenantID != tenantID ||
		row.event.ResourceID == "" || row.event.Changes == nil {
		t.Fatalf("create audit row: %+v", row)
	}
	changed("create", row, "name", nil, "first")
	cycleID = row.event.ResourceID

	edit := map[string]any{"name": "second", "start_date": "2027-01-01", "end_date": "2027-03-31"}
	step("edit by another organization", h.Update, otherTenant, edit, http.StatusBadRequest, "")
	row = step("edit", h.Update, tenantID, edit, http.StatusOK, "ctem_cycle.updated")
	changed("edit", row, "name", "first", "second")

	row = step("activate", h.Activate, tenantID, nil, http.StatusOK, "ctem_cycle.activated")
	changed("activate", row, "status", "planning", "active")
	step("activate twice", h.Activate, tenantID, nil, http.StatusBadRequest, "")

	row = step("review", h.StartReview, tenantID, nil, http.StatusOK, "ctem_cycle.review_started")
	changed("review", row, "status", "active", "review")

	row = step("notes", h.UpdateScopeRefinement, tenantID,
		map[string]any{"scope_refinement_notes": "add the mail hosts"}, http.StatusOK, "ctem_cycle.scope_notes_updated")
	changed("notes", row, "scope_refinement_notes", "", "add the mail hosts")

	row = step("close", h.Close, tenantID, nil, http.StatusOK, "ctem_cycle.closed")
	changed("close", row, "status", "review", "closed")

	row = step("link profile", h.LinkProfile, tenantID,
		map[string]any{"profile_ids": []string{profileID}}, http.StatusNoContent, "ctem_cycle.profiles_linked")
	if after, _ := row.event.Changes.After["profile_ids"].([]string); len(after) != 1 || after[0] != profileID {
		t.Errorf("link: after profiles = %v", row.event.Changes.After["profile_ids"])
	}
	step("unlink by another organization", h.UnlinkProfile, otherTenant, nil, http.StatusNotFound, "", "profileId", profileID)
	row = step("unlink profile", h.UnlinkProfile, tenantID, nil, http.StatusNoContent, "ctem_cycle.profile_unlinked", "profileId", profileID)
	if before, _ := row.event.Changes.Before["profile_ids"].([]string); len(before) != 1 || before[0] != profileID {
		t.Errorf("unlink: before profiles = %v", row.event.Changes.Before["profile_ids"])
	}
}

// A cycle cannot end before it starts, whoever sends the request; nothing is
// written or audited.
func TestCTEMCycleHandler_EndBeforeStartIsRefused(t *testing.T) {
	db := openCycleDB(t)
	ctx := context.Background()
	tenantID := seedHandlerTenant(ctx, t, db)
	rec := &cycleAuditRecorder{}
	h := NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(&postgres.DB{DB: db}), nil, logger.NewNop()).
		WithAudit(rec)
	stored := func() (n int, end string) {
		t.Helper()
		if err := db.QueryRowContext(ctx,
			`SELECT count(*), COALESCE(max(end_date)::text, '') FROM ctem_cycles WHERE tenant_id = $1`,
			tenantID).Scan(&n, &end); err != nil {
			t.Fatal(err)
		}
		return n, end
	}

	backwards := map[string]any{"name": "backwards", "start_date": "2027-03-01", "end_date": "2027-02-28"}
	w := httptest.NewRecorder()
	h.Create(w, cycleBodyRequest(http.MethodPost, "/", tenantID, "", backwards))
	if n, _ := stored(); w.Code != http.StatusBadRequest || n != 0 || len(rec.rows) != 0 {
		t.Fatalf("create: status %d, %d cycles, %d audit rows", w.Code, n, len(rec.rows))
	}

	// The same day is a one-day cycle.
	w = httptest.NewRecorder()
	h.Create(w, cycleBodyRequest(http.MethodPost, "/", tenantID, "",
		map[string]any{"name": "one day", "start_date": "2027-03-01", "end_date": "2027-03-01"}))
	if w.Code != http.StatusCreated {
		t.Fatalf("same day: status %d: %s", w.Code, w.Body.String())
	}
	cycleID := rec.rows[0].event.ResourceID

	w = httptest.NewRecorder()
	h.Update(w, cycleBodyRequest(http.MethodPut, "/", tenantID, cycleID, backwards))
	if _, end := stored(); w.Code != http.StatusBadRequest || end != "2027-03-01" || len(rec.rows) != 1 {
		t.Fatalf("update: status %d, end %q, %d audit rows", w.Code, end, len(rec.rows))
	}
}
