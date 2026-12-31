package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	codescanapp "github.com/openctemio/openctem/server/internal/app/codescan"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/codescan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Code scanning end to end on the real repositories: a repository inherits
// the template until it has its own settings, re-baseline queues exactly its
// protected branches (recording the default branch first), and every change
// is audited. Another tenant can neither read nor queue anything.
func TestCodeScanSettingsAndRebaseline(t *testing.T) {
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	db := &postgres.DB{DB: sqldb}
	ctx := context.Background()
	log := logger.NewNop()
	svc := codescanapp.NewService(postgres.NewCodeScanRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)

	newTenant := func() shared.ID {
		id := shared.NewID()
		if _, err := sqldb.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "cs-"+id.String()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		})
		return id
	}
	tenant, other := newTenant(), newTenant()
	repoID := shared.NewID()
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'acme/api', 'repository')`,
		repoID.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}
	// Imported, so its default branch is known although no scan recorded it.
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO asset_repositories (asset_id, default_branch, clone_url)
		VALUES ($1, 'main', 'https://example.com/acme/api.git')`, repoID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO repository_branches (repository_id, name) VALUES ($1, 'develop'), ($1, 'feature/x')`, repoID.String()); err != nil {
		t.Fatal(err)
	}
	actor := codescanapp.Actor{Email: "admin@acme.test"}
	audits := func(action string) int {
		var n int
		_ = sqldb.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = $2`, tenant.String(), action).Scan(&n)
		return n
	}

	// Defaults until the tenant sets a template.
	if _, src, err := svc.Template(ctx, tenant); err != nil || src != codescan.SourceDefault {
		t.Fatalf("template: %s %v", src, err)
	}
	if _, err := svc.UpdateTemplate(ctx, tenant, codescanapp.SettingsInput{ProtectedBranches: []string{"{default}"},
		Capabilities: []string{"sast", "secrets"}, Schedule: "daily", Routing: "tenant", Enabled: true}, actor); err != nil {
		t.Fatal(err)
	}
	st, err := svc.Repository(ctx, tenant, repoID)
	if err != nil || st.Source != codescan.SourceTemplate || st.Settings.Schedule != "daily" {
		t.Fatalf("inherits the template: %+v %v", st, err)
	}

	// Its own settings protect develop too.
	st, err = svc.UpdateRepository(ctx, tenant, repoID, codescanapp.SettingsInput{ProtectedBranches: []string{"{default}", "develop"},
		Capabilities: []string{"sast", "sca"}, Schedule: "weekly", Routing: "auto", Enabled: true}, actor)
	if err != nil || st.Source != codescan.SourceRepository {
		t.Fatalf("own settings: %+v %v", st, err)
	}

	// Re-baseline: main is recorded, main and develop are queued, the
	// feature branch is not.
	n, _, err := svc.Rebaseline(ctx, tenant, repoID, actor)
	if err != nil || n != 2 {
		t.Fatalf("rebaseline: %d %v", n, err)
	}
	states := map[string]string{}
	stored, err := postgres.NewCodeScanRepository(db).Branches(ctx, tenant, []shared.ID{repoID})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range stored[repoID] {
		states[b.Name] = b.BaselineState
	}
	if states["main"] != codescan.BaselineQueued || states["develop"] != codescan.BaselineQueued || states["feature/x"] != codescan.BaselineNone {
		t.Fatalf("branch states: %v", states)
	}
	if n, _, _ := svc.Rebaseline(ctx, tenant, repoID, actor); n != 0 {
		t.Fatal("queued branches were queued again")
	}

	// Another tenant: not found everywhere.
	if _, err := svc.Repository(ctx, other, repoID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant read: %v", err)
	}
	if _, _, err := svc.Rebaseline(ctx, other, repoID, actor); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant rebaseline: %v", err)
	}
	if _, err := svc.UpdateRepository(ctx, other, repoID, codescanapp.SettingsInput{ProtectedBranches: []string{"main"},
		Capabilities: []string{"sast"}, Schedule: "weekly", Routing: "auto", Enabled: true}, actor); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant update: %v", err)
	}

	// Turned off: no re-baseline.
	if _, err := svc.UpdateRepository(ctx, tenant, repoID, codescanapp.SettingsInput{ProtectedBranches: []string{"main"},
		Capabilities: []string{"sast"}, Schedule: "off", Routing: "auto", Enabled: false}, actor); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Rebaseline(ctx, tenant, repoID, actor); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("rebaseline while off: %v", err)
	}
	if st, err := svc.ResetRepository(ctx, tenant, repoID, actor); err != nil || st.Source != codescan.SourceTemplate {
		t.Fatalf("reset: %+v %v", st, err)
	}

	if got := audits("code_scan_settings.updated"); got != 4 {
		t.Fatalf("settings changes audited %d times, want 4", got)
	}
	if got := audits("code_scan.rebaseline_requested"); got != 2 {
		t.Fatalf("re-baselines audited %d times, want 2", got)
	}
}

// A full scan asked for a repository without a clone address whose default
// branch nobody named: no branch is made up, and the refusal says what
// is missing and what to do. Another repository is not held back.
func TestCodeScanDefaultBranchNotKnown(t *testing.T) {
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	ctx, log := context.Background(), logger.NewNop()
	db := &postgres.DB{DB: sqldb}
	svc := codescanapp.NewService(postgres.NewCodeScanRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqldb.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	tenant := shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenant.String(), "csd-"+tenant.String())
	t.Cleanup(func() {
		_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})
	// The default branch is what the column says when nobody named one.
	repository := func(cloneURL string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, id.String(), tenant.String(), "acme/"+id.String())
		exec(`INSERT INTO asset_repositories (asset_id, default_branch, clone_url) VALUES ($1, 'main', NULLIF($2, ''))`, id.String(), cloneURL)
		exec(`INSERT INTO repository_branches (repository_id, name) VALUES ($1, 'develop'), ($1, 'feature/x')`, id.String())
		return id
	}
	actor := codescanapp.Actor{Email: "admin@example.com"}
	made := func(id shared.ID) (n int) {
		t.Helper()
		if err := sqldb.QueryRowContext(ctx, `SELECT count(*) FROM repository_branches WHERE repository_id = $1 AND (name = 'main' OR is_default)`, id.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	protect := func(branches ...string) {
		t.Helper()
		if _, err := svc.UpdateTemplate(ctx, tenant, codescanapp.SettingsInput{ProtectedBranches: branches, Capabilities: []string{"sast"},
			Schedule: "weekly", Routing: "auto", Enabled: true}, actor); err != nil {
			t.Fatal(err)
		}
	}
	unknown, imported := repository(""), repository("https://example.com/acme/api.git")

	// Only the default branch is protected: refused with what to do.
	protect("{default}")
	_, _, err := svc.Rebaseline(ctx, tenant, unknown, actor)
	if !errors.Is(err, codescan.ErrDefaultBranchNotKnown) || !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "set it on the repository") {
		t.Errorf("nothing to scan: %v, want a refusal with what to do", err)
	}
	if n := made(unknown); n != 0 {
		t.Errorf("%d default branches made up", n)
	}
	if n, _, err := svc.Rebaseline(ctx, tenant, imported, actor); err != nil || n != 1 {
		t.Errorf("the repository after it: %d %v, want its default branch queued", n, err)
	}

	// Develop is protected too: it alone is queued.
	protect("{default}", "develop")
	if n, _, err := svc.Rebaseline(ctx, tenant, unknown, actor); err != nil || n != 1 {
		t.Errorf("develop: %d %v, want 1", n, err)
	}
	if n := made(unknown); n != 0 {
		t.Errorf("%d default branches made up", n)
	}

	// Settings that do not name the default branch keep their own refusal.
	protect("release/*")
	if _, _, err := svc.Rebaseline(ctx, tenant, unknown, actor); !errors.Is(err, codescan.ErrNoProtectedBranch) {
		t.Errorf("no branch matches: %v", err)
	}

	// Somebody names it: it is queued.
	exec(`INSERT INTO repository_branches (repository_id, name, is_default, default_source) VALUES ($1, 'trunk', true, 'admin')`, unknown.String())
	protect("{default}")
	if n, _, err := svc.Rebaseline(ctx, tenant, unknown, actor); err != nil || n != 1 {
		t.Errorf("after the default branch was set: %d %v", n, err)
	}
}

// Nothing runs a full scan that is started from here: the request is refused
// with what to do and writes nothing, and a mark an earlier version left
// reads as before that request.
func TestFullScanRequestNotAvailable(t *testing.T) {
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	ctx, log := context.Background(), logger.NewNop()
	db := &postgres.DB{DB: sqldb}
	h := handler.NewCIAdminHandler(nil, nil, log)
	h.SetCodeScanService(codescanapp.NewService(postgres.NewCodeScanRepository(db), auditapp.NewAuditService(postgres.NewAuditRepository(db), log), log))
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqldb.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	tenant, other, repo := shared.NewID(), shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "csn-"+id.String())
		t.Cleanup(func() {
			_, _ = sqldb.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		})
	}
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'acme/api', 'repository')`, repo.String(), tenant.String())
	exec(`INSERT INTO asset_repositories (asset_id, default_branch, clone_url) VALUES ($1, 'main', 'https://example.com/acme/api.git')`, repo.String())
	exec(`INSERT INTO repository_branches (repository_id, name, is_default, default_source, baseline_state, baseline_at, last_full_scan_at, last_full_scan_trigger)
		VALUES ($1, 'develop', false, NULL, 'queued', NULL, NULL, 'manual'),
		       ($1, 'release/1', true, 'admin', 'queued', NOW() - interval '2 days', NOW() - interval '2 days', 'schedule')`, repo.String())
	exec(`INSERT INTO code_scan_settings (id, tenant_id, protected_branches, capabilities, schedule, routing, enabled)
		VALUES (gen_random_uuid(), $1, '{"{default}",develop}', '{sast}', 'weekly', 'auto', true)`, tenant.String())

	call := func(as shared.ID, route http.HandlerFunc) (int, string) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
		r = r.WithContext(context.WithValue(r.Context(), middleware.TenantIDKey, as.String()))
		r.SetPathValue("id", repo.String())
		w := httptest.NewRecorder()
		route(w, r)
		return w.Code, w.Body.String()
	}
	stored := func() (out string) {
		t.Helper()
		if err := sqldb.QueryRowContext(ctx, `SELECT string_agg(name || ' ' || baseline_state || ' ' || updated_at, ',' ORDER BY name)
			|| ' audits ' || (SELECT count(*) FROM audit_logs WHERE tenant_id = $2) FROM repository_branches WHERE repository_id = $1`,
			repo.String(), tenant.String()).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	before := stored()
	code, body := call(tenant, h.RebaselineCodeScanRepository)
	if code != http.StatusConflict || !strings.Contains(body, `"CODE_SCAN_START_NOT_AVAILABLE"`) ||
		!strings.Contains(body, "Starting a full scan from here is not available yet. Run a pipeline on the default branch instead.") {
		t.Errorf("request: %d %s", code, body)
	}
	if after := stored(); after != before {
		t.Errorf("a refused request wrote something:\n%s\n%s", before, after)
	}
	if code, body := call(other, h.RebaselineCodeScanRepository); code != http.StatusNotFound {
		t.Errorf("another organization: %d %s", code, body)
	}

	code, body = call(tenant, h.GetCodeScanRepository)
	var got handler.CodeScanRepositoryResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK || len(got.Branches) != 2 {
		t.Fatalf("status: %d %s %v", code, body, err)
	}
	for _, b := range got.Branches {
		want, trigger := codescan.BaselineNone, ""
		if b.Name == "release/1" {
			want, trigger = codescan.BaselineDone, "schedule"
		}
		if b.BaselineState != want || b.LastFullScanTrigger != trigger {
			t.Errorf("%s: %s %q, want %s %q", b.Name, b.BaselineState, b.LastFullScanTrigger, want, trigger)
		}
	}
	if got.Baseline[codescan.BaselineQueued] != 0 || got.Baseline[codescan.BaselineNone] != 1 || got.Baseline[codescan.BaselineDone] != 1 {
		t.Errorf("summary: %v", got.Baseline)
	}
}
