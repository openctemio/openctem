package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	compliancesvc "github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// complianceSeed is one organization with its own framework of one control.
type complianceSeed struct {
	db                                *sql.DB
	exec                              func(q string, args ...any)
	tenant, actor, framework, control string
}

func seedComplianceControl(t *testing.T) complianceSeed {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Skipf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	s := complianceSeed{db: db, tenant: shared.NewID().String(), actor: shared.NewID().String(),
		framework: shared.NewID().String(), control: shared.NewID().String()}
	s.exec = func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, q := range []string{
			`DELETE FROM compliance_finding_mappings WHERE tenant_id = $1`,
			`DELETE FROM compliance_assessments WHERE tenant_id = $1`,
			`DELETE FROM findings WHERE tenant_id = $1`,
			`DELETE FROM pentest_campaigns WHERE tenant_id = $1`,
			`DELETE FROM compliance_controls WHERE framework_id IN (SELECT id FROM compliance_frameworks WHERE tenant_id = $1)`,
			`DELETE FROM compliance_frameworks WHERE tenant_id = $1`,
			`DELETE FROM tenants WHERE id = $1`,
		} {
			_, _ = db.ExecContext(bg, q, s.tenant)
		}
		_, _ = db.ExecContext(bg, `DELETE FROM users WHERE id = $1`, s.actor)
	})
	s.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'compliance', $2)`, s.tenant, "cp-"+s.tenant)
	s.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'cp')`, s.actor, s.actor+"@example.com")
	s.exec(`INSERT INTO compliance_frameworks (id, tenant_id, name, slug, version, description, category) VALUES ($1, $2, 'Custom', $3, '1', '', 'test')`, s.framework, s.tenant, "cp-"+s.framework)
	s.exec(`INSERT INTO compliance_controls (id, framework_id, control_id, title) VALUES ($1, $2, 'C-1', 'one')`, s.control, s.framework)
	return s
}

// callCompliance runs one handler as the given caller.
func callCompliance(fn http.HandlerFunc, method, tenant, user string, admin bool, perms []string, id string, body any) (int, []byte) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequestWithContext(context.Background(), method, "/api/v1/compliance", bytes.NewReader(raw))
	c := context.WithValue(req.Context(), middleware.TenantIDKey, tenant)
	c = context.WithValue(c, middleware.UserIDKey, user)
	c = context.WithValue(c, middleware.IsAdminKey, admin)
	c = context.WithValue(c, middleware.FetchedPermissionsKey, perms)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	c = context.WithValue(c, chi.RouteCtxKey, rctx)
	rec := httptest.NewRecorder()
	fn(rec, req.WithContext(c))
	return rec.Code, rec.Body.Bytes()
}

// TestComplianceAssessment_Patch_DB: POST /compliance/controls/{id}/assess
// changes the fields the request names. A field left out keeps the stored
// value; an empty string clears it.
func TestComplianceAssessment_Patch_DB(t *testing.T) {
	s := seedComplianceControl(t)
	db := &postgres.DB{DB: s.db}
	log := logger.NewNop()
	svc := compliancesvc.NewComplianceService(
		postgres.NewComplianceFrameworkRepository(db), postgres.NewComplianceControlRepository(db),
		postgres.NewComplianceAssessmentRepository(db), postgres.NewComplianceMappingRepository(db), log)
	// The answer carries finding counts, which fail closed without a data scope.
	svc.SetFindingRepository(postgres.NewFindingRepository(db))
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log))
	h := NewComplianceHandler(svc, log)

	type stored struct{ Status, Priority, Owner, Notes, Due string }
	assess := func(body map[string]any) stored {
		t.Helper()
		body["framework_id"] = s.framework
		code, out := callCompliance(h.UpdateAssessment, http.MethodPost, s.tenant, s.actor, true, nil, s.control, body)
		if code != http.StatusOK {
			t.Fatalf("assess: %d %s", code, out)
		}
		var got stored
		if err := s.db.QueryRowContext(context.Background(),
			`SELECT status, COALESCE(priority,''), COALESCE(owner,''), COALESCE(notes,''), COALESCE(to_char(due_date, 'YYYY-MM-DD'),'')
			   FROM compliance_assessments WHERE tenant_id = $1 AND control_id = $2`, s.tenant, s.control,
		).Scan(&got.Status, &got.Priority, &got.Owner, &got.Notes, &got.Due); err != nil {
			t.Fatal(err)
		}
		return got
	}

	full := stored{"partial", "high", "team@example.com", "half done", "2027-03-01"}
	if got := assess(map[string]any{"status": full.Status, "priority": full.Priority, "owner": full.Owner, "notes": full.Notes, "due_date": full.Due}); got != full {
		t.Fatalf("stored %+v, want %+v", got, full)
	}
	kept := full
	kept.Status = "implemented"
	if got := assess(map[string]any{"status": "implemented"}); got != kept {
		t.Fatalf("a status-only change stored %+v, want %+v", got, kept)
	}
	cleared := stored{Status: "implemented"}
	if got := assess(map[string]any{"status": "implemented", "priority": "", "owner": "", "notes": "", "due_date": ""}); got != cleared {
		t.Fatalf("clearing stored %+v, want %+v", got, cleared)
	}
	if code, out := callCompliance(h.UpdateAssessment, http.MethodPost, s.tenant, s.actor, true, nil, s.control,
		map[string]any{"framework_id": s.framework, "status": "partial", "priority": "urgent"}); code != http.StatusBadRequest {
		t.Fatalf("unknown priority: %d %s, want 400", code, out)
	}
}
