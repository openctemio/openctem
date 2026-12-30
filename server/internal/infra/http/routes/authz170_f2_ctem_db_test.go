package routes

// Research 170 (assets authz audit, fork 2): proofs over the dsHarness.
// Each test states the secure behavior; a FAIL demonstrates the bug.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func authz170Mount(t *testing.T, h *dsHarness) {
	t.Helper()
	log := logger.NewNop()
	auth := Middleware(h.dsAuth)
	controls := handler.NewCompensatingControlHandler(h.db, log).WithDataScope(h.enforcer)
	controls.SetFindings(postgres.NewRemediationTaskRepository(&postgres.DB{DB: h.db}))
	registerCompensatingControlRoutes(h.router, controls, auth, nil, passthrough)
	registerBusinessServiceRoutes(h.router, handler.NewBusinessServiceHandler(postgres.NewBusinessServiceRepository(&postgres.DB{DB: h.db}), log).WithDataScope(h.enforcer), auth, nil, passthrough)
	registerScopingRoutes(h.router, handler.NewScopingHandler(postgres.NewScopingSummaryRepository(&postgres.DB{DB: h.db}), log), auth, nil)
}

func authz170Do(t *testing.T, h *dsHarness, user shared.ID, admin bool, perms []string, method, path string, body any) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, h.srv.URL+path, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", user.String())
	if admin {
		req.Header.Set("X-Test-Admin", "1")
	}
	req.Header.Set("X-Test-Perms", strings.Join(perms, ","))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// A scoped member granted compensating_controls:write by a custom role must not be
// able to attach a compensating control to an asset or finding outside their
// data scope: the link lowers the priority of findings they cannot see.
func TestAuthz170F2_CompensatingControlLink_OutOfScope(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	ctrl := shared.NewID()
	h.exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type, status, reduction_factor)
		VALUES ($1, $2, 'ctl', 'segmentation', 'active', 0.9)`, ctrl.String(), h.tenant.String())
	perms := []string{permission.CompensatingControlsWrite.String(), permission.CompensatingControlsRead.String()}
	base := "/api/v1/compensating-controls/" + ctrl.String()

	status, body := authz170Do(t, h, h.memberA, false, perms, http.MethodPost, base+"/assets",
		map[string]any{"asset_ids": []string{h.assetB.String()}})
	var n int
	_ = h.db.QueryRow(`SELECT count(*) FROM compensating_control_assets WHERE control_id=$1 AND asset_id=$2`, ctrl.String(), h.assetB.String()).Scan(&n)
	if n != 0 {
		t.Errorf("scoped member linked out-of-scope asset B1 to a control (status %d, body %.200s)", status, body)
	}

	status, body = authz170Do(t, h, h.memberA, false, perms, http.MethodPost, base+"/findings",
		map[string]any{"finding_ids": []string{h.findingB.String()}})
	_ = h.db.QueryRow(`SELECT count(*) FROM compensating_control_findings WHERE control_id=$1 AND finding_id=$2`, ctrl.String(), h.findingB.String()).Scan(&n)
	if n != 0 {
		t.Errorf("scoped member linked out-of-scope finding FB to a control (status %d, body %.200s)", status, body)
	}
}

// A scoped member must not change the criticality of a business service
// that links an asset outside their scope (owner decision A8): business
// service criticality raises the effective criticality of every linked asset.
// The list's asset_count must also not count out-of-scope links.
func TestAuthz170F2_BusinessService_OutOfScopeWriteAndCount(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	svc := shared.NewID()
	h.exec(`INSERT INTO business_services (id, tenant_id, name, criticality) VALUES ($1, $2, 'payments', 'low')`, svc.String(), h.tenant.String())
	h.exec(`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1, $2, $3)`, h.tenant.String(), svc.String(), h.assetB.String())
	perms := []string{permission.BusinessServicesRead.String(), permission.BusinessServicesWrite.String(), permission.PriorityRulesWrite.String()}

	status, body := authz170Do(t, h, h.memberA, false, perms, http.MethodGet, "/api/v1/business-services/", nil)
	if status == http.StatusOK && strings.Contains(body, `"asset_count":1`) {
		t.Errorf("scoped member sees asset_count=1 for a service whose only asset is out of scope: %.300s", body)
	}

	status, body = authz170Do(t, h, h.memberA, false, perms, http.MethodPut, "/api/v1/business-services/"+svc.String(),
		map[string]any{"name": "payments", "criticality": "critical"})
	var crit string
	_ = h.db.QueryRow(`SELECT criticality FROM business_services WHERE id=$1`, svc.String()).Scan(&crit)
	if crit == "critical" {
		t.Errorf("scoped member raised criticality of a service linking out-of-scope asset B1 (status %d, body %.200s)", status, body)
	}
}

// The built-in Member role cannot create, change, test, link or delete a
// compensating control (backend audit B7-R2): each lowers priorities and SLAs.
func TestCompensatingControlWrite_MemberRoleRefused(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	ctrl := shared.NewID()
	h.exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type, status, reduction_factor)
		VALUES ($1, $2, 'ctl', 'segmentation', 'active', 0.9)`, ctrl.String(), h.tenant.String())
	member := permission.GetPermissionStringsForRole(tenant.RoleMember)
	base := "/api/v1/compensating-controls/"
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, base},
		{http.MethodPut, base + ctrl.String()},
		{http.MethodDelete, base + ctrl.String()},
		{http.MethodPost, base + ctrl.String() + "/test"},
		{http.MethodPost, base + ctrl.String() + "/assets"},
		{http.MethodPost, base + ctrl.String() + "/findings"},
	} {
		status, body := authz170Do(t, h, h.memberA, false, member, c.method, c.path, map[string]any{})
		if status != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403 (%.200s)", c.method, c.path, status, body)
		}
	}
	if status, _ := authz170Do(t, h, h.memberA, false, member, http.MethodGet, base+ctrl.String(), nil); status != http.StatusOK {
		t.Errorf("member read = %d, want 200", status)
	}
}
