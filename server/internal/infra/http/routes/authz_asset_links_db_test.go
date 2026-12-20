package routes

// Objects that feed the risk of the assets they link (compensating controls,
// business services) are changed only by a caller who can act on every
// linked asset or finding.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestAssetLinks_ControlUpdateDeleteTestNeedAllLinksInScope(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	perms := []string{permission.CompensatingControlsWrite.String(), permission.CompensatingControlsRead.String()}
	mk := func(asset, finding shared.ID) string {
		c := shared.NewID()
		h.exec(`INSERT INTO compensating_controls (id, tenant_id, name, control_type, status, reduction_factor)
			VALUES ($1, $2, $3, 'segmentation', 'active', 0.5)`, c.String(), h.tenant.String(), "c-"+c.String()[:8])
		h.exec(`INSERT INTO compensating_control_assets (control_id, asset_id) VALUES ($1, $2)`, c.String(), asset.String())
		if !finding.IsZero() {
			h.exec(`INSERT INTO compensating_control_findings (control_id, finding_id) VALUES ($1, $2)`, c.String(), finding.String())
		}
		return "/api/v1/compensating-controls/" + c.String()
	}
	upd := map[string]any{"name": "renamed", "control_type": "segmentation", "reduction_factor": 0.9,
		"expires_at": time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339)}

	foreign := mk(h.assetB, shared.ID{})
	foreignFinding := mk(h.assetA, h.findingB)
	for name, base := range map[string]string{"asset": foreign, "finding": foreignFinding} {
		if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodPut, base, upd); st != http.StatusForbidden {
			t.Errorf("%s link out of scope: PUT = %d, want 403", name, st)
		}
		if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodPost, base+"/test", map[string]any{"test_result": "fail"}); st != http.StatusForbidden {
			t.Errorf("%s link out of scope: test = %d, want 403", name, st)
		}
		if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodDelete, base, nil); st != http.StatusForbidden {
			t.Errorf("%s link out of scope: DELETE = %d, want 403", name, st)
		}
		if st, _ := authz170Do(t, h, h.owner, true, perms, http.MethodPut, base, upd); st != http.StatusOK {
			t.Errorf("%s link: admin PUT = %d, want 200", name, st)
		}
	}
	own := mk(h.assetA, shared.ID{})
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodPut, own, upd); st != http.StatusOK {
		t.Errorf("in-scope control: PUT = %d, want 200", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodPost, own+"/assets", map[string]any{"asset_ids": []string{"not-a-uuid"}}); st != http.StatusBadRequest {
		t.Errorf("bad asset id = %d, want 400", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodPost, own+"/assets", map[string]any{"asset_ids": []string{h.assetA.String()}}); st != http.StatusNoContent {
		t.Errorf("in-scope link = %d, want 204", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodDelete, own, nil); st != http.StatusNoContent {
		t.Errorf("in-scope control: DELETE = %d, want 204", st)
	}
}

func TestAssetLinks_BusinessServiceDeleteNeedsAllLinksInScope(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	perms := []string{permission.BusinessServicesRead.String(), permission.BusinessServicesWrite.String(), permission.PriorityRulesWrite.String()}
	svc := shared.NewID()
	h.exec(`INSERT INTO business_services (id, tenant_id, name, criticality) VALUES ($1, $2, 'svc', 'low')`, svc.String(), h.tenant.String())
	h.exec(`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1, $2, $3)`, h.tenant.String(), svc.String(), h.assetB.String())
	p := "/api/v1/business-services/" + svc.String()
	// The service links only an asset outside the member's scope, so it is
	// not visible to them (research/233 D4): 404, never a 403 that would
	// confirm it exists.
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodDelete, p, nil); st != http.StatusNotFound {
		t.Errorf("DELETE service linking only an out-of-scope asset = %d, want 404", st)
	}
	// Linking an in-scope asset too makes it visible; the delete is then
	// refused because a linked asset is out of scope.
	h.exec(`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1, $2, $3)`, h.tenant.String(), svc.String(), h.assetA.String())
	if st, _ := authz170Do(t, h, h.memberA, false, perms, http.MethodDelete, p, nil); st != http.StatusForbidden {
		t.Errorf("DELETE service linking an out-of-scope asset = %d, want 403", st)
	}
	var n int
	_ = h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM business_services WHERE id=$1`, svc.String()).Scan(&n)
	if n != 1 {
		t.Errorf("service was deleted by a caller who cannot act on its asset")
	}
	if st, _ := authz170Do(t, h, h.owner, true, perms, http.MethodGet, p, nil); st != http.StatusOK {
		t.Errorf("admin GET = %d", st)
	}
	if st, _ := authz170Do(t, h, h.owner, true, perms, http.MethodDelete, p, nil); st != http.StatusNoContent {
		t.Errorf("admin DELETE = %d, want 204", st)
	}
}

// A service's criticality and asset links set the effective criticality of
// its assets: without the priority rules permission a caller edits only the
// rest, and lowering the criticality needs a reason.
func TestBusinessServiceContextChange_NeedsPermissionAndReason(t *testing.T) {
	h := newDSHarness(t)
	authz170Mount(t, h)
	plain := []string{permission.BusinessServicesRead.String(), permission.BusinessServicesWrite.String()}
	manage := append(append([]string{}, plain...), permission.PriorityRulesWrite.String())
	svc := shared.NewID()
	h.exec(`INSERT INTO business_services (id, tenant_id, name, criticality) VALUES ($1, $2, 'svc', 'critical')`, svc.String(), h.tenant.String())
	p := "/api/v1/business-services/" + svc.String()

	if st, b := authz170Do(t, h, h.memberA, false, plain, http.MethodPut, p, map[string]any{"name": "svc2", "criticality": "critical"}); st != http.StatusOK {
		t.Errorf("rename keeping criticality = %d (%.200s), want 200", st, b)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, plain, http.MethodPut, p, map[string]any{"name": "svc2", "criticality": "low", "reason": "x"}); st != http.StatusForbidden {
		t.Errorf("criticality change without permission = %d, want 403", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, plain, http.MethodPost, p+"/assets", map[string]any{"asset_id": h.assetA.String()}); st != http.StatusForbidden {
		t.Errorf("link without permission = %d, want 403", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, plain, http.MethodDelete, p, nil); st != http.StatusForbidden {
		t.Errorf("delete without permission = %d, want 403", st)
	}
	if st, _ := authz170Do(t, h, h.memberA, false, manage, http.MethodPut, p, map[string]any{"name": "svc2", "criticality": "low"}); st != http.StatusBadRequest {
		t.Errorf("lowering without a reason = %d, want 400", st)
	}
	var crit string
	_ = h.db.QueryRowContext(context.Background(), `SELECT criticality FROM business_services WHERE id=$1`, svc.String()).Scan(&crit)
	if crit != "critical" {
		t.Fatalf("a refused change applied: %q", crit)
	}
	if st, b := authz170Do(t, h, h.memberA, false, manage, http.MethodPut, p, map[string]any{"name": "svc2", "criticality": "low", "reason": "decommissioned"}); st != http.StatusOK {
		t.Errorf("lowering with a reason = %d (%.200s), want 200", st, b)
	}
	// Raising needs the permission but no reason.
	if st, _ := authz170Do(t, h, h.memberA, false, manage, http.MethodPut, p, map[string]any{"name": "svc2", "criticality": "high"}); st != http.StatusOK {
		t.Errorf("raising = %d, want 200", st)
	}
}
