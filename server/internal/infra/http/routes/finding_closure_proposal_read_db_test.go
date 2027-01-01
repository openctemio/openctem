package routes

// The waiting close of one finding, read by the finding page: who may read it.
// Another organization and a member outside the data scope get 404, a member
// without findings:read gets 403.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestClosureProposalOfFinding_WhoMayRead_DB(t *testing.T) {
	h := newApprovalPolicyHarness(t)
	h.svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(&postgres.DB{DB: h.db}), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), IsOwner: middleware.IsOwner(ctx)}
	}, logger.NewNop()))
	org, other := h.tenantWithFindings(), h.tenantWithFindings()
	owner, outsider := h.member(org, "admin"), h.member(other, "admin")
	unscoped, nothing := h.member(org, "member"), h.member(org, "member")
	h.grantCustomRole(&unscoped, org, string(permission.FindingsRead), string(permission.FindingsVerify))
	// The member role reads findings: take it away.
	h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, nothing.id, org)
	h.grantCustomRole(&nothing, org, string(permission.AssetsRead))

	f, _ := h.findingOnAsset(org, "low")
	url := "/api/v1/findings/" + f + "/closure-proposal/"
	read := func() map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, url, "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		v, ok := out["proposal"]
		if !ok {
			t.Fatalf("no proposal key: %v", out)
		}
		m, _ := v.(map[string]any)
		return m
	}
	if p := read(); p != nil {
		t.Fatalf("no proposal yet: %v", p)
	}
	h.exec(`UPDATE findings SET last_seen_at = NOW() - interval '1 day' WHERE id = $1`, f)
	h.exec(`INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, evidence, evidence_at, looks)
		VALUES ($1, $2, 'covered_scan', '{"tool":"nuclei"}', NOW() - interval '1 hour', 3)`, org, f)
	p := read()
	if p == nil || p["method"] != "covered_scan" || p["tool"] != "nuclei" || p["looks"] != float64(3) || p["came_back"] != float64(0) ||
		p["id"] == "" || p["clean_since"] == nil || p["evidence_at"] == nil {
		t.Fatalf("proposal = %v", p)
	}

	h.expect(outsider, http.MethodGet, url, "", http.StatusNotFound)
	h.expect(unscoped, http.MethodGet, url, "", http.StatusNotFound)
	h.expect(nothing, http.MethodGet, url, "", http.StatusForbidden)

	h.exec(`UPDATE findings SET last_seen_at = NOW() WHERE id = $1`, f)
	if p := read(); p != nil {
		t.Fatalf("seen again: %v", p)
	}
}
