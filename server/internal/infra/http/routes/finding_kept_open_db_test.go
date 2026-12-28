package routes

// "Kept open" (server/docs/architecture/finding-verification-plan.md, "Kept
// open"): who reads and who takes back the choice of a person to keep a
// finding open. Another organization and a member outside the data scope get
// 404, a member without findings:verify cannot take it back (403).

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestKeptOpen_WhoMayDoWhat_DB(t *testing.T) {
	h := newApprovalPolicyHarness(t)
	h.svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(&postgres.DB{DB: h.db}), logger.NewNop()))
	h.svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(&postgres.DB{DB: h.db}), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), IsOwner: middleware.IsOwner(ctx)}
	}, logger.NewNop()))
	org, other := h.tenantWithFindings(), h.tenantWithFindings()
	keeper, outsider := h.member(org, "admin"), h.member(other, "admin")
	reader, unscoped := h.member(org, "member"), h.member(org, "member")
	h.grantCustomRole(&reader, org, string(permission.FindingsRead))
	h.grantCustomRole(&unscoped, org, string(permission.FindingsRead), string(permission.FindingsVerify))

	f, _ := h.findingOnAsset(org, "low")
	h.exec(`INSERT INTO finding_closure_proposals (tenant_id, finding_id, method, state, evidence_at, decided_by, decided_at, reason, note)
		VALUES ($1, $2, 'covered_scan', 'dismissed', NOW(), $3, NOW(), 'other', 'still in the code')`, org, f, keeper.id)
	h.exec(`UPDATE findings SET last_seen_at = NOW() - interval '1 hour', kept_open_evidence_at = NOW() WHERE id = $1`, f)

	url := "/api/v1/findings/" + f + "/kept-open/"
	read := func() (note string, held bool) {
		t.Helper()
		var out struct {
			KeptOpen *struct {
				ByID string `json:"by_id"`
				Note string `json:"note"`
			} `json:"kept_open"`
		}
		if err := json.Unmarshal([]byte(h.expect(keeper, http.MethodGet, url, "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		if out.KeptOpen == nil {
			return "", false
		}
		if out.KeptOpen.ByID != keeper.id {
			t.Errorf("kept open by %s, want %s", out.KeptOpen.ByID, keeper.id)
		}
		return out.KeptOpen.Note, true
	}
	if note, held := read(); !held || note != "still in the code" {
		t.Fatalf("kept open: %v %q", held, note)
	}

	h.expect(outsider, http.MethodGet, url, "", http.StatusNotFound)
	h.expect(outsider, http.MethodDelete, url, "", http.StatusNotFound)
	h.expect(unscoped, http.MethodGet, url, "", http.StatusNotFound)
	h.expect(unscoped, http.MethodDelete, url, "", http.StatusNotFound)
	h.expect(reader, http.MethodDelete, url, "", http.StatusForbidden)
	if _, held := read(); !held {
		t.Fatal("a refused caller ended the choice")
	}

	h.expect(keeper, http.MethodDelete, url, "", http.StatusNoContent)
	if _, held := read(); held {
		t.Fatal("still kept open after it was taken back")
	}
	h.expect(keeper, http.MethodDelete, url, "", http.StatusNotFound)
	if n := h.countRows(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.keep_open_ended'
		AND resource_id = $2 AND actor_id = $3`, org, f, keeper.id); n != 1 {
		t.Fatalf("%d audit entries, want 1", n)
	}
}
