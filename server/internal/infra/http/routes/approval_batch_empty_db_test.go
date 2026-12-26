package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// A member whose data scope is limited reads and decides a group exception
// only when it has findings and all of them are in their data scope. One
// without findings (they were deleted since) says nothing about whose assets
// it was for, so it needs access to all assets.
func TestGroupException_WithoutFindingsNeedsFullAccess_DB(t *testing.T) {
	h := newGroupExceptionHarness(t)
	withDataScope(h.svc, nil, &postgres.DB{DB: h.db})
	org := h.org()
	admin, limited := h.member(org, "admin"), h.member(org, "member")
	h.grantCustomRole(&limited, org, permission.FindingsRead.String(), permission.FindingsWrite.String(), permission.FindingsApprove.String())

	sees := func(asset string) {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			VALUES ($1, $2, $3, 'secondary')`, limited.id, org, asset)
	}
	request := func(findings ...string) string {
		task := h.task(org, findings...)
		var out batchOut
		body := h.expect(admin, http.MethodPost, "/api/v1/remediation/tasks/"+task+"/exception", h.acceptBodyAt(task, 30), http.StatusCreated)
		if err := json.Unmarshal([]byte(body), &out); err != nil || out.ID == "" {
			t.Fatalf("request: %v %s", err, body)
		}
		return out.ID
	}

	seen, seenAsset := h.findingOnAsset(org, "low")
	other, _ := h.findingOnAsset(org, "low")
	mixed, mixedAsset := h.findingOnAsset(org, "low")
	hidden, _ := h.findingOnAsset(org, "low")
	gone, _ := h.findingOnAsset(org, "low")
	sees(seenAsset)
	sees(mixedAsset)
	visible, outside, both := request(seen), request(other), request(mixed, hidden)
	// A deleted finding takes its request with it.
	empty := request(gone)
	h.exec(`DELETE FROM finding_status_approvals WHERE tenant_id = $1 AND batch_id = $2`, org, empty)

	const base = "/api/v1/approvals/batches"
	list := func(u policyUser) map[string]bool {
		var out struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Total int `json:"total"`
		}
		if err := json.Unmarshal([]byte(h.expect(u, http.MethodGet, base, "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, b := range out.Data {
			ids[b.ID] = true
		}
		if out.Total != len(ids) {
			t.Fatalf("total %d for %d rows", out.Total, len(ids))
		}
		return ids
	}

	if got := list(limited); len(got) != 1 || !got[visible] {
		t.Errorf("limited member lists %v, want only %s", got, visible)
	}
	if got := list(admin); len(got) != 4 || !got[empty] {
		t.Errorf("administrator lists %v, want all four", got)
	}
	h.expect(limited, http.MethodGet, base+"/"+visible, "", http.StatusOK)
	h.expect(admin, http.MethodGet, base+"/"+empty, "", http.StatusOK)
	for name, id := range map[string]string{"no findings": empty, "outside": outside, "partly outside": both} {
		if code, body := h.do(limited, http.MethodGet, base+"/"+id, ""); code != http.StatusNotFound {
			t.Errorf("%s: read = %d %s, want 404", name, code, body)
		}
		if code, body := h.do(limited, http.MethodPost, base+"/"+id+"/reject", `{"reason":"no"}`); code != http.StatusNotFound {
			t.Errorf("%s: reject = %d %s, want 404", name, code, body)
		}
	}
	if n := h.countRows(`SELECT count(*) FROM approval_batches WHERE tenant_id = $1 AND status = 'pending'`, org); n != 4 {
		t.Errorf("%d group exceptions still wait, want 4", n)
	}
}

func (h *groupExceptionHarness) countRows(q string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(h.t.Context(), q, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}
