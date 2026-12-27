package routes

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
)

// Who can approve a waiting entry reads the same to a limited member for a
// hidden asset and for no asset, also when somebody who sees the asset asked
// for it, on the entry, in the list and in the answer to a reminder. The
// approver who sees the hidden asset can still approve.
func TestScopeApprovers_ReaderLearnsNothing_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	mode.mode = scangov.ModeStrict
	helper, asker := w.member(w.org, "member"), w.member(w.org, "member")
	for _, u := range []*policyUser{&helper, &asker} {
		w.grantCustomRole(u, w.org, permission.ScopeRead.String(), permission.ScopeWrite.String(),
			permission.ScopeApprove.String(), permission.ScopeExclusionsApprove.String())
		w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			SELECT $1, tenant_id, id, 'secondary' FROM assets WHERE tenant_id = $2 AND name = 'hidden.reach.example'`, u.id, w.org)
	}
	add := func(table, name, kind, by string) string {
		t.Helper()
		if table == "scope_targets" {
			id := w.target("domain", name, "pending")
			w.exec(`UPDATE scope_targets SET created_by = $1, approvals_required = 1, reason = 'r' WHERE id = $2`, by, id)
			return id
		}
		id := w.exclusion("domain", name, "pending")
		w.exec(`UPDATE scope_exclusions SET created_by = $1, kind = $2 WHERE id = $3`, by, kind, id)
		return id
	}
	for _, c := range []struct{ name, table, path, kind string }{
		{"target", "scope_targets", targetsPath, ""},
		{"exclusion that stops scans", "scope_exclusions", exclusionsPath, "do_not_scan"},
		{"exclusion that closes findings", "scope_exclusions", exclusionsPath, "not_ours"},
	} {
		for who, by := range map[string]string{"asked by an administrator": w.admin.id, "asked by a member who sees it": asker.id} {
			t.Run(c.name+"/"+who, func(t *testing.T) {
				read := func(name string) (out [3]string) {
					defer w.clear()
					id := add(c.table, name, c.kind, by)
					out[0] = neutral(t, w.expect(w.limited, http.MethodGet, c.path+"/"+id, "", http.StatusOK), name, id)
					var list struct {
						Data []map[string]any `json:"data"`
					}
					w.answer(t, w.limited, http.MethodGet, c.path, "", &list)
					if len(list.Data) != 1 {
						t.Fatalf("list = %v", list.Data)
					}
					out[1] = fmtApproval(list.Data[0])
					if c.table == "scope_targets" {
						var r map[string]any
						w.answer(t, w.limited, http.MethodPost, c.path+"/"+id+"/remind", "", &r)
						out[2] = fmtApproval(r)
					}
					return out
				}
				if hidden, absent := read("hidden.reach.example"), read("absent.reach.example"); hidden != absent {
					t.Fatalf("hidden asset\n%s\nno asset\n%s", hidden, absent)
				}
				defer w.clear()
				id := add(c.table, "hidden.reach.example", c.kind, w.admin.id)
				if code, body := w.do(helper, http.MethodPost, c.path+"/"+id+"/approve", ""); code >= 300 {
					t.Fatalf("somebody who sees the asset approves it: %d %s", code, body)
				}
			})
		}
	}
}

// fmtApproval is what an entry or a reminder says about its approvers.
func fmtApproval(m map[string]any) string {
	return fmt.Sprint(m["approval"], m["needs_full_access"], m["reminded"], m["change_access"])
}
