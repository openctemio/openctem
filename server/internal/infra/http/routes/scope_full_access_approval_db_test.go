package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
)

// newApprovalWorld is reachWorld in an organization that asks for no
// approvals, with the list of its approvers.
func newApprovalWorld(t *testing.T) (*reachWorld, *scopeMode) {
	t.Helper()
	w := newReachWorld(t)
	mode := &scopeMode{scangov.ModeOff}
	w.svc.SetGovernance(mode)
	w.svc.SetApprovers(postgres.NewScopeActorRepository(&postgres.DB{DB: w.db}), nil, nil, nil, "")
	return w, mode
}

type targetAnswer struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	Required  int    `json:"approvals_required"`
	Discovery bool   `json:"discovery"`
	Access    string `json:"change_access"`
	Approval  *struct {
		Remaining       int  `json:"remaining"`
		Eligible        int  `json:"eligible_approver_count"`
		NeedsFullAccess bool `json:"needs_full_access"`
	} `json:"approval"`
}

func (w *reachWorld) answer(t *testing.T, u policyUser, method, path, body string, out any) {
	t.Helper()
	code, got := w.do(u, method, path, body)
	if code >= 300 {
		t.Fatalf("%s %s = %d %s", method, path, code, got)
	}
	if err := json.Unmarshal([]byte(got), out); err != nil {
		t.Fatalf("%s: %v", got, err)
	}
}

const targetsPath = "/api/v1/scope/targets"

// waits asserts that the target authorizes nothing yet and says who decides:
// the member with full access and the administrator, not the limited member.
func (a targetAnswer) waits(t *testing.T) {
	t.Helper()
	if a.Status != "pending" || a.Required != 1 {
		t.Fatalf("status %s, approvals %d; want pending, 1", a.Status, a.Required)
	}
	if a.Approval == nil || a.Approval.Remaining != 1 || a.Approval.Eligible != 2 || !a.Approval.NeedsFullAccess {
		t.Fatalf("approval = %+v; want 1 left, 2 approvers, full access", a.Approval)
	}
}

// What a limited member adds waits for somebody with access to all assets,
// except one exact name or address of which they see every matching asset.
func TestScopeTargetFullAccessApproval_Create_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	for _, c := range []struct {
		name, typ, pattern, extra string
		waits                     bool
	}{
		{"exact name they see", "domain", "seen.reach.example", "", false},
		{"exact address, a name on it is hidden", "ip_address", "203.0.113.20", "", true},
		{"exact name they do not see", "domain", "hidden.reach.example", "", true},
		{"exact name without an asset", "domain", "absent.reach.example", "", true},
		{"name that discovers", "domain", "seen.reach.example", `,"discovery":true`, true},
		{"pattern", "domain", "*.reach.example", "", true},
		{"network", "cidr", "203.0.113.0/28", "", true},
	} {
		body := fmt.Sprintf(`{"target_type":%q,"pattern":%q%s}`, c.typ, c.pattern, c.extra)
		t.Run(c.name+"/single", func(t *testing.T) {
			defer w.clear()
			var a targetAnswer
			w.answer(t, w.limited, http.MethodPost, targetsPath, body, &a)
			if !c.waits {
				if a.Status != "active" || a.Required != 0 || a.Discovery {
					t.Fatalf("answer = %+v; want in effect, without discovery", a)
				}
				return
			}
			a.waits(t)
			if code, got := w.do(w.limited, http.MethodPost, targetsPath+"/"+a.ID+"/approve", ""); code < 400 {
				t.Fatalf("the author approved it: %d %s", code, got)
			}
			if code, got := w.do(w.full, http.MethodPost, targetsPath+"/"+a.ID+"/approve", ""); code >= 300 {
				t.Fatalf("approval = %d %s", code, got)
			}
			if n := w.count(`SELECT count(*) FROM scope_targets WHERE id = $1 AND status = 'active'`, a.ID); n != 1 {
				t.Fatal("not in effect after the approval")
			}
		})
		if c.extra != "" {
			continue // a list has no discovery switch
		}
		t.Run(c.name+"/list", func(t *testing.T) {
			defer w.clear()
			var got struct {
				Results []struct {
					Status          string `json:"status"`
					NeedsFullAccess bool   `json:"needs_full_access"`
				} `json:"results"`
			}
			w.answer(t, w.limited, http.MethodPost, targetsPath+"/bulk",
				fmt.Sprintf(`{"items":[{"target_type":%q,"pattern":%q}]}`, c.typ, c.pattern), &got)
			want := map[bool]string{true: "pending", false: "active"}[c.waits]
			if len(got.Results) != 1 || got.Results[0].Status != want || got.Results[0].NeedsFullAccess != c.waits {
				t.Fatalf("results = %+v; want %s", got.Results, want)
			}
		})
		t.Run(c.name+"/full access", func(t *testing.T) {
			defer w.clear()
			for _, u := range []policyUser{w.full, w.admin} {
				var a targetAnswer
				w.answer(t, u, http.MethodPost, targetsPath, body, &a)
				if a.Status != "active" || a.Required != 0 {
					t.Fatalf("answer = %+v; want in effect at once", a)
				}
				w.clear()
			}
		})
	}
}

// The answers for a hidden asset and for no asset are the same: for a target
// and an exclusion, whether it waits or is in effect, when it is added and on
// the list. An approver who sees the hidden asset changes nothing.
func TestScopeTargetFullAccessApproval_TellsNothing_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	helper := w.member(w.org, "member")
	w.grantCustomRole(&helper, w.org, permission.ScopeRead.String(), permission.ScopeWrite.String(),
		permission.ScopeApprove.String(), permission.ScopeExclusionsApprove.String())
	w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT $1, tenant_id, id, 'secondary' FROM assets WHERE tenant_id = $2 AND name = 'hidden.reach.example'`, helper.id, w.org)
	for _, m := range []scangov.Mode{scangov.ModeOff, scangov.ModeOn, scangov.ModeStrict} {
		mode.mode = m
		for _, c := range []struct{ name, table, path, body string }{
			{"target", "scope_targets", targetsPath, `{"target_type":"domain","pattern":%q}`},
			{"exclusion that stops scans", "scope_exclusions", exclusionsPath, `{"exclusion_type":"domain","pattern":%q,"reason":"fragile"}`},
			{"exclusion that closes findings", "scope_exclusions", exclusionsPath, `{"exclusion_type":"domain","pattern":%q,"kind":"not_ours","reason":"sold"}`},
		} {
			t.Run(string(m)+"/"+c.name, func(t *testing.T) {
				read := func(name string) (added, listed string) {
					defer w.clear()
					code, body := w.do(w.limited, http.MethodPost, c.path, fmt.Sprintf(c.body, name))
					if code != http.StatusCreated {
						t.Fatalf("add = %d %s", code, body)
					}
					var a struct {
						ID string `json:"id"`
					}
					if err := json.Unmarshal([]byte(body), &a); err != nil {
						t.Fatal(err)
					}
					return neutral(t, body, name, a.ID), neutral(t, w.expect(w.limited, http.MethodGet, c.path+"/"+a.ID, "", http.StatusOK), name, a.ID) +
						" " + w.accessOf(t, w.limited, c.table, a.ID)
				}
				hiddenAdded, hiddenListed := read("hidden.reach.example")
				absentAdded, absentListed := read("absent.reach.example")
				if hiddenAdded != absentAdded || hiddenListed != absentListed {
					t.Fatalf("hidden asset\n%s\n%s\nno asset\n%s\n%s", hiddenAdded, hiddenListed, absentAdded, absentListed)
				}
				if !strings.Contains(hiddenAdded, "change_access") {
					t.Fatalf("no change_access in %s", hiddenAdded)
				}
			})
		}
	}
}

// neutral is an answer without its id, its pattern and its times.
func neutral(t *testing.T, body, name, id string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	for k := range m {
		if strings.HasSuffix(k, "_at") {
			delete(m, k)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer(id, "ID", name, "NAME").Replace(string(b))
}

// A replacement and an activation follow the same rule.
func TestScopeTargetFullAccessApproval_ReplaceAndActivate_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	t.Run("replace", func(t *testing.T) {
		defer w.clear()
		old := w.target("domain", "seen.reach.example", "active")
		var got struct {
			New        targetAnswer `json:"new"`
			OldRetired bool         `json:"old_retired"`
		}
		w.answer(t, w.limited, http.MethodPost, targetsPath+"/"+old+"/replace",
			`{"pattern":"*.reach.example","reason":"wider"}`, &got)
		if got.New.Status != "pending" || got.New.Required != 1 || got.OldRetired {
			t.Fatalf("answer = %+v; want a waiting replacement and the old one in effect", got)
		}
		if n := w.count(`SELECT count(*) FROM scope_targets WHERE id = $1 AND status = 'active'`, old); n != 1 {
			t.Fatal("the old target is no longer in effect")
		}
	})
	t.Run("activate their own, no asset yet", func(t *testing.T) {
		defer w.clear()
		id := w.target("domain", "absent.reach.example", "inactive")
		w.exec(`UPDATE scope_targets SET created_by = $1 WHERE id = $2`, w.limited.id, id)
		w.refused(t, w.limited, reachCall{name: "activate", method: http.MethodPost, path: targetsPath + "/ID/activate"}, "scope_targets", id)
	})
	t.Run("activate, an asset they see", func(t *testing.T) {
		defer w.clear()
		id := w.target("domain", "seen.reach.example", "inactive")
		var a targetAnswer
		w.answer(t, w.limited, http.MethodPost, targetsPath+"/"+id+"/activate", "", &a)
		if a.Status != "active" {
			t.Fatalf("answer = %+v; want in effect", a)
		}
	})
}

// The run that puts waiting targets into effect once an organization asks
// for no approvals leaves those that wait for full access.
func TestScopeTargetFullAccessApproval_SettlingLeavesThem_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	mode.mode = scangov.ModeStrict
	pending := func(u policyUser, pattern string) string {
		id := w.target("domain", pattern, "pending")
		w.exec(`UPDATE scope_targets SET created_by = $1, approvals_required = 1 WHERE id = $2`, u.id, id)
		return id
	}
	theirs, seen := pending(w.limited, "*.reach.example"), pending(w.limited, "seen.reach.example")
	full := pending(w.full, "*.other.example")
	mode.mode = scangov.ModeOff
	if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{theirs: "pending", seen: "active", full: "active"} {
		if got := w.insert(`SELECT status FROM scope_targets WHERE id = $1`, id); got != want {
			t.Errorf("target %s is %s, want %s", id, got, want)
		}
	}
	if code, body := w.do(w.admin, http.MethodPost, targetsPath+"/"+theirs+"/approve", ""); code >= 300 {
		t.Fatalf("an administrator approves it: %d %s", code, body)
	}
}
