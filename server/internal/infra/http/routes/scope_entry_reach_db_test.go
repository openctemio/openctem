package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// reachWorld is an organization with assets a limited member sees and assets
// they do not.
type reachWorld struct {
	*authzPolicyHarness
	org                        string
	limited, full, admin, them policyUser
	programs                   *hiddenPrograms
	svc                        *scopeapp.Service
}

// scopeMode is the organization's scan approval mode.
type scopeMode struct{ mode scangov.Mode }

func (m *scopeMode) ScanGovernanceMode(context.Context, shared.ID) (scangov.Mode, string) {
	return m.mode, "organization"
}

// reachScopes is what each caller sees, as the server reads it.
func reachScopes(db *postgres.DB) *datascope.Enforcer {
	scopes := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop())
	scopes.SetAdminLookup(datascope.MembershipAdminLookup(postgres.NewTenantRepository(db)))
	scopes.SetOwnerLookup(datascope.MembershipOwnerLookup(postgres.NewTenantRepository(db)))
	return scopes
}

// newReachWorld also serves what more adds to the handlers.
func newReachWorld(t *testing.T, more ...func(*Handlers, *postgres.DB, *scopeapp.Service)) *reachWorld {
	t.Helper()
	programs := &hiddenPrograms{}
	var svc *scopeapp.Service
	if len(more) > 0 {
		changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
			for _, f := range more {
				f(hs, db, svc)
			}
		}
		t.Cleanup(func() { changeAuditExtraHandlers = nil })
	}
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		sh.SetHiddenPrograms(programs)
		sh.SetSettingsStore(tenantapp.NewTenantService(postgres.NewTenantRepository(db), logger.NewNop()))
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, reachScopes(db))
		s.SetExclusionMatches(cov)
		s.SetEntryImpact(cov)
		svc = s
	})
	w := &reachWorld{authzPolicyHarness: h, org: h.tenant(), programs: programs, svc: svc}
	perms := []string{permission.ScopeRead.String(), permission.ScopeWrite.String(), permission.ScopeDelete.String(),
		permission.ScopeApprove.String(), permission.ScopeExclusionsApprove.String()}
	w.limited, w.full, w.admin = h.member(w.org, "member"), h.member(w.org, "member"), h.member(w.org, "admin")
	h.grantCustomRole(&w.limited, w.org, perms...)
	h.grantCustomRole(&w.full, w.org, perms...)
	h.exec(`UPDATE roles SET has_full_data_access = TRUE WHERE tenant_id = $2 AND id IN
		(SELECT role_id FROM user_roles WHERE user_id = $1 AND tenant_id = $2)`, w.full.id, w.org)
	w.them = h.member(h.tenant(), "owner")

	for _, a := range []struct {
		name, typ, props string
		seen             bool
	}{
		{"seen.reach.example", "subdomain", `{}`, true},
		{"hidden.reach.example", "subdomain", `{}`, false},
		{"other.reach.example", "subdomain", `{}`, true}, // what a replacement names
		{"203.0.113.20", "ip_address", `{}`, true},
		// A name the limited member does not see, on an address they do.
		{"named.reach.example", "subdomain", `{"ip_addresses":["203.0.113.20"]}`, false},
	} {
		id := w.insert(`INSERT INTO assets (tenant_id, name, asset_type, status, properties)
			VALUES ($1, $2, $3, 'active', $4::jsonb) RETURNING id`, w.org, a.name, a.typ, a.props)
		if a.seen {
			h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
				VALUES ($1, $2, $3, 'secondary')`, w.limited.id, w.org, id)
		}
	}
	return w
}

func (w *reachWorld) insert(q string, args ...any) string {
	w.t.Helper()
	var id string
	if err := w.db.QueryRowContext(context.Background(), q, args...).Scan(&id); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
	return id
}

// exclusion adds an exclusion in the given state ("active" is in effect).
func (w *reachWorld) exclusion(typ, pattern, status string) string {
	w.t.Helper()
	if status == "pending" {
		return w.insert(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, created_by)
			VALUES ($1, $2, $3, 'test', 'pending', $4) RETURNING id`, w.org, typ, pattern, w.them.id)
	}
	return w.insert(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, created_by, approved_by, approved_at)
		VALUES ($1, $2, $3, 'test', $5, $4, $4, now()) RETURNING id`, w.org, typ, pattern, w.them.id, status)
}

// target adds a scope entry that does not discover names.
func (w *reachWorld) target(typ, pattern, status string) string {
	w.t.Helper()
	return w.insert(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, discovery)
		VALUES ($1, $2, $3, $4, 'manual', FALSE) RETURNING id`, w.org, typ, pattern, status)
}

// clear removes the organization's entries between two cases.
func (w *reachWorld) clear() {
	w.t.Helper()
	for _, table := range []string{"scope_targets", "scope_exclusions"} {
		w.exec(`DELETE FROM `+table+` WHERE tenant_id = $1`, w.org)
	}
}

// row is the stored state of an entry ("" once deleted).
func (w *reachWorld) row(table, id string) string {
	return w.insert(`SELECT COALESCE((SELECT to_jsonb(x)::text FROM `+table+` x WHERE id = $1), '')`, id)
}

// reachCall is one way to change an entry; ID in path and body is its id.
type reachCall struct {
	name, method, path, body, status string
}

func exclusionCalls() []reachCall {
	const base = "/api/v1/scope/exclusions/"
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	return []reachCall{
		{"deactivate", http.MethodPost, base + "ID/deactivate", "", "active"},
		{"shorten", http.MethodPut, base + "ID", fmt.Sprintf(`{"expires_at":%q}`, soon), "active"},
		{"change the reason", http.MethodPut, base + "ID", `{"reason":"other"}`, "active"},
		{"delete", http.MethodDelete, base + "ID", "", "active"},
		{"bulk delete", http.MethodPost, base + "bulk/delete", `{"exclusion_ids":["ID"]}`, "active"},
		{"activate", http.MethodPost, base + "ID/activate", "", "inactive"},
		{"approve", http.MethodPost, base + "ID/approve", "", "pending"},
		{"reject", http.MethodPost, base + "ID/reject", "", "pending"},
	}
}

func targetCalls() []reachCall {
	const base = "/api/v1/scope/targets/"
	const next = `{"pattern":"other.reach.example","reason":"moved"}`
	return []reachCall{
		{"activate", http.MethodPost, base + "ID/activate", "", "inactive"},
		{"deactivate", http.MethodPost, base + "ID/deactivate", "", "active"},
		{"change the reason", http.MethodPut, base + "ID", `{"reason":"other"}`, "active"},
		{"turn discovery on", http.MethodPut, base + "ID", `{"discovery":true}`, "active"},
		{"delete", http.MethodDelete, base + "ID", "", "active"},
		{"bulk delete", http.MethodPost, base + "bulk/delete", `{"target_ids":["ID"]}`, "active"},
		{"bulk activate", http.MethodPost, base + "bulk/actions", `{"action":"activate","target_ids":["ID"]}`, "inactive"},
		{"bulk deactivate", http.MethodPost, base + "bulk/actions", `{"action":"deactivate","target_ids":["ID"]}`, "active"},
		{"replace", http.MethodPost, base + "ID/replace", next, "active"},
		{"preview a replacement", http.MethodPost, base + "ID/replace/preview", next, "active"},
		{"approve", http.MethodPost, base + "ID/approve", "", "pending"},
		{"reject", http.MethodPost, base + "ID/reject", "", "pending"},
	}
}

// send makes the call for one id. The id and the batch id are taken out of
// the answer, so the answers for two ids can be compared.
func (w *reachWorld) send(u policyUser, c reachCall, id string) (int, string) {
	w.t.Helper()
	code, body := w.do(u, c.method, strings.ReplaceAll(c.path, "ID", id), strings.ReplaceAll(c.body, "ID", id))
	body = strings.ReplaceAll(body, id, "ID")
	if head, tail, ok := strings.Cut(body, `"batch_id":"`); ok {
		_, tail, _ = strings.Cut(tail, `"`)
		body = head + tail
	}
	return code, body
}

const needsFullAccess = "Changing this entry needs access to all assets"

// unchanged runs the call and asserts that the entry stays as it is.
func (w *reachWorld) unchanged(t *testing.T, u policyUser, c reachCall, table, id string) (int, string) {
	t.Helper()
	before := w.row(table, id)
	code, body := w.send(u, c, id)
	if after := w.row(table, id); after != before {
		t.Errorf("the entry changed\nbefore %s\nafter  %s", before, after)
	}
	return code, body
}

// refused asserts that a member whose list shows the entry is told what the
// change needs, and nothing about the assets behind it.
func (w *reachWorld) refused(t *testing.T, u policyUser, c reachCall, table, id string) {
	t.Helper()
	code, body := w.unchanged(t, u, c, table, id)
	want := http.StatusForbidden
	if strings.HasPrefix(c.name, "bulk") {
		want = http.StatusOK // the answer is per entry
	}
	if code != want || !strings.Contains(body, needsFullAccess) {
		t.Errorf("answer %d %s, want %d with %q", code, body, want, needsFullAccess)
	}
	for _, name := range []string{"hidden.reach.example", "named.reach.example"} {
		if strings.Contains(body, name) {
			t.Errorf("the answer names an asset: %s", body)
		}
	}
}

// unknown asserts that for u the entry is one that does not exist.
func (w *reachWorld) unknown(t *testing.T, u policyUser, c reachCall, table, id string) {
	t.Helper()
	code, body := w.unchanged(t, u, c, table, id)
	wantCode, wantBody := w.send(u, c, uuid.NewString())
	if code != wantCode || body != wantBody {
		t.Errorf("answer %d %s, want the one for an unknown id: %d %s", code, body, wantCode, wantBody)
	}
}

// A scope entry is changed only by someone who sees everything it reaches.
func TestScopeEntryChange_NeedsItsWholeReach_DB(t *testing.T) {
	w := newReachWorld(t)
	entries := []struct{ name, typ, pattern string }{
		{"an asset they do not see", "domain", "hidden.reach.example"},
		{"a pattern", "domain", "*.seen.reach.example"},
		{"a network", "cidr", "203.0.113.20/32"},
		{"a hidden name on an address they see", "ip_address", "203.0.113.20"},
		{"a repository", "repository", "code.example.com/team/app"},
		{"a name no asset has yet", "domain", "absent.reach.example"},
		{"an address no asset has yet", "ip_address", "203.0.113.99"},
	}
	for _, e := range entries {
		for _, c := range exclusionCalls() {
			t.Run("exclusion/"+c.name+"/"+e.name, func(t *testing.T) {
				defer w.clear()
				id := w.exclusion(e.typ, e.pattern, c.status)
				w.refused(t, w.limited, c, "scope_exclusions", id)
				w.unknown(t, w.them, c, "scope_exclusions", id)
			})
		}
		for _, c := range targetCalls() {
			t.Run("target/"+c.name+"/"+e.name, func(t *testing.T) {
				defer w.clear()
				id := w.target(e.typ, e.pattern, c.status)
				w.refused(t, w.limited, c, "scope_targets", id)
				w.unknown(t, w.them, c, "scope_targets", id)
			})
		}
	}
}

// The lists say which entries the caller may change.
func TestScopeEntryChange_ListsSayWhichMayChange_DB(t *testing.T) {
	w := newReachWorld(t)
	ids := map[string]string{}
	for _, p := range []string{"seen.reach.example", "hidden.reach.example", "absent.reach.example", "*.reach.example"} {
		ids[w.exclusion("domain", p, "active")] = p
		ids[w.target("domain", p, "active")] = p
	}
	own := w.target("domain", "*.own.reach.example", "pending")
	w.exec(`UPDATE scope_targets SET created_by = $1 WHERE id = $2`, w.limited.id, own)
	ids[own] = "own"
	access := func(u policyUser) map[string]string {
		out := map[string]string{}
		for _, list := range []string{"targets", "exclusions"} {
			var res struct {
				Data []struct {
					ID     string `json:"id"`
					Access string `json:"change_access"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(w.expect(u, http.MethodGet, "/api/v1/scope/"+list, "", http.StatusOK)), &res); err != nil {
				t.Fatal(err)
			}
			for _, d := range res.Data {
				out[d.ID] = d.Access
			}
		}
		return out
	}
	want := map[string]string{"seen.reach.example": "all", "hidden.reach.example": "none", "absent.reach.example": "none",
		"*.reach.example": "none", "own": "own_pending"}
	limited, full, admin := access(w.limited), access(w.full), access(w.admin)
	for id, p := range ids {
		if limited[id] != want[p] {
			t.Errorf("limited member, %s: %q, want %q", p, limited[id], want[p])
		}
		if full[id] != "all" || admin[id] != "all" {
			t.Errorf("%s: full view %q, administrator %q, want all", p, full[id], admin[id])
		}
	}
}

// A limited member corrects or withdraws a target they requested while it
// waits for approval: no more than that, and nobody else's.
func TestScopeEntryChange_OwnPendingRequest_DB(t *testing.T) {
	w := newReachWorld(t)
	const pattern = "*.request.reach.example"
	mine := func(status string) string {
		id := w.target("domain", pattern, status)
		w.exec(`UPDATE scope_targets SET created_by = $1, approvals_required = 1 WHERE id = $2`, w.limited.id, id)
		return id
	}
	for _, c := range targetCalls() {
		c.status = "pending"
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			switch c.name {
			case "deactivate", "bulk deactivate":
				id := mine("pending")
				code, body := w.unchanged(t, w.limited, c, "scope_targets", id)
				want := http.StatusConflict
				if c.name == "bulk deactivate" {
					want = http.StatusOK // the answer is per entry
				}
				if code != want || !strings.Contains(body, "Delete it to take your request back") {
					t.Fatalf("answer %d %s, want %d that points to delete", code, body, want)
				}
			case "change the reason", "delete", "bulk delete":
				id := mine("pending")
				before := w.row("scope_targets", id)
				if code, body := w.send(w.limited, c, id); code >= 300 || strings.Contains(body, needsFullAccess) {
					t.Fatalf("status %d: %s", code, body)
				}
				if w.row("scope_targets", id) == before {
					t.Fatal("the request did not change")
				}
			case "activate", "bulk activate", "approve", "reject", "replace", "preview a replacement":
				w.refused(t, w.limited, c, "scope_targets", mine("pending"))
			}
		})
		t.Run(c.name+"/another person's request", func(t *testing.T) {
			defer w.clear()
			w.refused(t, w.limited, c, "scope_targets", w.target("domain", pattern, "pending"))
		})
		t.Run(c.name+"/their own once in effect", func(t *testing.T) {
			defer w.clear()
			w.refused(t, w.limited, c, "scope_targets", mine("active"))
		})
	}
	t.Run("taken back, it can be asked for again", func(t *testing.T) {
		defer w.clear()
		w.svc.SetGovernance(&scopeMode{scangov.ModeOff})
		add := `{"target_type":"domain","pattern":"` + pattern + `","reason":"ours"}`
		for range 2 {
			var a targetAnswer
			w.answer(t, w.limited, http.MethodPost, targetsPath, add, &a)
			if a.Status != "pending" {
				t.Fatalf("answer = %+v; want waiting", a)
			}
			w.expect(w.limited, http.MethodPost, targetsPath+"/"+a.ID+"/deactivate", "", http.StatusConflict)
			w.expect(w.limited, http.MethodDelete, targetsPath+"/"+a.ID, "", http.StatusNoContent)
		}
	})
	t.Run("a correction never puts it into effect", func(t *testing.T) {
		defer w.clear()
		w.svc.SetGovernance(&scopeMode{scangov.ModeOff})
		id := mine("pending")
		w.exec(`UPDATE scope_targets SET max_tier = 0 WHERE id = $1`, id)
		if code, body := w.do(w.limited, http.MethodPut, "/api/v1/scope/targets/"+id, `{"max_tier":"t1"}`); code != http.StatusOK {
			t.Fatalf("raise the intensity = %d %s", code, body)
		}
		if n := w.count(`SELECT count(*) FROM scope_targets WHERE id = $1 AND status = 'pending' AND approvals_required = 1`, id); n != 1 {
			t.Fatalf("it no longer waits for its approval: %s", w.row("scope_targets", id))
		}
	})
	// An exclusion they requested they take back while it waits: never one that
	// is or was in effect, never another person's.
	for _, c := range exclusionCalls() {
		c.status = "pending"
		own := func(by policyUser) string {
			id := w.exclusion("domain", pattern, "pending")
			w.exec(`UPDATE scope_exclusions SET created_by = $1 WHERE id = $2`, by.id, id)
			return id
		}
		t.Run("exclusion/"+c.name, func(t *testing.T) {
			defer w.clear()
			id := own(w.limited)
			if got := w.onlyAccess(t, exclusionsPath); got != "own_pending" {
				t.Errorf("change_access %q, want own_pending", got)
			}
			if c.name != "delete" && c.name != "bulk delete" {
				w.refused(t, w.limited, c, "scope_exclusions", id)
				return
			}
			waiting := exclusionsPath + "?status=pending"
			if body := w.expect(w.full, http.MethodGet, waiting, "", http.StatusOK); !strings.Contains(body, id) {
				t.Fatalf("the approver does not see the request: %s", body)
			}
			if code, body := w.send(w.limited, c, id); code >= 300 || w.row("scope_exclusions", id) != "" {
				t.Fatalf("not taken back: %d %s", code, body)
			}
			if body := w.expect(w.full, http.MethodGet, waiting, "", http.StatusOK); strings.Contains(body, id) {
				t.Errorf("the approver still sees it: %s", body)
			}
			if n := w.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'scope_exclusion.deleted'
				AND resource_id = $2 AND actor_id = $3`, w.org, id, w.limited.id); n != 1 {
				t.Errorf("%d audit entries for the withdrawal, want 1", n)
			}
		})
		t.Run("exclusion/"+c.name+"/another person's request", func(t *testing.T) {
			defer w.clear()
			w.refused(t, w.limited, c, "scope_exclusions", own(w.full))
		})
	}
	t.Run("exclusion/once it was in effect", func(t *testing.T) {
		defer w.clear()
		remove := reachCall{name: "delete", method: http.MethodDelete, path: exclusionsPath + "/ID"}
		for _, status := range []string{"active", "inactive", "pending"} {
			id := w.exclusion("domain", pattern, "active")
			w.exec(`UPDATE scope_exclusions SET created_by = $1, status = $3 WHERE id = $2`, w.limited.id, id, status)
			w.refused(t, w.limited, remove, "scope_exclusions", id)
			w.clear()
		}
	})
}

// hiddenPrograms hides the entries of one program from everybody.
type hiddenPrograms struct{ ids []shared.ID }

func (p *hiddenPrograms) HiddenProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return p.ids, nil
}

func (p *hiddenPrograms) UnknownProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return p.ids, nil
}

// An entry the list does not show (a private program's) is not found, for a
// change as for a read.
func TestScopeEntryChange_UnlistedEntryIsNotFound_DB(t *testing.T) {
	w := newReachWorld(t)
	program := w.insert(`INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256)
		VALUES ($1, 'Private', 'https://program.example.com', repeat('0', 64)) RETURNING id`, w.org)
	pid, err := shared.IDFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	w.programs.ids = []shared.ID{pid}
	calls := append(targetCalls(),
		reachCall{"read", http.MethodGet, "/api/v1/scope/targets/ID", "", "active"},
		reachCall{"remind", http.MethodPost, "/api/v1/scope/targets/ID/remind", "", "pending"},
		reachCall{"confirm the intensity", http.MethodPost, "/api/v1/scope/targets/ID/attest", "", "active"},
		reachCall{"approve as the only owner", http.MethodPost, "/api/v1/scope/targets/ID/self-approve",
			`{"reason":"only owner","totp_code":"000000"}`, "pending"})
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			id := w.target("domain", "seen.reach.example", c.status)
			w.exec(`UPDATE scope_targets SET authorization_source = 'program', program_id = $1 WHERE id = $2`, program, id)
			w.unknown(t, w.limited, c, "scope_targets", id)
			w.unknown(t, w.admin, c, "scope_targets", id)
		})
	}
	t.Run("add a wider entry", func(t *testing.T) {
		defer w.clear()
		id := w.target("domain", "seen.reach.example", "active")
		w.exec(`UPDATE scope_targets SET authorization_source = 'program', program_id = $1 WHERE id = $2`, program, id)
		body := w.expect(w.limited, http.MethodPost, "/api/v1/scope/targets",
			`{"target_type":"domain","pattern":"*.reach.example","reason":"ours"}`, http.StatusCreated)
		if strings.Contains(body, "seen.reach.example") {
			t.Errorf("the overlap warning names an entry the list does not show: %s", body)
		}
	})
	// Adding the same entry says that it exists, not which one it is.
	add := `{"target_type":"domain","pattern":"seen.reach.example","reason":"ours"}`
	for _, c := range []reachCall{
		{"add the same", http.MethodPost, "/api/v1/scope/targets", add, ""},
		{"add the same in bulk", http.MethodPost, "/api/v1/scope/targets/bulk", `{"items":[` + add + `]}`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			id := w.target("domain", "seen.reach.example", "active")
			w.exec(`UPDATE scope_targets SET authorization_source = 'program', program_id = $1 WHERE id = $2`, program, id)
			code, body := w.do(w.limited, c.method, c.path, c.body)
			if strings.Contains(body, id) || !strings.Contains(body, "exist") {
				t.Errorf("answer %d %s, want an existing entry without its id", code, body)
			}
		})
	}
}

// Who sees the whole reach changes the entry as before: a member who sees
// everything, an administrator, and a limited member for one asset they see.
func TestScopeEntryChange_AllowedWithinReach_DB(t *testing.T) {
	w := newReachWorld(t)
	users := []struct {
		name    string
		u       policyUser
		pattern string
	}{
		{"full view", w.full, "hidden.reach.example"},
		{"administrator", w.admin, "hidden.reach.example"},
		{"limited, an asset they see", w.limited, "seen.reach.example"},
	}
	run := func(t *testing.T, u policyUser, c reachCall, table, id string) {
		t.Helper()
		before := w.row(table, id)
		if code, body := w.send(u, c, id); code >= 300 {
			t.Fatalf("status %d: %s", code, body)
		}
		if changed := w.row(table, id) != before; changed == strings.HasPrefix(c.name, "preview") {
			t.Fatalf("the entry changed: %v", changed)
		}
	}
	for _, who := range users {
		for _, c := range exclusionCalls() {
			if c.name == "approve" && who.u.id == w.admin.id {
				continue // the administrator is the requester, who may not approve
			}
			t.Run(who.name+"/exclusion/"+c.name, func(t *testing.T) {
				defer w.clear()
				run(t, who.u, c, "scope_exclusions", w.exclusion("domain", who.pattern, c.status))
			})
		}
		for _, c := range targetCalls() {
			if c.name == "turn discovery on" && who.u.id == w.limited.id {
				continue // TestScopeEntryDiscovery_NeedsFullAccess_DB
			}
			t.Run(who.name+"/target/"+c.name, func(t *testing.T) {
				defer w.clear()
				run(t, who.u, c, "scope_targets", w.target("domain", who.pattern, c.status))
			})
		}
	}
}

// Discovery brings in names nobody has seen yet: an entry that discovers
// reaches more than one asset, and a limited member cannot turn it on.
func TestScopeEntryDiscovery_NeedsFullAccess_DB(t *testing.T) {
	w := newReachWorld(t)
	id := w.target("domain", "seen.reach.example", "active")
	before := w.row("scope_targets", id)
	code, body := w.do(w.limited, http.MethodPut, "/api/v1/scope/targets/"+id, `{"discovery":true}`)
	if code != http.StatusForbidden || !strings.Contains(body, "SCOPE_ENTRY_NEEDS_FULL_ACCESS") {
		t.Errorf("discovery on = %d %s, want 403 SCOPE_ENTRY_NEEDS_FULL_ACCESS", code, body)
	}
	if w.row("scope_targets", id) != before {
		t.Error("the entry changed")
	}
	w.exec(`UPDATE scope_targets SET discovery = TRUE WHERE id = $1`, id)
	w.refused(t, w.limited, reachCall{name: "deactivate", method: http.MethodPost, path: "/api/v1/scope/targets/ID/deactivate"}, "scope_targets", id)
}

// An exact entry that matches no asset yet is answered like one that matches
// an asset the member does not see, so the answer tells nothing about assets
// outside their data scope.
func TestScopeEntryChange_NoAssetReadsAsHidden_DB(t *testing.T) {
	w := newReachWorld(t)
	check := func(table string, calls []reachCall, add func(typ, pattern, status string) string) {
		for _, c := range calls {
			t.Run(table+"/"+c.name, func(t *testing.T) {
				defer w.clear()
				hidden, absent := add("domain", "hidden.reach.example", c.status), add("domain", "absent.reach.example", c.status)
				hiddenCode, hiddenBody := w.unchanged(t, w.limited, c, table, hidden)
				absentCode, absentBody := w.unchanged(t, w.limited, c, table, absent)
				if hiddenCode != absentCode || withoutRequestID(hiddenBody) != withoutRequestID(absentBody) {
					t.Errorf("hidden asset: %d %s\nno asset:     %d %s", hiddenCode, hiddenBody, absentCode, absentBody)
				}
			})
		}
	}
	check("scope_exclusions", exclusionCalls(), w.exclusion)
	check("scope_targets", targetCalls(), w.target)
}

// withoutRequestID takes the id of the request out of an error answer.
func withoutRequestID(body string) string {
	head, tail, ok := strings.Cut(body, `"request_id":"`)
	if !ok {
		return body
	}
	_, tail, _ = strings.Cut(tail, `"`)
	return head + tail
}

// Having created an exact entry gives no more access to it: one that matches
// nothing and one that matches an asset its author does not see are refused
// alike, and the list says the same about both.
func TestScopeEntryChange_AuthorOfAnEntryWithoutAsset_DB(t *testing.T) {
	w := newReachWorld(t)
	w.svc.SetGovernance(&scopeMode{scangov.ModeOff})
	own := func(table, pattern, status string) string {
		add := w.target
		if table == "scope_exclusions" {
			add = w.exclusion
		}
		id := add("domain", pattern, status)
		w.exec(`UPDATE `+table+` SET created_by = $1 WHERE id = $2`, w.limited.id, id)
		return id
	}
	for table, list := range map[string][]reachCall{"scope_exclusions": exclusionCalls(), "scope_targets": targetCalls()} {
		for _, c := range list {
			if c.status == "pending" {
				continue // TestScopeEntryChange_OwnPendingRequest_DB
			}
			t.Run(table+"/"+c.name, func(t *testing.T) {
				defer w.clear()
				var answers []string
				for _, pattern := range []string{"hidden.reach.example", "absent.reach.example"} {
					id := own(table, pattern, c.status)
					w.refused(t, w.limited, c, table, id)
					code, body := w.send(w.limited, c, id)
					access := w.accessOf(t, w.limited, table, id)
					if access != "none" {
						t.Errorf("%s: the list says %q, want none", pattern, access)
					}
					answers = append(answers, fmt.Sprint(code, " ", withoutRequestID(body), " ", access))
				}
				if answers[0] != answers[1] {
					t.Errorf("hidden asset: %s\nno asset:     %s", answers[0], answers[1])
				}
			})
		}
	}
}

// accessOf is change_access of one entry in the caller's list.
func (w *reachWorld) accessOf(t *testing.T, u policyUser, table, id string) string {
	t.Helper()
	var res struct {
		Data []struct {
			ID     string `json:"id"`
			Access string `json:"change_access"`
		} `json:"data"`
	}
	path := map[string]string{"scope_targets": "targets", "scope_exclusions": "exclusions"}[table]
	w.answer(t, u, http.MethodGet, "/api/v1/scope/"+path+"?per_page=100", "", &res)
	for _, d := range res.Data {
		if d.ID == id {
			return d.Access
		}
	}
	t.Fatalf("the list does not show %s", id)
	return ""
}
