package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/bountyprogram"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const programsPath = "/api/v1/programs"

// programWorld is reachWorld with the program routes; both members may import.
func newProgramWorld(t *testing.T) *reachWorld {
	t.Helper()
	var svc *bountyprogram.Service
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		scopes := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
		}, logger.NewNop())
		svc = bountyprogram.NewService(postgres.NewBountyProgramRepository(db), scopes, logger.NewNop())
		svc.SetOwnerCheck(middleware.IsOwner)
		hs.BountyProgram = handler.NewBountyProgramHandler(svc, nil, logger.NewNop())
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	w, _ := newApprovalWorld(t)
	svc.SetAssetAccess(w.svc)
	for _, u := range []*policyUser{&w.limited, &w.full} {
		w.grantCustomRole(u, w.org, permission.ProgramsRead.String(), permission.ProgramsWrite.String(),
			permission.ScopeRead.String(), permission.ScopeWrite.String(), permission.ScopeApprove.String())
	}
	return w
}

type programEntry struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern"`
	Status   string `json:"status"`
	Required int    `json:"approvals_required"`
	Waits    bool   `json:"needs_full_access"`
}

func programBody(name, scope, terms string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "scope_text": scope, "visibility": "public", "accept_terms_sha256": terms})
	return string(b)
}

// importProgram accepts what the preview shows, and returns the program and
// which entries the preview said wait.
func (w *reachWorld) importProgram(t *testing.T, u policyUser, method, path, name, scope string) (string, []string) {
	t.Helper()
	var pv struct {
		Terms   string         `json:"terms_sha256"`
		Entries []programEntry `json:"entries"`
	}
	w.answer(t, u, http.MethodPost, programsPath+"/preview", programBody(name, scope, ""), &pv)
	var got struct {
		Program struct {
			ID string `json:"id"`
		} `json:"program"`
	}
	w.answer(t, u, method, path, programBody(name, scope, pv.Terms), &got)
	var waits []string
	for _, e := range pv.Entries {
		if e.Waits {
			waits = append(waits, e.Pattern)
		}
	}
	slices.Sort(waits)
	return got.Program.ID, waits
}

func (w *reachWorld) programStatus(id string) map[string]string {
	w.t.Helper()
	rows, err := w.db.QueryContext(context.Background(), `SELECT pattern, status FROM scope_targets WHERE tenant_id = $1 AND program_id = $2`, w.org, id)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var p, s string
		if err := rows.Scan(&p, &s); err != nil {
			w.t.Fatal(err)
		}
		out[p] = s
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func wantStatus(t *testing.T, when string, got, want map[string]string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s: %v, want %v", when, got, want)
	}
}

// A program entry over the organization's own scope waits for somebody with
// access to all assets when the importer's view is limited. The others of the
// program take effect on the attestation.
func TestProgramOwnScope_DB(t *testing.T) {
	const overlapping = "*.own.example.com\npay.shop.example.com\nstopped.example.com\n*.verified.example.net\n"
	seed := func(w *reachWorld) {
		w.target("domain", "api.own.example.com", "active")
		w.target("domain", "*.shop.example.com", "pending")
		w.exclusion("domain", "*.stopped.example.com", "active")
		w.exec(`INSERT INTO verified_domains (id, tenant_id, domain, verification_token, status) VALUES ($1, $2, 'verified.example.net', 'x', 'verified')`,
			uuid.NewString(), w.org)
		// Not own scope in effect: switched off, and another organization's.
		w.target("domain", "*.off.example.com", "inactive")
	}
	all := []string{"*.own.example.com", "*.verified.example.net", "pay.shop.example.com", "stopped.example.com"}
	const free = "www.outside.example.org\nwww.off.example.com\n"
	waiting := map[string]string{"*.own.example.com": "pending", "pay.shop.example.com": "pending", "stopped.example.com": "pending",
		"*.verified.example.net": "pending", "www.outside.example.org": "active", "www.off.example.com": "active"}

	t.Run("import, approve, pause, resume", func(t *testing.T) {
		w := newProgramWorld(t)
		seed(w)
		id, said := w.importProgram(t, w.limited, http.MethodPost, programsPath, "p1", overlapping+free)
		if !slices.Equal(said, all) {
			t.Fatalf("preview says %v wait, want %v", said, all)
		}
		wantStatus(t, "imported", w.programStatus(id), waiting)

		entry := w.insert(`SELECT id FROM scope_targets WHERE program_id = $1 AND pattern = '*.own.example.com'`, id)
		if code, body := w.do(w.limited, http.MethodPost, targetsPath+"/"+entry+"/approve", ""); code != http.StatusForbidden {
			t.Fatalf("the importer approves: %d %s", code, body)
		}
		if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, "after the settle run", w.programStatus(id), waiting)
		w.expect(w.full, http.MethodPost, targetsPath+"/"+entry+"/approve", "", http.StatusOK)
		approved := map[string]string{}
		for p, s := range waiting {
			approved[p] = s
		}
		approved["*.own.example.com"] = "active"
		wantStatus(t, "approved", w.programStatus(id), approved)

		// A paused program has nothing left to approve.
		w.expect(w.limited, http.MethodPost, programsPath+"/"+id+"/suspend", "", http.StatusOK)
		off := map[string]string{}
		for p := range waiting {
			off[p] = "inactive"
		}
		wantStatus(t, "paused", w.programStatus(id), off)
		terms := w.insert(`SELECT terms_sha256 FROM bounty_programs WHERE id = $1`, id)
		resume := fmt.Sprintf(`{"accept_terms_sha256":%q}`, terms)
		w.expect(w.limited, http.MethodPost, programsPath+"/"+id+"/reactivate", resume, http.StatusOK)
		wantStatus(t, "resumed", w.programStatus(id), waiting)
		if n := w.count(`SELECT count(*) FROM scope_target_approvals WHERE target_id = $1`, entry); n != 0 {
			t.Fatalf("%d approvals of the earlier request are left", n)
		}
		w.expect(w.full, http.MethodPost, targetsPath+"/"+entry+"/approve", "", http.StatusOK)
	})

	t.Run("exact entry the importer sees", func(t *testing.T) {
		w := newProgramWorld(t)
		w.target("domain", "*.reach.example", "active")
		id, _ := w.importProgram(t, w.limited, http.MethodPost, programsPath, "p2", "seen.reach.example\n")
		entry := w.insert(`SELECT id FROM scope_targets WHERE program_id = $1`, id)
		// Another limited approver who sees the asset does not decide it.
		if code, body := w.do(w.limited, http.MethodPost, targetsPath+"/"+entry+"/approve", ""); code != http.StatusForbidden || !strings.Contains(body, needsFullAccess) {
			t.Fatalf("approve = %d %s", code, body)
		}
	})

	t.Run("re-import", func(t *testing.T) {
		w := newProgramWorld(t)
		seed(w)
		id, said := w.importProgram(t, w.limited, http.MethodPost, programsPath, "p3", free)
		if len(said) != 0 {
			t.Fatalf("preview says %v wait", said)
		}
		_, said = w.importProgram(t, w.limited, http.MethodPut, programsPath+"/"+id+"/scope", "p3", overlapping+free)
		if len(said) == 0 {
			t.Fatal("the preview of the re-import says nothing waits")
		}
		wantStatus(t, "re-imported", w.programStatus(id), waiting)
	})

	t.Run("pending terms", func(t *testing.T) {
		w := newProgramWorld(t)
		seed(w)
		id, _ := w.importProgram(t, w.limited, http.MethodPost, programsPath, "p4", free)
		// A sync of the program's source found the wider scope.
		other, _ := w.importProgram(t, w.full, http.MethodPost, programsPath, "p4 source", overlapping)
		w.exec(`UPDATE bounty_programs p SET pending_scope_items = s.scope_items, pending_terms_sha256 = repeat('0', 64)
			FROM bounty_programs s WHERE p.id = $1 AND s.id = $2`, id, other)
		w.exec(`DELETE FROM scope_targets WHERE program_id = $1`, other)
		var pv struct {
			Terms string `json:"terms_sha256"`
		}
		w.answer(t, w.limited, http.MethodGet, programsPath+"/"+id+"/pending", "", &pv)
		w.exec(`UPDATE bounty_programs SET pending_terms_sha256 = $2 WHERE id = $1`, id, pv.Terms)
		w.expect(w.limited, http.MethodPost, programsPath+"/"+id+"/pending/apply",
			fmt.Sprintf(`{"accept_terms_sha256":%q}`, pv.Terms), http.StatusOK)
		wantStatus(t, "applied", w.programStatus(id), map[string]string{"*.own.example.com": "pending",
			"pay.shop.example.com": "pending", "stopped.example.com": "pending", "*.verified.example.net": "pending"})
	})

	t.Run("full access", func(t *testing.T) {
		w := newProgramWorld(t)
		seed(w)
		id, said := w.importProgram(t, w.full, http.MethodPost, programsPath, "p5", overlapping)
		if len(said) != 0 {
			t.Fatalf("preview says %v wait", said)
		}
		for p, s := range w.programStatus(id) {
			if s != "active" {
				t.Errorf("%s is %s", p, s)
			}
		}
	})

	t.Run("another organization's scope", func(t *testing.T) {
		w := newProgramWorld(t)
		theirs := w.tenant()
		w.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status) VALUES ($1, 'domain', '*.outside.example.org', 'active')`, theirs)
		id, said := w.importProgram(t, w.limited, http.MethodPost, programsPath, "p6", "www.outside.example.org\n")
		if len(said) != 0 || w.programStatus(id)["www.outside.example.org"] != "active" {
			t.Fatalf("waits for another organization's scope: %v %v", said, w.programStatus(id))
		}
	})
}
