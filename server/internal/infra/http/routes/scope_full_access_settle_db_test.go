package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scopeReads counts the reads that decide who sees what.
type scopeReads struct {
	*datascope.Enforcer
	cov             *postgres.ScopeCoverageRepository
	people, matches int
}

func (c *scopeReads) ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error) {
	c.people++
	return c.Enforcer.ForUser(ctx, tenantID, userID)
}

func (c *scopeReads) ExclusionMatches(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	c.matches++
	return c.cov.ExclusionMatches(ctx, tenantID, ds, items)
}

func (c *scopeReads) ExclusionMatchCounts(ctx context.Context, tenantID shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem, parts scopeapp.MatchParts) ([]scopeapp.ExclusionMatch, error) {
	c.matches++
	return c.cov.ExclusionMatchCounts(ctx, tenantID, ds, items, parts)
}

func (w *reachWorld) countReads() *scopeReads {
	db := &postgres.DB{DB: w.db}
	members := postgres.NewTenantRepository(db)
	scopes := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop())
	scopes.SetAdminLookup(datascope.MembershipAdminLookup(members))
	scopes.SetOwnerLookup(datascope.MembershipOwnerLookup(members))
	c := &scopeReads{Enforcer: scopes, cov: postgres.NewScopeCoverageRepository(db)}
	w.svc.SetCoverage(c.cov, c)
	w.svc.SetExclusionMatches(c)
	return c
}

// request adds a pending target u asked for.
func (w *reachWorld) request(u policyUser, pattern string) string {
	w.t.Helper()
	id := w.target("domain", pattern, "pending")
	w.exec(`UPDATE scope_targets SET created_by = $1, approvals_required = 1 WHERE id = $2`, u.id, id)
	return id
}

// The reads that say who can approve grow with the people who asked, not with
// the targets that wait: on the list and in the settle run. For a bulk add see
// TestScopeBulkAdd_ReadsAndNotices_DB.
func TestScopeTargetFullAccessApproval_ReadsPerRequester_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	fill := func(n int) {
		for i := range n {
			w.request(w.limited, fmt.Sprintf("n%d.absent.example", i))
		}
	}
	for name, run := range map[string]func(t *testing.T){
		"list": func(t *testing.T) {
			w.expect(w.admin, http.MethodGet, targetsPath+"?per_page=100", "", http.StatusOK)
		},
		"settle": func(t *testing.T) {
			if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			reads := func(n int) (people, matches int) {
				defer w.clear()
				fill(n)
				c := w.countReads()
				run(t)
				return c.people, c.matches
			}
			p5, m5 := reads(5)
			p50, m50 := reads(50)
			t.Logf("5 waiting: %d people, %d match reads; 50 waiting: %d and %d", p5, m5, p50, m50)
			if p5 == 0 || p50 != p5 || m50 != m5 {
				t.Fatal("the reads grow with the waiting targets")
			}
		})
	}
	t.Run("settle, 1,000 waiting", func(t *testing.T) {
		defer w.clear()
		w.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, discovery, created_by, approvals_required)
			SELECT $1, 'domain', 'n' || i || '.absent.example', 'pending', 'manual', FALSE, $2, 1 FROM generate_series(1, 1000) i`, w.org, w.limited.id)
		c := w.countReads()
		if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Logf("1,000 waiting: %d people, %d match reads", c.people, c.matches)
		if c.people != 1 || c.matches > 20 { // two for each page of 100
			t.Fatalf("%d people, %d match reads", c.people, c.matches)
		}
		if n := w.count(`SELECT count(*) FROM scope_targets WHERE tenant_id = $1 AND status = 'active'`, w.org); n != 0 {
			t.Fatalf("%d took effect", n)
		}
	})
}

// settleLog keeps what the settle run tells people and the audit log.
type settleLog struct {
	events  []auditapp.AuditEvent
	notices []notificationdom.NotificationParams
}

func (l *settleLog) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	l.events = append(l.events, e)
	return nil
}

func (l *settleLog) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	l.notices = append(l.notices, p)
	return nil
}

// A target takes effect by itself once whoever requested it sees everything
// it reaches. The audit log and the notice give that reason.
func TestScopeTargetFullAccessApproval_SettledWithReason_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	log := &settleLog{}
	w.svc.SetAuditor(log)
	w.svc.SetEntryPolicy(nil, postgres.NewMemberLifecycleRepository(&postgres.DB{DB: w.db}), log)
	id := w.request(w.limited, "hidden.reach.example")
	settle := func(want string) {
		t.Helper()
		if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := w.insert(`SELECT status FROM scope_targets WHERE id = $1`, id); got != want {
			t.Fatalf("target is %s, want %s", got, want)
		}
	}
	settle("pending")
	if len(log.events) != 0 || len(log.notices) != 0 {
		t.Fatalf("a target that still waits was announced: %+v %+v", log.events, log.notices)
	}
	w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT $1, tenant_id, id, 'secondary' FROM assets WHERE tenant_id = $2 AND name = 'hidden.reach.example'`, w.limited.id, w.org)
	settle("active")
	if len(log.events) != 1 || log.events[0].ResourceID != id || log.events[0].Metadata["reason"] != "requester_sees_everything" ||
		!strings.Contains(log.events[0].Message, "has access to everything it reaches") {
		t.Fatalf("audit = %+v", log.events)
	}
	if len(log.notices) == 0 || !strings.Contains(log.notices[0].Body, "whoever requested them has access to everything they reach") {
		t.Fatalf("notices = %+v", log.notices)
	}
}

// A person who is no longer an active member sees nothing: what they
// requested keeps waiting, whatever access they had.
func TestScopeTargetFullAccessApproval_RequesterGone_DB(t *testing.T) {
	for name, gone := range map[string]string{
		"disabled": `UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE user_id = $1 AND tenant_id = $2`,
		"left":     `DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`,
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := newApprovalWorld(t)
			id := w.request(w.full, "*.reach.example")
			w.exec(gone, w.full.id, w.org)
			if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := w.insert(`SELECT status FROM scope_targets WHERE id = $1`, id); got != "pending" {
				t.Fatalf("target is %s, want pending", got)
			}
			w.expect(w.admin, http.MethodPost, targetsPath+"/"+id+"/approve", "", http.StatusOK)
		})
	}
}

// Discovery left off for a limited member is said before saving, in the
// answer and on the entry.
func TestScopeTargetDiscoveryLeftOff_IsSaid_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	type answer struct {
		ID           string `json:"id"`
		Status       string `json:"status"`
		Discovery    bool   `json:"discovery"`
		DiscoveryOff string `json:"discovery_off"`
	}
	const seen = `{"target_type":"domain","pattern":"seen.reach.example"}`
	var preview struct {
		LeftOff bool `json:"discovery_left_off"`
		Waits   bool `json:"needs_full_access"`
	}
	w.answer(t, w.limited, http.MethodPost, targetsPath+"/preview", seen, &preview)
	if !preview.LeftOff || preview.Waits {
		t.Fatalf("preview = %+v; want discovery left off, in effect at once", preview)
	}
	var a answer
	w.answer(t, w.limited, http.MethodPost, targetsPath, seen, &a)
	if a.Discovery || a.DiscoveryOff != "ask_administrator" {
		t.Fatalf("answer = %+v", a)
	}
	var list struct {
		Data []answer `json:"data"`
	}
	for _, c := range []struct {
		u    policyUser
		want string
	}{{w.limited, "ask_administrator"}, {w.full, "can_turn_on"}, {w.admin, "can_turn_on"}} {
		w.answer(t, c.u, http.MethodGet, targetsPath, "", &list)
		if i := slices.IndexFunc(list.Data, func(x answer) bool { return x.ID == a.ID }); i < 0 || list.Data[i].DiscoveryOff != c.want {
			t.Fatalf("list = %+v; want %s", list.Data, c.want)
		}
	}
	w.answer(t, w.admin, http.MethodPut, targetsPath+"/"+a.ID, `{"discovery":true}`, &a)
	a.DiscoveryOff = ""
	w.answer(t, w.limited, http.MethodGet, targetsPath+"/"+a.ID, "", &a)
	if !a.Discovery || a.DiscoveryOff != "" {
		t.Fatalf("turned on by an administrator: %+v", a)
	}
	w.clear()
	var bulk struct {
		Results []struct {
			LeftOff bool `json:"discovery_left_off"`
		} `json:"results"`
	}
	w.answer(t, w.limited, http.MethodPost, targetsPath+"/bulk", `{"items":[`+seen+`]}`, &bulk)
	if len(bulk.Results) != 1 || !bulk.Results[0].LeftOff {
		t.Fatalf("bulk = %+v", bulk)
	}
	w.clear()
	w.answer(t, w.full, http.MethodPost, targetsPath+"/preview", seen, &preview)
	b, _ := json.Marshal(preview)
	w.answer(t, w.full, http.MethodPost, targetsPath, seen, &a)
	if !a.Discovery {
		t.Fatalf("full access keeps discovery: %+v, preview %s", a, b)
	}
}
