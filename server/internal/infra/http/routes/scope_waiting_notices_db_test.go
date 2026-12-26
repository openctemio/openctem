package routes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
)

// approver adds a member who may approve and whose data scope is limited.
func (w *reachWorld) approver() policyUser {
	w.t.Helper()
	u := w.member(w.org, "member")
	w.grantCustomRole(&u, w.org, permission.ScopeRead.String(), permission.ScopeApprove.String(), permission.ScopeExclusionsApprove.String())
	return u
}

func (w *reachWorld) logNotices() *settleLog {
	log := &settleLog{}
	w.svc.SetEntryPolicy(nil, postgres.NewMemberLifecycleRepository(&postgres.DB{DB: w.db}), log)
	return log
}

// told counts the notices of each person.
func (l *settleLog) told() map[string]int {
	out := map[string]int{}
	for _, n := range l.notices {
		out[n.AudienceID.String()]++
	}
	return out
}

func listOf(kind string, n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf(`{%q:"domain","pattern":"n%d.absent.example"}`, kind, i)
	}
	return `{"items":[` + strings.Join(items, ",") + `]`
}

// A list that is added at once reads who sees what once for each person and
// tells each person once, however many of its entries wait.
func TestScopeBulkAdd_ReadsAndNotices_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	w.approver() // may approve, but sees nothing: never told
	add := func(n int) (people, matches int, log *settleLog) {
		defer w.clear()
		log = w.logNotices()
		c := w.countReads()
		var got struct {
			Results []struct {
				Status string `json:"status"`
			} `json:"results"`
		}
		w.answer(t, w.limited, http.MethodPost, targetsPath+"/bulk", listOf("target_type", n)+`,"reason":"ours"}`, &got)
		if len(got.Results) != n {
			t.Fatalf("%d results, want %d", len(got.Results), n)
		}
		for _, r := range got.Results {
			if r.Status != "pending" {
				t.Fatalf("results = %+v; want all waiting", got.Results)
			}
		}
		return c.people, c.matches, log
	}
	p5, m5, _ := add(5)
	p50, m50, log := add(50)
	t.Logf("5 entries: %d people, %d match reads; 50 entries: %d and %d", p5, m5, p50, m50)
	if p5 == 0 || p5 != p50 {
		t.Errorf("the data scopes read grow with the entries: %d and %d", p5, p50)
	}
	if m50-m5 > 2*(50-5) { // each entry is checked once as it is added: what they see, and all of it
		t.Errorf("%d match reads for 5 entries, %d for 50", m5, m50)
	}
	told := log.told()
	if len(told) != 2 || told[w.admin.id] != 1 || told[w.full.id] != 1 {
		t.Fatalf("notices per person = %v; want one each for the administrator and the approver with full access", told)
	}
	for _, n := range log.notices {
		if n.Message == nil || n.Message.Code != "scope.bulk_awaiting_approval" || !strings.HasPrefix(n.Title, "50 scope entries") {
			t.Errorf("notice = %+v", n)
		}
	}
}

// Whoever can approve is told also when the caller leaves right after the
// entries were added. The notice gives a reason only when all share it.
func TestScopeWaitingNotices_OutliveTheRequest_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	fresh := true
	w.svc.SetStepUpGate(teamStepUpGate{fresh: &fresh})
	for _, c := range []struct {
		name, first, second, code string
	}{
		{"one reason", "ours", "ours", "scope.bulk_awaiting_approval"},
		{"several reasons", "ours", "bought", "scope.bulk_awaiting_approval_no_reason"},
		{"no reason", "", "", "scope.bulk_awaiting_approval_no_reason"},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			log := w.logNotices()
			ctx, leave := context.WithCancel(context.WithValue(context.Background(), middleware.UserIDKey, w.limited.id))
			defer leave()
			gather, send := w.svc.GatherWaitingNotices(ctx)
			for i, reason := range []string{c.first, c.second} {
				got, err := w.svc.CreateTarget(gather, scopeapp.CreateTargetInput{TenantID: w.org, TargetType: "domain",
					Pattern: fmt.Sprintf("n%d.absent.example", i), Reason: reason, CreatedBy: w.limited.id,
					Actor: scopeapp.Actor{UserID: w.limited.id}})
				if err != nil {
					t.Fatal(err)
				}
				if !got.IsPending() {
					t.Fatalf("%s is %s, want waiting", got.Pattern(), got.Status())
				}
			}
			leave()
			send()
			if told := log.told(); len(told) != 2 || told[w.admin.id] != 1 || told[w.full.id] != 1 {
				t.Fatalf("notices per person = %v; want one each for the administrator and the approver with full access", told)
			}
			for _, n := range log.notices {
				says := strings.Contains(n.Body, "Reason")
				if n.Message == nil || n.Message.Code != c.code || says != (c.code == "scope.bulk_awaiting_approval") {
					t.Errorf("notice = %q %+v", n.Body, n.Message)
				}
			}
		})
	}
}

// The match reads of a list of waiting entries do not grow with the people
// who may approve them.
func TestScopeApprovalStatus_ReadsPerApprover_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	mode.mode = scangov.ModeStrict
	for i := range 5 {
		w.request(w.full, fmt.Sprintf("n%d.absent.example", i)) // whoever sees the asset may approve it
		w.request(w.limited, fmt.Sprintf("m%d.absent.example", i))
	}
	read := func() (people, matches int) {
		c := w.countReads()
		w.expect(w.admin, http.MethodGet, targetsPath+"?per_page=100", "", http.StatusOK)
		return c.people, c.matches
	}
	p1, m1 := read()
	const more = 20
	for range more {
		w.approver()
	}
	p20, m20 := read()
	t.Logf("%d people, %d match reads; with %d more approvers %d and %d", p1, m1, more, p20, m20)
	if p20 != p1+more {
		t.Errorf("%d people read, want each approver once (%d)", p20, p1+more)
	}
	if m20 > m1+more { // what each of them sees; the whole organization is read once
		t.Errorf("%d match reads, want at most %d", m20, m1+more)
	}
}

// A closing exclusion that waits is told to the administrators and to whoever
// can approve it, once for a list; not to its requester, nor to an approver
// who does not see all assets.
func TestScopeExclusionWaits_IsTold_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	w.approver()
	for _, c := range []struct {
		name, path, body, code string
		n                      int
	}{
		{"one", exclusionsPath, `{"exclusion_type":"domain","pattern":"n0.absent.example","kind":"not_ours","reason":"sold"}`, "scope.exclusion_awaiting_approval", 1},
		{"list", exclusionsPath + "/bulk", listOf("exclusion_type", 5) + `,"kind":"not_ours","reason":"sold"}`, "scope.bulk_exclusions_awaiting_approval", 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer w.clear()
			log := w.logNotices()
			var out any
			w.answer(t, w.limited, http.MethodPost, c.path, c.body, &out)
			if n := w.count(`SELECT count(*) FROM scope_exclusions WHERE tenant_id = $1 AND status = 'pending'`, w.org); n != c.n {
				t.Fatalf("%d wait, want %d", n, c.n)
			}
			told := log.told()
			if len(told) != 2 || told[w.admin.id] != 1 || told[w.full.id] != 1 {
				t.Fatalf("notices per person = %v", told)
			}
			for _, n := range log.notices {
				if n.Message == nil || n.Message.Code != c.code || !strings.Contains(n.Body, "n0.absent.example") {
					t.Errorf("notice = %+v", n)
				}
			}
		})
	}
	t.Run("in effect at once", func(t *testing.T) {
		defer w.clear()
		log := w.logNotices()
		var out any
		w.answer(t, w.limited, http.MethodPost, exclusionsPath, `{"exclusion_type":"domain","pattern":"seen.reach.example","kind":"not_ours","reason":"sold"}`, &out)
		if len(log.notices) != 0 {
			t.Fatalf("notices = %+v; nothing waits", log.notices)
		}
	})
}
