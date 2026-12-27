package routes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const exclusionsPath = "/api/v1/scope/exclusions"

// The question about critical findings counts only assets the member sees.
func TestScopeExclusionCriticalCount_WithinDataScope_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	critical := func(asset string) {
		w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT $1::uuid, tenant_id, id, 'manual', 'test', 'finding', 'critical', ($1::uuid)::text, 'new' FROM assets WHERE tenant_id = $2 AND name = $3`,
			uuid.NewString(), w.org, asset)
	}
	critical("hidden.reach.example")
	const code = "EXCLUSION_CLOSES_CRITICAL_FINDINGS"
	add := func(u policyUser, pattern string) (single, bulk string) {
		defer w.clear()
		_, bulk = w.do(u, http.MethodPost, exclusionsPath+"/bulk", fmt.Sprintf(`{"items":[{"exclusion_type":"domain","pattern":%q}],"kind":"retired"}`, pattern))
		w.clear()
		_, single = w.do(u, http.MethodPost, exclusionsPath, fmt.Sprintf(`{"exclusion_type":"domain","pattern":%q,"kind":"retired","reason":"gone"}`, pattern))
		return single, bulk
	}
	for _, pattern := range []string{"hidden.reach.example", "absent.reach.example", "*.reach.example"} {
		if single, bulk := add(w.limited, pattern); strings.Contains(single+bulk, code) {
			t.Errorf("%s: the answer counts findings the member does not see: %s %s", pattern, single, bulk)
		}
	}
	if single, bulk := add(w.full, "hidden.reach.example"); !strings.Contains(single, code) || !strings.Contains(bulk, code) {
		t.Errorf("full access is not asked: %s %s", single, bulk)
	}
	critical("seen.reach.example")
	if single, bulk := add(w.limited, "seen.reach.example"); !strings.Contains(single, code) || !strings.Contains(bulk, code) {
		t.Errorf("a member is not asked about findings they see: %s %s", single, bulk)
	}
}

// Putting an exclusion that closes findings into effect asks about critical
// ones like adding it: a lifted one, a waiting one that needs no approval any
// more, and the approval itself.
func TestScopeExclusionTakesEffect_AsksAboutCritical_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	const code = "EXCLUSION_CLOSES_CRITICAL_FINDINGS"
	critical := func(asset string) {
		w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT $1::uuid, tenant_id, id, 'manual', 'test', 'finding', 'critical', ($1::uuid)::text, 'new' FROM assets WHERE tenant_id = $2 AND name = $3`,
			uuid.NewString(), w.org, asset)
	}
	add := func(u policyUser, kind, pattern string) (id string) {
		t.Helper()
		var x struct {
			ID string `json:"id"`
		}
		w.answer(t, u, http.MethodPost, exclusionsPath, fmt.Sprintf(`{"exclusion_type":"domain","pattern":%q,"kind":%q,"reason":"gone"}`, pattern, kind), &x)
		return exclusionsPath + "/" + x.ID
	}
	// The findings appear after the exclusion was asked for or lifted.
	asks := func(t *testing.T, u policyUser, path string) {
		t.Helper()
		critical("seen.reach.example")
		for _, body := range []string{"", `{}`, `{"confirm_critical":false}`} {
			if status, got := w.do(u, http.MethodPost, path, body); status != http.StatusConflict || !strings.Contains(got, code) || !strings.Contains(got, `"critical_findings":1`) {
				t.Fatalf("body %q: %d %s", body, status, got)
			}
		}
		if status, got := w.do(u, http.MethodPost, path, `{"confirm_critical":`); status != http.StatusBadRequest {
			t.Fatalf("a broken body: %d %s", status, got)
		}
		var x struct {
			Status string `json:"status"`
		}
		w.answer(t, u, http.MethodPost, path, `{"confirm_critical":true}`, &x)
		if x.Status != "active" {
			t.Fatalf("confirmed: %s", x.Status)
		}
	}
	reset := func() {
		w.clear()
		w.exec(`DELETE FROM findings WHERE tenant_id = $1`, w.org)
		mode.mode = scangov.ModeOff
	}
	for _, kind := range []string{"not_ours", "retired"} {
		t.Run("lifted/"+kind, func(t *testing.T) {
			defer reset()
			x := add(w.full, kind, "seen.reach.example")
			w.expect(w.full, http.MethodPost, x+"/deactivate", "", http.StatusOK)
			asks(t, w.full, x+"/activate")
			// Already in effect: nothing new closes, nothing to ask.
			w.expect(w.full, http.MethodPost, x+"/activate", "", http.StatusOK)
		})
	}
	t.Run("lifted/by a member who sees it", func(t *testing.T) {
		defer reset()
		x := add(w.limited, "retired", "seen.reach.example")
		w.expect(w.full, http.MethodPost, x+"/deactivate", "", http.StatusOK)
		asks(t, w.limited, x+"/activate")
	})
	t.Run("the member learns nothing about what they do not see", func(t *testing.T) {
		defer reset()
		x := add(w.full, "retired", "hidden.reach.example")
		w.expect(w.full, http.MethodPost, x+"/deactivate", "", http.StatusOK)
		critical("hidden.reach.example")
		if status, got := w.do(w.limited, http.MethodPost, x+"/activate", ""); status < 400 || strings.Contains(got, code) || strings.Contains(got, "critical_findings") {
			t.Fatalf("%d %s", status, got)
		}
	})
	t.Run("waiting, no approval needed any more", func(t *testing.T) {
		defer reset()
		mode.mode = scangov.ModeStrict
		x := add(w.limited, "retired", "seen.reach.example")
		mode.mode = scangov.ModeOff
		asks(t, w.limited, x+"/activate")
	})
	t.Run("approval", func(t *testing.T) {
		defer reset()
		mode.mode = scangov.ModeStrict
		x := add(w.limited, "not_ours", "seen.reach.example")
		asks(t, w.full, x+"/approve")
	})
	t.Run("do not scan closes nothing", func(t *testing.T) {
		defer reset()
		critical("seen.reach.example")
		x := add(w.full, "do_not_scan", "seen.reach.example")
		w.expect(w.full, http.MethodPost, x+"/deactivate", "", http.StatusOK)
		w.expect(w.full, http.MethodPost, x+"/activate", "", http.StatusOK)
	})
}

// An organization leaves Strict: what waited takes effect, but an exclusion
// that would close critical findings waits for a person, and says so.
func TestScopeExclusionLeavingStrict_CriticalStaysWaiting_DB(t *testing.T) {
	w, mode := newApprovalWorld(t)
	log := &settleLog{}
	w.svc.SetEntryPolicy(nil, postgres.NewMemberLifecycleRepository(&postgres.DB{DB: w.db}), log)
	add := func(pattern string) string {
		t.Helper()
		var x struct {
			ID string `json:"id"`
		}
		w.answer(t, w.full, http.MethodPost, exclusionsPath, fmt.Sprintf(`{"exclusion_type":"domain","pattern":%q,"kind":"not_ours","reason":"gone"}`, pattern), &x)
		return x.ID
	}
	mode.mode = scangov.ModeStrict
	critical, hidden, plain := add("seen.reach.example"), add("hidden.reach.example"), add("absent.example")
	for _, name := range []string{"seen.reach.example", "hidden.reach.example"} {
		w.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT $1::uuid, tenant_id, id, 'manual', 'test', 'finding', 'critical', ($1::uuid)::text, 'new' FROM assets WHERE tenant_id = $2 AND name = $3`,
			uuid.NewString(), w.org, name)
	}
	mode.mode = scangov.ModeOff
	log.notices = nil
	settle := func() {
		t.Helper()
		if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	status := func(want map[string]string) {
		t.Helper()
		for id, s := range want {
			if got := w.insert(`SELECT status FROM scope_exclusions WHERE id = $1`, id); got != s {
				t.Errorf("%s is %s, want %s", w.insert(`SELECT pattern FROM scope_exclusions WHERE id = $1`, id), got, s)
			}
		}
	}

	// The count fails: nothing that closes findings takes effect.
	real := scopeapp.ExclusionMatchCounter(postgres.NewScopeCoverageRepository(&postgres.DB{DB: w.db}))
	w.svc.SetExclusionMatches(failingMatches{real, func(string) bool { return true }})
	settle()
	status(map[string]string{critical: "pending", hidden: "pending", plain: "pending"})
	// One entry cannot be counted: it holds back itself only.
	w.svc.SetExclusionMatches(failingMatches{real, func(p string) bool { return p == "hidden.reach.example" }})
	settle()
	status(map[string]string{critical: "pending", hidden: "pending", plain: "active"})
	w.svc.SetExclusionMatches(real)
	log.notices = nil
	settle()
	settle()
	status(map[string]string{critical: "pending", hidden: "pending", plain: "active"})
	if len(log.notices) != 0 {
		t.Errorf("a run that puts nothing into effect tells nobody: %+v", log.notices)
	}

	// Leaving Strict answers the number and tells each person once.
	n, err := w.svc.LeftStrict(context.Background(), shared.MustIDFromString(w.org))
	if err != nil || n != 2 {
		t.Fatalf("stay waiting: %d %v", n, err)
	}
	told := map[string]int{}
	for _, p := range log.notices {
		who := p.Audience
		if p.AudienceID != nil {
			who = p.AudienceID.String()
		}
		told[who]++
		if p.Message == nil || p.Message.Code != "scope.exclusions_to_confirm" {
			t.Errorf("notice: %+v", p)
		}
		if who == w.limited.id && strings.Contains(p.Body, "hidden") {
			t.Errorf("told about what they do not see: %+v", p)
		}
	}
	if len(told) == 0 {
		t.Error("nobody is told")
	}
	for who, times := range told {
		if times != 1 {
			t.Errorf("%s is told %d times", who, times)
		}
	}

	// The entry says why. Who does not see it all is told what they are told
	// about a name that is no asset.
	list := func(u policyUser) map[string]string {
		t.Helper()
		var out struct {
			Data []struct {
				ID              string `json:"id"`
				NeedsConfirm    bool   `json:"needs_confirm"`
				NeedsFullAccess bool   `json:"needs_full_access"`
			} `json:"data"`
		}
		w.answer(t, u, http.MethodGet, exclusionsPath+"?per_page=100", "", &out)
		got := map[string]string{}
		for _, x := range out.Data {
			got[x.ID] = fmt.Sprintf("confirm=%t full=%t", x.NeedsConfirm, x.NeedsFullAccess)
		}
		return got
	}
	if got := list(w.full); got[critical] != "confirm=true full=false" || got[hidden] != "confirm=true full=false" || got[plain] != "confirm=false full=false" {
		t.Errorf("full access: %v", got)
	}
	if got := list(w.limited); got[critical] != "confirm=true full=false" || got[hidden] != "confirm=false full=true" {
		t.Errorf("limited: %v", got)
	}
	w.expect(w.full, http.MethodPost, exclusionsPath+"/"+critical+"/activate", `{"confirm_critical":true}`, http.StatusOK)
	status(map[string]string{critical: "active", hidden: "pending"})
}

// failingMatches cannot count a list that holds one of the patterns bad names.
type failingMatches struct {
	scopeapp.ExclusionMatchCounter
	bad func(pattern string) bool
}

func (f failingMatches) ExclusionMatches(ctx context.Context, tid shared.ID, ds *shared.DataScope, items []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	for _, it := range items {
		if f.bad(it.Pattern) {
			return nil, context.DeadlineExceeded
		}
	}
	return f.ExclusionMatchCounter.ExclusionMatches(ctx, tid, ds, items)
}
