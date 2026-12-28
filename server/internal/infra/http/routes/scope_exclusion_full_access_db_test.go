package routes

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

type exclusionAnswer struct {
	ID              string `json:"id"`
	Status          string `json:"status"`
	InEffect        bool   `json:"in_effect"`
	NeedsFullAccess bool   `json:"needs_full_access"`
}

// A permanent exclusion that closes findings waits alike for an asset the
// member does not see and for no asset; one they see takes effect as before.
func TestScopeExclusionFullAccessApproval_DB(t *testing.T) {
	w, _ := newApprovalWorld(t)
	for _, kind := range []string{"not_ours", "retired"} {
		for _, c := range []struct {
			name, typ, pattern string
			waits              bool
		}{
			{"an asset they see", "domain", "seen.reach.example", false},
			{"a hidden asset", "domain", "hidden.reach.example", true},
			{"no asset", "domain", "absent.reach.example", true},
			{"an address, a name on it is hidden", "ip_address", "203.0.113.20", true},
			{"an address without an asset", "ip_address", "203.0.113.21", true},
		} {
			item := fmt.Sprintf(`"exclusion_type":%q,"pattern":%q`, c.typ, c.pattern)
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				defer w.clear()
				var a exclusionAnswer
				w.answer(t, w.limited, http.MethodPost, exclusionsPath, fmt.Sprintf(`{%s,"kind":%q,"reason":"sold"}`, item, kind), &a)
				if a.NeedsFullAccess != c.waits || a.InEffect == c.waits || (a.Status == "pending") != c.waits {
					t.Fatalf("answer = %+v; waits = %v", a, c.waits)
				}
				if !c.waits {
					return
				}
				w.requireOwnActivationRefused(t, a.ID)
				if _, err := w.svc.ActivateLeftoverPending(context.Background()); err != nil {
					t.Fatal(err)
				}
				if got := w.insert(`SELECT status FROM scope_exclusions WHERE id = $1`, a.ID); got != "pending" {
					t.Fatalf("after the settle run it is %s", got)
				}
				var approved exclusionAnswer
				w.answer(t, w.full, http.MethodPost, exclusionsPath+"/"+a.ID+"/approve", "", &approved)
				if !approved.InEffect || approved.NeedsFullAccess {
					t.Fatalf("after the approval: %+v", approved)
				}
			})
			t.Run(kind+"/"+c.name+"/list", func(t *testing.T) {
				defer w.clear()
				var got struct {
					Results []struct {
						Status          string `json:"status"`
						NeedsFullAccess bool   `json:"needs_full_access"`
					} `json:"results"`
				}
				w.answer(t, w.limited, http.MethodPost, exclusionsPath+"/bulk", fmt.Sprintf(`{"items":[{%s}],"kind":%q}`, item, kind), &got)
				if len(got.Results) != 1 || got.Results[0].NeedsFullAccess != c.waits || (got.Results[0].Status == "pending") != c.waits {
					t.Fatalf("results = %+v; waits = %v", got.Results, c.waits)
				}
			})
			t.Run(kind+"/"+c.name+"/preview", func(t *testing.T) {
				var got struct {
					Items []struct {
						Waits bool `json:"closing_waits"`
					} `json:"items"`
				}
				w.answer(t, w.limited, http.MethodPost, exclusionsPath+"/bulk/preview", fmt.Sprintf(`{"items":[{%s}]}`, item), &got)
				if len(got.Items) != 1 || got.Items[0].Waits != c.waits {
					t.Fatalf("preview = %+v; waits = %v", got.Items, c.waits)
				}
			})
		}
	}
	t.Run("full access", func(t *testing.T) {
		defer w.clear()
		var a exclusionAnswer
		w.answer(t, w.full, http.MethodPost, exclusionsPath, `{"exclusion_type":"domain","pattern":"hidden.reach.example","kind":"retired","reason":"gone"}`, &a)
		if !a.InEffect {
			t.Fatalf("answer = %+v; want in effect at once", a)
		}
	})
	t.Run("one that only stops scans", func(t *testing.T) {
		defer w.clear()
		var a exclusionAnswer
		w.answer(t, w.limited, http.MethodPost, exclusionsPath, `{"exclusion_type":"domain","pattern":"hidden.reach.example","reason":"fragile"}`, &a)
		if !a.InEffect || a.NeedsFullAccess {
			t.Fatalf("answer = %+v; want in effect at once", a)
		}
	})
	t.Run("turned into a closing one", func(t *testing.T) {
		defer w.clear()
		w.exclusionOf(t, "absent.reach.example", func(id string) (int, string) {
			return w.do(w.limited, http.MethodPut, exclusionsPath+"/"+id, `{"kind":"not_ours"}`)
		})
	})
}

func (w *reachWorld) requireOwnActivationRefused(t *testing.T, id string) {
	t.Helper()
	code, body := w.do(w.limited, http.MethodPost, exclusionsPath+"/"+id+"/activate", "")
	if code != http.StatusForbidden || !strings.Contains(body, needsFullAccess) {
		t.Fatalf("its author activates it: %d %s", code, body)
	}
}

// exclusionOf runs change on an exclusion in effect that the limited member
// created, and asserts that it is refused.
func (w *reachWorld) exclusionOf(t *testing.T, pattern string, change func(id string) (int, string)) {
	t.Helper()
	id := w.exclusion("domain", pattern, "active")
	w.exec(`UPDATE scope_exclusions SET created_by = $1 WHERE id = $2`, w.limited.id, id)
	before := w.row("scope_exclusions", id)
	if code, body := change(id); code != http.StatusForbidden || !strings.Contains(body, needsFullAccess) {
		t.Fatalf("change = %d %s", code, body)
	}
	if w.row("scope_exclusions", id) != before {
		t.Fatal("the exclusion changed")
	}
}
