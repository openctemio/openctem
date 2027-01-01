package routes

// GET /findings/quick-views on a count that runs out of time: the views and
// their filters are still answered, so a list that needs a view's params can
// be read; the counts are absent, never 0. views= counts the named ones only.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

type qvLooseResponse struct {
	Views []struct {
		Key                 string `json:"key"`
		Count               *int64 `json:"count"`
		Params              string `json:"params"`
		InformationalHidden *int64 `json:"informational_hidden"`
		Capped              bool   `json:"capped"`
		HiddenCapped        bool   `json:"informational_hidden_capped"`
	} `json:"views"`
}

func (h *gsHarness) quickViewsLoose(t *testing.T, c flCaller, path string) (qvLooseResponse, http.Header, []string) {
	t.Helper()
	status, hdr, body := h.listFindingsPath(t, c, path)
	if status != http.StatusOK {
		t.Fatalf("%s GET %s = %d: %.300s", c.name, path, status, body)
	}
	var out qvLooseResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	keys := make([]string, 0, len(out.Views))
	for _, v := range out.Views {
		keys = append(keys, v.Key)
	}
	return out, hdr, keys
}

func TestFindingQuickViews_NamedViewsOnly(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.seedQuickViewFindings(t)
	owner := flCaller{"owner", h.owner, true}

	got, _, keys := h.quickViewsLoose(t, owner, "/api/v1/findings/quick-views?views=my_queue,my_team,nope")
	if !slices.Equal(keys, []string{"my_queue", "my_team"}) {
		t.Fatalf("keys = %v, want my_queue and my_team", keys)
	}
	all, _, _ := h.quickViewsLoose(t, owner, "/api/v1/findings/quick-views")
	for _, v := range got.Views {
		for _, a := range all.Views {
			if a.Key == v.Key && (v.Count == nil || a.Count == nil || *v.Count != *a.Count || v.Params != a.Params) {
				t.Errorf("%s alone = %+v, among all %+v", v.Key, v, a)
			}
		}
	}
}

func TestFindingQuickViews_CountTimeoutKeepsTheViews(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.seedQuickViewFindings(t)
	owner := flCaller{"owner", h.owner, true}
	before, _, wantKeys := h.quickViewsLoose(t, owner, "/api/v1/findings/quick-views")

	// The count waits on this lock until its statement timeout.
	tx, err := h.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE findings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	got, hdr, keys := h.quickViewsLoose(t, owner, "/api/v1/findings/quick-views")
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("keys = %v, want %v", keys, wantKeys)
	}
	for i, v := range got.Views {
		if v.Count != nil || v.InformationalHidden != nil {
			t.Errorf("%s has a count after a timeout: %+v", v.Key, v)
		}
		if v.Params != before.Views[i].Params {
			t.Errorf("%s params = %q, want %q", v.Key, v.Params, before.Views[i].Params)
		}
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store: the next read may have the counts", cc)
	}
}

// A capped count that runs out of time answers like an exact one: the views,
// no figure, nothing cached.
func TestFindingQuickViews_CappedCountTimeoutKeepsTheViews(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.seedQuickViewFindings(t)
	owner := flCaller{"owner", h.owner, true}

	tx, err := h.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE findings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	got, hdr, keys := h.quickViewsLoose(t, owner, "/api/v1/findings/quick-views?count=capped&views=active,waiting_check,waiting_fix,being_retested")
	if !slices.Equal(keys, []string{"active", "waiting_check", "waiting_fix", "being_retested"}) {
		t.Fatalf("keys = %v", keys)
	}
	for _, v := range got.Views {
		if v.Count != nil || v.InformationalHidden != nil || v.Capped || v.HiddenCapped || v.Params == "" {
			t.Errorf("%s after a timeout = %+v, want its params only", v.Key, v)
		}
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}
