package routes

// Two tabs or two people editing one dashboard (docs/specs/dashboard-two-editors.md):
// a save over a version the caller never saw is refused and stores nothing.

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
)

func TestDashboardTwoEditors_DB(t *testing.T) {
	h := newDashHarness(t)
	me := caller{h.tenant, h.viewer, false, nil}
	manager := caller{h.tenant, h.manager, false, []string{dashManage}}

	note := func(id, text string) map[string]any {
		return map[string]any{"widget_type": "note", "x": 0, "y": 0, "w": 6, "h": 1, "config": map[string]any{
			"v": 2, "id": id, "data": map[string]any{"kind": "note", "text": text},
			"viz": map[string]any{"type": "note", "options": map[string]any{}},
		}}
	}
	body := func(revision any, name string, widgets ...map[string]any) map[string]any {
		b := map[string]any{"name": name, "columns": 4, "layout": widgets}
		if revision != nil {
			b["expected_revision"] = revision
		}
		return b
	}

	for name, tc := range map[string]struct {
		who    caller
		base   string
		others map[string]caller
	}{
		"personal": {me, "/api/v1/me/dashboards", map[string]caller{
			"colleague": {h.tenant, h.plain, false, nil}, "other tenant": {h.other, h.otherManager, true, nil},
		}},
		"organization": {manager, "/api/v1/organization/dashboards", map[string]caller{
			"other tenant": {h.other, h.otherManager, true, nil},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			code, created := h.do(tc.who, http.MethodPost, tc.base, body(nil, "Shared", note("w_a", "one"), note("w_b", "two")))
			if code != http.StatusCreated || created["revision"] == "" || created["revision"] == nil {
				t.Fatalf("create = %d %v", code, created)
			}
			path := tc.base + "/" + created["id"].(string)
			_, opened := h.do(tc.who, http.MethodGet, path, nil)
			seen := opened["revision"]
			if seen != created["revision"] {
				t.Fatalf("revision read %v, created %v", seen, created["revision"])
			}

			// What is not part of the layout never makes a save look out of date.
			for _, call := range []struct {
				method, path string
				body         any
			}{
				{http.MethodPost, "/default", nil},
				{http.MethodPut, "/schedule", map[string]any{"refresh_schedule": "1h"}},
			} {
				if code, out := h.do(tc.who, call.method, path+call.path, call.body); code >= 300 {
					t.Fatalf("%s = %d %v", call.path, code, out)
				}
			}

			// The first tab saves; the second one, opened before, is refused.
			first := body(seen, "Shared", note("w_a", "one"), note("w_b", "two"), note("w_c", "three"))
			code, saved := h.do(tc.who, http.MethodPut, path, first)
			if code != http.StatusOK || saved["revision"] == seen {
				t.Fatalf("first save = %d %v", code, saved)
			}
			second := body(seen, "Shared", note("w_b", "two"))
			code, refused := h.do(tc.who, http.MethodPut, path, second)
			if code != http.StatusConflict || refused["code"] != "DASHBOARD_CHANGED" {
				t.Fatalf("second save = %d %v, want 409 DASHBOARD_CHANGED", code, refused)
			}
			if _, now := h.do(tc.who, http.MethodGet, path, nil); len(now["layout"].([]any)) != 3 || now["revision"] != saved["revision"] {
				t.Fatalf("after the refused save the dashboard is %v", now)
			}

			// The same save sent again (a lost answer) is not a conflict.
			if code, out := h.do(tc.who, http.MethodPut, path, first); code != http.StatusOK {
				t.Fatalf("repeated save = %d %v", code, out)
			}

			// Nor when its widgets hold nested values and numbers, which the
			// database keeps in another form (key order, 1e2, 90.50) than the
			// one sent.
			rich := json.RawMessage(`{"name":"Shared","columns":4,"expected_revision":"` + saved["revision"].(string) + `","layout":[
				{"widget_type":"metric","x":0,"y":0,"w":3,"h":1,"config":{"viz":{"type":"progress","options":{}},"v":2,"id":"w_r",
				 "target":{"value":90.50,"op":">="},"data":{"time":{},"metric":"sla.within","kind":"metric",
				 "filter":{"severity":["high","critical"],"kev":true,"priority_class":["P1","P0"]}}}},
				{"widget_type":"metric","x":0,"y":1,"w":3,"h":1,"config":{"v":2,"id":"w_n","title":"Số đo <1 & \u0111ủ",
				 "target":{"op":"<=","value":1e2},"data":{"kind":"metric","metric":"findings.open","filter":{},"time":{"range":"30d"}},
				 "viz":{"type":"stat","options":{"sparkline":true}}}}]}`)
			code, richSaved := h.do(tc.who, http.MethodPut, path, rich)
			if code != http.StatusOK || richSaved["revision"] == saved["revision"] {
				t.Fatalf("save with nested values = %d %v", code, richSaved)
			}
			if code, out := h.do(tc.who, http.MethodPut, path, rich); code != http.StatusOK || out["revision"] != richSaved["revision"] {
				t.Fatalf("the same save repeated = %d %v", code, out)
			}
			if _, now := h.do(tc.who, http.MethodGet, path, nil); now["revision"] != richSaved["revision"] {
				t.Fatalf("read back %v, saved %v", now["revision"], richSaved["revision"])
			}
			saved = richSaved

			// Nobody else learns from the answer that the dashboard exists.
			for who, c := range tc.others {
				if code, out := h.do(c, http.MethodPut, path, second); code != http.StatusNotFound {
					t.Errorf("%s saves = %d %v, want 404", who, code, out)
				}
			}

			// Two saves at the same moment: one is stored, one is refused.
			var wg sync.WaitGroup
			codes := make([]int, 2)
			for i, text := range []string{"left", "right"} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					codes[i], _ = h.do(tc.who, http.MethodPut, path, body(saved["revision"], "Shared", note("w_a", text)))
				}()
			}
			wg.Wait()
			if codes[0]+codes[1] != http.StatusOK+http.StatusConflict {
				t.Errorf("two saves at once = %v, want one 200 and one 409", codes)
			}

			// A caller that names no revision replaces what is there, as before.
			if code, out := h.do(tc.who, http.MethodPut, path, body(nil, "Shared")); code != http.StatusOK {
				t.Fatalf("save without a revision = %d %v", code, out)
			}
		})
	}
}
