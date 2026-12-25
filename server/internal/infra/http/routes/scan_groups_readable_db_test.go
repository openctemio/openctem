package routes

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// answer is what u gets, with the ids of the request taken out, so two
// answers can be compared.
func (w *scanWorld) answer(u policyUser, method, path, body string, ids ...string) string {
	w.t.Helper()
	code, resp := w.do(u, method, path, body)
	for _, id := range ids {
		resp = strings.ReplaceAll(resp, id, "<id>")
	}
	return http.StatusText(code) + " " + resp
}

func (w *scanWorld) scanGroups(id string) []string {
	w.t.Helper()
	rows, err := w.db.QueryContext(w.t.Context(), `SELECT unnest(asset_group_ids)::text FROM scans WHERE id = $1 ORDER BY 1`, id)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// An asset group the caller cannot read gets the same answer as one that does
// not exist, on create, on change and on each preview. Groups the caller can
// read, and an administrator, work as before.
func TestScanRoutes_UnreadableGroupIsNotFound_DB(t *testing.T) {
	w := newScanWorld(t)
	workflow := uuid.NewString()
	w.exec(`INSERT INTO scan_workflows (id, tenant_id, name, description, is_active) VALUES ($1::uuid, $2, 'wf ' || $1::text, '', true)`, workflow, w.org)
	w.exec(`INSERT INTO scan_workflow_steps (scan_workflow_id, step_key, name, description, step_order, tool) VALUES ($1, 'resolve', 'resolve', '', 0, 'dnsx')`, workflow)
	w.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}',
		'{"mode":"on","rules":[{"id":"6b1f5d1e-6a8e-4f53-9d5a-1f3e1b2c3d4e","name":"Important assets","enabled":true,"conditions":{"min_criticality":"high"},"requirement":{"approvals":1}}]}') WHERE id = $1`, w.org)

	own := w.scan(w.member, "active", scanVisible)
	unknown := uuid.NewString()

	routes := []struct {
		name, method, path string
		body               func(group string) string
		notFound           bool
	}{
		{"create", http.MethodPost, "/api/v1/scans/", func(g string) string {
			return `{"name":"Group ` + uuid.NewString()[:8] + `","asset_group_ids":["` + g + `"],"scan_type":"single","scanner_name":"dnsx","schedule_type":"manual"}`
		}, true},
		{"create, one group", http.MethodPost, "/api/v1/scans/", func(g string) string {
			return `{"name":"Group ` + uuid.NewString()[:8] + `","asset_group_id":"` + g + `","scan_type":"single","scanner_name":"dnsx","schedule_type":"manual"}`
		}, true},
		{"change", http.MethodPut, "/api/v1/scans/" + own, func(g string) string { return `{"asset_group_ids":["` + g + `"]}` }, true},
		{"routing preview", http.MethodPost, "/api/v1/scan-zones/preview", func(g string) string {
			return `{"asset_group_ids":["` + g + `"],"scan_type":"single","scanner_name":"dnsx"}`
		}, true},
		{"workflow preview", http.MethodPost, "/api/v1/scans/workflow-preview", func(g string) string {
			return `{"scan_workflow_id":"` + workflow + `","asset_group_ids":["` + g + `"]}`
		}, true},
		{"approval preview", http.MethodPost, "/api/v1/scans/approval-preview", func(g string) string {
			return `{"asset_group_ids":["` + g + `"],"scan_type":"single","scanner_name":"dnsx","schedule_type":"manual"}`
		}, false},
	}
	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			want := w.answer(w.member, r.method, r.path, r.body(unknown), unknown)
			if r.notFound && !strings.HasPrefix(want, http.StatusText(http.StatusNotFound)) {
				t.Fatalf("unknown group: %s, want not found", want)
			}
			for name, g := range map[string]string{"hidden": w.hiddenGroup, "another organization's": w.foreign} {
				if got := w.answer(w.member, r.method, r.path, r.body(g), g); got != want {
					t.Errorf("%s group: %s\nunknown group: %s", name, got, want)
				}
			}
			// Another organization's group is unknown to an administrator too.
			if got, want := w.answer(w.admin, r.method, r.path, r.body(w.foreign), w.foreign), w.answer(w.admin, r.method, r.path, r.body(unknown), unknown); got != want {
				t.Errorf("administrator, another organization's group: %s\nunknown group: %s", got, want)
			}
			w.send(w.member, r.method, r.path, r.body(w.visibleGroup))
			w.send(w.admin, r.method, r.path, r.body(w.hiddenGroup))
		})
	}

	// A viewer changes nothing, whatever the group.
	w.expect(w.viewer, http.MethodPut, "/api/v1/scans/"+own, `{"asset_group_ids":["`+w.visibleGroup+`"]}`, http.StatusForbidden)

	// The approval preview does read a group the caller may read.
	preview := func(u policyUser, g string) bool {
		return strings.Contains(w.send(u, http.MethodPost, "/api/v1/scans/approval-preview",
			`{"asset_group_ids":["`+g+`"],"scan_type":"single","scanner_name":"dnsx","schedule_type":"manual"}`), `"required":true`)
	}
	if !preview(w.member, w.visibleGroup) || !preview(w.admin, w.hiddenGroup) || preview(w.member, w.hiddenGroup) {
		t.Fatal("the approval preview must count readable groups only")
	}
}

// Groups an administrator put on a member's scan stay when the member saves
// the scan again; a new unreadable one is refused and changes nothing.
func TestScanRoutes_ChangeKeepsStoredGroups_DB(t *testing.T) {
	w := newScanWorld(t)
	id := w.scan(w.member, "active", scanVisible)
	path := "/api/v1/scans/" + id
	w.expect(w.admin, http.MethodPut, path, `{"asset_group_ids":["`+w.hiddenGroup+`"]}`, http.StatusOK)

	w.expect(w.member, http.MethodPut, path, `{"asset_group_ids":["`+w.hiddenGroup+`","`+w.visibleGroup+`"]}`, http.StatusOK)
	want := []string{w.hiddenGroup, w.visibleGroup}
	slices.Sort(want)
	if got := w.scanGroups(id); !slices.Equal(got, want) {
		t.Fatalf("groups %v, want %v", got, want)
	}

	second := w.group(w.org, "World hidden 2", w.hidden)
	w.expect(w.member, http.MethodPut, path, `{"asset_group_ids":["`+second+`"]}`, http.StatusNotFound)
	if got := w.scanGroups(id); !slices.Equal(got, want) {
		t.Fatalf("a refused change left groups %v, want %v", got, want)
	}
}
