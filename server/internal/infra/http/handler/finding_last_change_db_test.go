package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type lastChangeRow struct {
	ID         string `json:"id"`
	LastChange *struct {
		What string `json:"what"`
		From string `json:"from"`
		To   string `json:"to"`
		By   struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"by"`
	} `json:"last_change"`
}

// The list and the finding say what changed last, only for the findings the
// caller reads, and from/to hold a status or a severity and nothing else.
func TestFindingLastChange_ListAndRead_DB(t *testing.T) {
	fx := newAssistantParityFixture(t)
	add := func(tenant, id, what, changes, at string) {
		t.Helper()
		if _, err := fx.raw.ExecContext(context.Background(), `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_type, changes, source, created_at)
			VALUES ($1, $2, $3, $4, 'system', $5::jsonb, 'auto', $6)`, shared.NewID().String(), tenant, id, what, changes, at); err != nil {
			t.Fatal(err)
		}
	}
	for tenant, id := range map[string]string{fx.tenant: fx.inScope, fx.other: fx.foreign} {
		add(tenant, id, "status_changed", `{"old_status":"new","new_status":"confirmed"}`, "2026-01-01T10:00:00Z")
	}
	add(fx.tenant, fx.outside, "comment_added", `{}`, "2026-01-01T10:00:00Z")

	ctx := fx.session("member", "findings:read")
	w := fx.restCall(ctx, fx.rest.ListFindings, "/api/v1/findings?per_page=100", nil)
	var list struct {
		Data []lastChangeRow `json:"data"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil {
		t.Fatalf("list = %d %s", w.Code, w.Body.String())
	}
	if len(list.Data) != 1 || list.Data[0].ID != fx.inScope {
		t.Fatalf("a data-scoped member lists %+v, want only the finding in scope", list.Data)
	}
	got := list.Data[0].LastChange
	if got == nil || got.What != "status_changed" || got.From != "new" || got.To != "confirmed" || got.By.Kind != "automatic" {
		t.Fatalf("list last_change = %+v", got)
	}

	read := func() lastChangeRow {
		t.Helper()
		w := fx.restCall(ctx, fx.rest.GetFinding, "/api/v1/findings/"+fx.inScope, map[string]string{"id": fx.inScope})
		var row lastChangeRow
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &row) != nil {
			t.Fatalf("read = %d %s", w.Code, w.Body.String())
		}
		return row
	}
	if got := read().LastChange; got == nil || got.What != "status_changed" {
		t.Fatalf("finding last_change = %+v", got)
	}

	// The two built-in fixer roles read no member list, so the name has to
	// come with the finding; it is never an e-mail address.
	if _, err := fx.raw.ExecContext(context.Background(), `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, changes, source, created_at)
		VALUES ($1, $2, $3, 'severity_changed', $4, 'user', '{"old_severity":"low","new_severity":"high"}'::jsonb, 'ui', '2026-01-01T12:00:00Z')`,
		shared.NewID().String(), fx.tenant, fx.inScope, fx.users["admin"]); err != nil {
		t.Fatal(err)
	}
	for _, role := range []tenant.Role{tenant.RoleFixer, tenant.RoleFixLead} {
		var perms []string
		for _, p := range permission.GetPermissionsForRole(role) {
			if p == permission.MembersRead {
				t.Fatalf("%s reads the member list; this case no longer covers a reader without it", role)
			}
			perms = append(perms, p.String())
		}
		ctx = fx.session("member", perms...)
		got := read().LastChange
		if got == nil || got.By.Kind != "person" || got.By.Name == "" || strings.Contains(got.By.Name, "@") {
			t.Fatalf("%s: last_change = %+v, want the person's name", role, got)
		}
	}
	ctx = fx.session("member", "findings:read")

	add(fx.tenant, fx.inScope, "tracker_status_changed", `{"old_status":"To Do","new_status":"<b>free text</b>"}`, "2026-01-02T10:00:00Z")
	if got := read().LastChange; got == nil || got.What != "tracker_status_changed" || got.From != "" || got.To != "" {
		t.Fatalf("a tracker's own words are returned: %+v", got)
	}

	w = fx.restCall(ctx, fx.rest.GetFinding, "/api/v1/findings/"+fx.outside, map[string]string{"id": fx.outside})
	if w.Code != http.StatusNotFound {
		t.Fatalf("outside the scope = %d %s", w.Code, w.Body.String())
	}
}
