package routes

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Team ids are time-ordered: teams made within about a minute of each other
// start with the same characters. Each still gets its own managed role.
func TestTeamAccess_TeamsMadeCloseTogetherGetTheirOwnRole(t *testing.T) {
	h := newTeamHarness(t)
	for i, name := range []string{"slug-first", "slug-second"} {
		id := "0199aaaa-0000-7000-8000-" + shared.NewID().String()[24:]
		h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, $3, $3)`, id, h.tenant.String(), name)
		_, err := h.groups.SetTeamAccess(context.Background(), accesscontrol.SetTeamAccessInput{
			GroupID: id, Presets: []string{"security-analyst"}, ScopeMode: accesscontrol.TeamScopeSpecific,
		}, h.actx(h.owner))
		if err != nil {
			t.Fatalf("team %d: %v", i+1, err)
		}
		if n := h.count(`SELECT count(*) FROM group_role_bindings b JOIN roles r ON r.id = b.role_id
			WHERE b.group_id = $1 AND r.managed_group_id = $1`, id); n != 1 {
			t.Errorf("team %d: own managed roles = %d, want 1", i+1, n)
		}
	}
}
