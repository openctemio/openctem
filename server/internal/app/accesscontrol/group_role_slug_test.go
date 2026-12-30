package accesscontrol

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestManagedRoleSlugFitsItsColumn(t *testing.T) {
	const column = 50 // roles.slug
	ids := []string{allAssetsTemplateID}
	for _, tpl := range permission.RoleTemplates() {
		ids = append(ids, tpl.ID)
	}
	for _, id := range ids {
		if slug := managedRoleSlug(shared.NewID(), id); len(slug) > column {
			t.Errorf("%s is %d characters", slug, len(slug))
		}
	}
}
