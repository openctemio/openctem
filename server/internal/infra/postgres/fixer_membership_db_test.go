package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// A membership created as Remediator (invitation, SSO just-in-time, a directory
// group) holds exactly the Remediator role from its first moment: never the wider
// reads of viewer, not even for the instant between two writes.
func TestCreateMembership_FixerHoldsOnlyFixer_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewTenantRepository(&DB{DB: db})
	for _, role := range []tenant.Role{tenant.RoleFixer, tenant.RoleFixLead} {
		org, user := shared.NewID(), shared.NewID()
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, org.String(), "fx-"+org.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, $2)`, user.String(), user.String()+"@example.com"); err != nil {
			t.Fatal(err)
		}
		m, err := tenant.NewMembership(user, org, role, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.CreateMembership(ctx, m); err != nil {
			t.Fatalf("create %s: %v", role, err)
		}
		var held, effective string
		if err := db.QueryRowContext(ctx, `
			SELECT (SELECT string_agg(r.slug, $3) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			         WHERE ur.user_id = $1 AND ur.tenant_id = $2),
			       (SELECT role FROM v_user_effective_role WHERE user_id = $1 AND tenant_id = $2)`,
			user.String(), org.String(), ",").Scan(&held, &effective); err != nil {
			t.Fatal(err)
		}
		if held != role.String() || effective != role.String() {
			t.Errorf("%s: holds %q, effective role %q", role, held, effective)
		}
	}
}
