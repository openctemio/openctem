package integration

import (
	"slices"
	"strings"
	"testing"
)

// Everything in the database that names a key of the two built-in roles whose
// key is changing (docs/specs/role-keys.md). The next release's migration has
// to know each one: add a new object here and to that migration.
var roleKeyObjects = []string{
	"check chk_ai_agents_role", // the job of an AI agent, not a role in the organization
	"check chk_join_requests_role",
	"check chk_saml_default_role",
	"check chk_scim_mapping_role",
	"check chk_tenant_invitations_role",
	"check chk_tenant_members_role",
	"check chk_verified_domains_jit_role",
	"check chk_verified_domains_join_role",
	"view v_user_effective_role",
}

func TestRoleKeys_EveryDatabaseObjectIsKnown(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	const key = `'(fixer|fix_lead|remediator|remediation_lead)'`
	find := func(extra string) (found []string) {
		t.Helper()
		rows, err := db.QueryContext(t.Context(), `WITH def(name, body) AS (
				SELECT 'check ' || conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE contype = 'c'
				UNION ALL SELECT 'view ' || viewname, definition FROM pg_views WHERE schemaname = 'public'
				UNION ALL SELECT 'materialized view ' || matviewname, definition FROM pg_matviews WHERE schemaname = 'public'
				UNION ALL SELECT 'function ' || proname, prosrc FROM pg_proc WHERE pronamespace = 'public'::regnamespace
				UNION ALL SELECT 'index ' || indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'
				UNION ALL SELECT 'policy ' || policyname, coalesce(qual, '') || coalesce(with_check, '') FROM pg_policies
				UNION ALL SELECT 'default ' || adrelid::regclass::text, pg_get_expr(adbin, adrelid) FROM pg_attrdef`+extra+`)
			SELECT DISTINCT name FROM def WHERE body ~ $1 ORDER BY name`, key)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			// Tolerant of either key from the next release on.
			if name != "function sync_tenant_member_to_user_roles" {
				found = append(found, name)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return found
	}
	if got := find(""); !slices.Equal(got, roleKeyObjects) {
		t.Errorf("objects naming a role key:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(roleKeyObjects, "\n"))
	}
	if got := find(` UNION ALL SELECT 'check planted', 'role = ''fixer'''`); !slices.Contains(got, "check planted") {
		t.Error("a planted object is not found")
	}
}
