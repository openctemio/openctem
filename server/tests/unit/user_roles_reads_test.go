package unit

// A role bound to a team counts like one assigned directly, so a decision
// about who holds a role or a permission reads v_user_role_grants (or
// v_user_effective_role), through postgres.effectiveHolderSQL and
// effectiveRoleIDsSQL. Reading user_roles there leaves out everybody who has
// the role through a team.
//
// The files below read user_roles on purpose, about the direct assignments
// themselves. A new read fails this test: use the views, or, when it is about
// direct assignments, raise the number here and say why.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	userRolesReadRe   = regexp.MustCompile(`(?i)\b(from|join)\s+(public\.)?user_roles\b`)
	userRolesDeleteRe = regexp.MustCompile(`(?i)\bdelete\s+from\s+(public\.)?user_roles\b`)
	goLineCommentRe   = regexp.MustCompile(`(?m)(^|\s)//(\s.*)?$`)
)

var directUserRolesReads = map[string]int{
	// The lines of the list of who can use AI are direct assignments beside
	// groups, and the level a person has of their own; whether somebody can use AI
	// reads the view.
	"internal/infra/postgres/ai_access_repository.go": 3,
	// Repairs the direct owner role; logs members without a direct role.
	"internal/infra/controller/role_sync.go": 2,
	// Counts the owners once instead of looking up the role of each member. The
	// owner role is only ever assigned directly: no team can carry it.
	"internal/infra/postgres/connection_usage_repository.go": 1,
	// The owner role is only ever assigned directly.
	"internal/infra/postgres/ownership_transfer_repository.go": 2,
	// Lists, counts and edits the direct assignments (the Roles API).
	"internal/infra/postgres/role_repository.go": 6,
	// Shows roles and teams apart; the ceiling check reads bindings too.
	"internal/infra/postgres/service_account_repository.go": 2,
}

func userRolesReads(src string) int {
	src = goLineCommentRe.ReplaceAllString(src, "")
	return len(userRolesReadRe.FindAllString(src, -1)) - len(userRolesDeleteRe.FindAllString(src, -1))
}

func TestUserRolesReads_Counted(t *testing.T) {
	for src, want := range map[string]int{
		"SELECT 1 FROM user_roles ur":                         1,
		"SELECT 1 FROM roles r\n\tJOIN user_roles ur ON true": 1,
		"SELECT 1 FROM\n\t\tpublic.user_roles":                1,
		"DELETE FROM user_roles WHERE role_id = $1":           0,
		"// read from user_roles":                             0,
		"role Role // read from user_roles":                   0,
		"SELECT 1 FROM v_user_role_grants g":                  0,
	} {
		if got := userRolesReads(src); got != want {
			t.Errorf("%q: %d reads, want %d", src, got, want)
		}
	}
}

func TestUserRolesReadOnlyForDirectAssignments(t *testing.T) {
	const root = "../.."
	found := map[string]int{}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if n := userRolesReads(string(b)); n > 0 {
				rel, _ := filepath.Rel(root, path)
				found[filepath.ToSlash(rel)] = n
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for f, n := range found {
		if want := directUserRolesReads[f]; n > want {
			t.Errorf("%s reads user_roles %d times, %d allowed: a role held through a team is left out; read v_user_role_grants (postgres.effectiveHolderSQL)", f, n, want)
		}
	}
	for f, want := range directUserRolesReads {
		if found[f] < want {
			t.Errorf("%s reads user_roles %d times, %d listed: lower the number in directUserRolesReads", f, found[f], want)
		}
	}
}
