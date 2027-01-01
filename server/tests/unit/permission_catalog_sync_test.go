package unit

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// The permission catalog lives in THREE hand-maintained places that must stay
// identical: the Go registry (permission.AllPermissions), the SQL seed
// migrations, and — separately tested on the UI side — the TS constants. They
// are in sync today only by discipline. This test locks the Go↔DB half: a PR
// that adds a Require(permission.X) + Go const but forgets the seed migration
// (or vice-versa) fails here instead of silently shipping a permission that can
// be enforced but never granted (or shown in the UI but never enforced).
//
// See docs/authz-audit.md AUTHZ-17.

// The migration baseline (NNNNNN_baseline.up.sql, RFC-053) seeds every
// permission that existed when the migrations were squashed, one pg_dump row
// per permission: INSERT INTO public.permissions (id, ...) VALUES ('id', ...).
var baselinePermissionRow = regexp.MustCompile(`^INSERT INTO public\.permissions \(id, [^)]*\) VALUES \('([a-z][a-z0-9_]*(?::[a-z0-9_]+)+)'`)

// permSeedMigrations are the migrations above the baseline that INSERT INTO
// permissions. A new permission-seeding migration MUST be added here (every
// listed file must exist, so a typo fails loudly). An entry without a
// version prefix is found by name, so the merge queue can renumber it.
var permSeedMigrations = []string{
	"001198_scope_entries.up.sql", // attack_surface:scope:approve (RFC-054)
	"001223_finding_evidence.up.sql",
	"001384_content_packs.up.sql",             // scans:content:* (RFC-061)
	"001495_bounty_programs.up.sql",           // attack_surface:programs:* (RFC-065)
	"001534_findings_comment_severity.up.sql", // findings:comment, findings:severity
	"001760_scan_window_policies.up.sql",      // scans:windows:manage (RFC-067)
	"001921_scan_approval_requests.up.sql",    // scans:approve (RFC-073)
	"pentest_checklists",                      // pentest:checklists:manage (RFC-087)
	"ci_policy_permission",                    // scans:ci:policy (RFC-051)
	"content_catalog",                         // content:read, content:install (RFC-099)
	"content_private_packages",                // content:publish (RFC-099)
	"finding_lifecycles_permission",           // findings:lifecycles:write (RFC-110)
	"dashboard_ownership",                     // dashboards:org:manage
	"reports_manage_permission",               // reports:manage
	"service_accounts_manage_permission",      // service_accounts:manage
	"permission_findings_retest_checks",       // findings:retest_checks:write
	"sensor_proxy_pools",                      // sensors:egress:*
	"automations_permissions",                 // automations:publish (RFC-125)
	"content_sources",                         // scans:sources:approve
	"vulnerability_list_actions",              // findings:views:share
	"ai_knowledge",                            // ai_knowledge:read, ai_knowledge:manage (RFC-139)
	"source_retirements",                      // findings:sources:retire
	"attack_paths_read_permission",            // attack_surface:paths:read
	"fixer_roles",                             // findings:request
	"ci_runs_read_permission",                 // scans:ci:runs:read
	"agent_work_permission",                   // ai_work:take
	"ai_management_permissions",               // ai_settings:*, ai_access:manage, ai_connections:manage
}

// permRenameMigrations rename permission ids in place (old id → new id) with
// a mapping table whose rows are ('old', 'new', ...). The renames are applied,
// in order, on top of the seeded ids.
var permRenameMigrations = []string{
	"001285_scan_workflow_rename.up.sql",            // integrations:pipelines:* -> scans:workflows:*
	"001761_scan_window_override_permission.up.sql", // scans:freeze:override -> scans:windows:override
	"dashboard_ownership",                           // dashboard:aggregate -> dashboards:org:view
	"automations_permissions",                       // findings:workflows:* -> automations:* (RFC-125)
}

// permRemoveMigrations delete permission ids. Each lists the removed ids as
// one-column VALUES rows ('id'), which tupleID parses; they are applied, in
// order, after the renames. An entry without a version prefix is found by
// name (migrationFile), so the merge queue can renumber it.
var permRemoveMigrations = []string{
	"001179_drop_tenant_tools_delete_permission.up.sql",
	"001184_drop_vulnerability_write_permissions.up.sql",
	"001286_drop_scan_workflow_execute_permission.up.sql",
	"drop_components_delete_permission",
	"drop_sensor_commands_delete_permission",
}

// migrationFile resolves a list entry to its file under migrations/: a full
// file name as is, a bare migration name by its one *_<name>.up.sql file.
func migrationFile(t *testing.T, root, entry string) string {
	t.Helper()
	if strings.HasSuffix(entry, ".sql") {
		return filepath.Join(root, "migrations", entry)
	}
	files, err := filepath.Glob(filepath.Join(root, "migrations", "*_"+entry+".up.sql"))
	if err != nil || len(files) != 1 {
		t.Fatalf("want exactly one migration named %s, found %v (%v)", entry, files, err)
	}
	return files[0]
}

var renameRow = regexp.MustCompile(`^\s*\(\s*'([a-z][a-z0-9_]*(?::[a-z0-9_]+)+)'\s*,\s*'([a-z][a-z0-9_]*(?::[a-z0-9_]+)+)'`)

// tupleID captures the FIRST single-quoted string of a VALUES tuple row, i.e.
// the permission id (id is always column 1 across every seed format:
// 3-col, 4-col, and with-is_active). Anchored to the row start so it never
// picks up the module_id (column 2) or a quoted word inside a description.
var tupleID = regexp.MustCompile(`^\s*\(\s*'([a-z][a-z0-9_]*(?::[a-z0-9_]+)+)'`)

func seededPermissionIDs(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := make(map[string]string) // id -> "file:line"
	baselines, err := filepath.Glob(filepath.Join(root, "migrations", "*_baseline.up.sql"))
	if err != nil || len(baselines) != 1 {
		t.Fatalf("want exactly one migration baseline in migrations/, found %v (%v)", baselines, err)
	}
	data, err := os.ReadFile(baselines[0])
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(baselines[0])
	for i, line := range strings.Split(string(data), "\n") {
		if mm := baselinePermissionRow.FindStringSubmatch(line); mm != nil {
			if prev, dup := out[mm[1]]; dup {
				t.Errorf("permission %q seeded twice: %s and %s:%d", mm[1], prev, base, i+1)
			}
			out[mm[1]] = base + ":" + itoa(i+1)
		}
	}
	for _, m := range permSeedMigrations {
		path := migrationFile(t, root, m)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read seed migration %s: %v (update permSeedMigrations if a file was renamed)", m, err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if renameRow.MatchString(line) {
				continue // an (old, new) rename row, read by the rename pass
			}
			if mm := tupleID.FindStringSubmatch(line); mm != nil {
				id := mm[1]
				if prev, dup := out[id]; dup {
					t.Errorf("permission %q seeded twice: %s and %s:%d", id, prev, m, i+1)
				}
				out[id] = m + ":" + itoa(i+1)
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("parsed zero permissions from seed migrations — the parser or file list is broken")
	}
	for _, m := range permRenameMigrations {
		data, err := os.ReadFile(migrationFile(t, root, m))
		if err != nil {
			t.Fatalf("read rename migration %s: %v", m, err)
		}
		renamed := 0
		for _, line := range strings.Split(string(data), "\n") {
			mm := renameRow.FindStringSubmatch(line)
			if mm == nil {
				continue
			}
			loc, ok := out[mm[1]]
			if !ok {
				t.Errorf("%s renames %q, which no seed migration creates", m, mm[1])
				continue
			}
			delete(out, mm[1])
			out[mm[2]] = loc + " (renamed by " + m + ")"
			renamed++
		}
		if renamed == 0 {
			t.Errorf("%s is listed as renaming permissions but no rename row was parsed", m)
		}
	}
	for _, m := range permRemoveMigrations {
		data, err := os.ReadFile(migrationFile(t, root, m))
		if err != nil {
			t.Fatalf("read remove migration %s: %v", m, err)
		}
		removed := 0
		for _, line := range strings.Split(string(data), "\n") {
			mm := tupleID.FindStringSubmatch(line)
			if mm == nil {
				continue
			}
			if _, ok := out[mm[1]]; !ok {
				t.Errorf("%s removes %q, which no seed migration creates", m, mm[1])
				continue
			}
			delete(out, mm[1])
			removed++
		}
		if removed == 0 {
			t.Errorf("%s is listed as removing permissions but no removed id was parsed", m)
		}
	}
	return out
}

func goRegistryPermissionIDs() map[string]bool {
	out := make(map[string]bool)
	for _, p := range permission.AllPermissions() {
		out[p.String()] = true
	}
	return out
}

func TestPermissionCatalog_GoMatchesDBSeed(t *testing.T) {
	// The stored ids still use the previous names of the AI permissions.
	db := map[string]string{}
	for id, loc := range seededPermissionIDs(t) {
		db[aiperm.Canonical(id)] = loc
	}
	code := goRegistryPermissionIDs()

	var inCodeNotDB, inDBNotCode []string
	for id := range code {
		if _, ok := db[id]; !ok {
			inCodeNotDB = append(inCodeNotDB, id)
		}
	}
	for id := range db {
		if !code[id] {
			inDBNotCode = append(inDBNotCode, id)
		}
	}
	sort.Strings(inCodeNotDB)
	sort.Strings(inDBNotCode)

	if len(inCodeNotDB) > 0 {
		t.Errorf("permissions referenced in Go (AllPermissions) but NOT seeded in any migration "+
			"— they can be enforced via Require() but never granted to a role:\n  %s\n"+
			"Fix: add them to a seed migration (and to the UI TS constants).",
			strings.Join(inCodeNotDB, "\n  "))
	}
	if len(inDBNotCode) > 0 {
		t.Errorf("permissions seeded in the DB but NOT present in Go AllPermissions() "+
			"— grantable but never enforced, i.e. dead codes:\n  %s\n"+
			"Fix: add the const to permission.AllPermissions() or remove the seed row.",
			strings.Join(inDBNotCode, "\n  "))
	}

	if len(inCodeNotDB) == 0 && len(inDBNotCode) == 0 {
		t.Logf("permission catalog in sync: %d codes (Go) == %d codes (DB seed)", len(code), len(db))
	}
}

// itoa avoids importing strconv just for one call site.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
