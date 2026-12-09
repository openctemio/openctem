package unit

// DB-backed tests run, in the merge queue, as the least-privilege app role
// (deploy/postgres/least-privilege-roles.sql): it reads and writes rows but
// owns nothing, so CREATE / ALTER / DROP of a schema object, GRANT, REVOKE and
// most TRUNCATEs fail there with "permission denied". A developer database is
// usually a superuser, so such a test passes locally and on a pull request
// whose DB tests did not select it, and then fails every merge group.
//
// This test reads the Go test sources and fails when a function that executes
// DDL does not also reach a schema owner's or administrator's connection:
// testdb.MigratorURL / OpenMigrator (the migrator owns the schema),
// testdb.AdminURL / OpenAdmin, testdb.PrivateDatabase / EmptyDatabase (a
// database of the test's own), or a helper of the same directory that reaches
// one of those. Temporary objects (CREATE TEMP ..., pg_temp.x) are fine: the
// app role has TEMPORARY on the database.
//
// The analysis is per top-level function (closures included) and does not
// follow which handle a statement runs on: a function that opens both an app
// and a migrator connection passes even if it runs the DDL on the app one.
// It catches the common mistake, a test that never thought about the role.
//
// testdata/test_ddl_owner_allowlist.txt lists the functions that are known
// to be fine (with the reason) and only shrinks: an entry that no longer
// matches a finding fails the test until it is removed.

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// ddlOwnerHelpers are the testdb functions that hand out a connection allowed
// to run DDL.
var ddlOwnerHelpers = map[string]bool{
	"MigratorURL":     true,
	"OpenMigrator":    true,
	"AdminURL":        true,
	"OpenAdmin":       true,
	"PrivateDatabase": true,
	"EmptyDatabase":   true,
}

// ddlOwnerEnv are the variables those helpers read; a test that reads one
// directly also reaches an owner connection.
var ddlOwnerEnv = map[string]bool{
	"DATABASE_MIGRATE_URL": true,
	"DATABASE_ADMIN_URL":   true,
}

// ddlExecMethods are the calls that send SQL to a database.
var ddlExecMethods = map[string]bool{
	"Exec": true, "ExecContext": true, "MustExec": true,
	"Query": true, "QueryContext": true, "QueryRow": true, "QueryRowContext": true,
	"Prepare": true, "PrepareContext": true,
}

var (
	ddlObject = `(?:TABLE|INDEX|FUNCTION|PROCEDURE|TRIGGER|TYPE|DOMAIN|SCHEMA|EXTENSION|ROLE|USER|POLICY|VIEW|MATERIALIZED\s+VIEW|SEQUENCE|RULE)`
	// ddlStatement matches the start of one statement.
	ddlStatement = regexp.MustCompile(`(?is)^(?:` +
		`CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:[^\s(]+\s+)??ON\s+(?:ONLY\s+)?(?P<iname>[^\s(]+)` +
		`|CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNIQUE\s+)?(?P<temp>TEMP\s+|TEMPORARY\s+)?(?:UNLOGGED\s+)?(?:CONSTRAINT\s+)?` + ddlObject + `(?:\s+CONCURRENTLY)?(?:\s+IF\s+NOT\s+EXISTS)?\s+(?P<cname>[^\s(]+)` +
		`|ALTER\s+` + ddlObject + `\s+(?:IF\s+EXISTS\s+)?(?P<aname>[^\s(]+)` +
		`|DROP\s+` + ddlObject + `(?:\s+CONCURRENTLY)?\s+(?:IF\s+EXISTS\s+)?(?P<dname>[^\s(;]+)` +
		`|GRANT\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER|USAGE|EXECUTE|CONNECT|TEMP|TEMPORARY|CREATE|MAINTAIN)\b[^;]*\s(?:ON|TO)\s` +
		`|REVOKE\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER|USAGE|EXECUTE|CONNECT|TEMP|TEMPORARY|CREATE|MAINTAIN)\b[^;]*\s(?:ON|FROM)\s` +
		`|TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?(?P<tname>[^\s,;]+)\s*(?:$|,|CASCADE|RESTART|CONTINUE|RESTRICT)` +
		`|SET\s+(?:LOCAL\s+|SESSION\s+)?session_replication_role` +
		`)`)
	ddlLineComment = regexp.MustCompile(`--[^\n]*`)
	sqlStart       = regexp.MustCompile(`(?is)^\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|SET|DO|BEGIN|COMMENT|LOCK|RESET)\b`)
)

// appRoleTruncate are the tables the app role may TRUNCATE (the roles file
// grants it for the feeds that replace a whole catalog).
var appRoleTruncate = map[string]bool{"epss_scores": true, "kev_catalog": true}

// ddlFinding is a function that runs DDL without an owner connection.
type ddlFinding struct {
	Key  string // path:Function, path relative to server/
	Stmt string // the first offending statement, shortened
}

// ddlStatements returns the DDL statements in one SQL literal that the app
// role may not run. temps are the names the same file creates as temporary.
func ddlStatements(sql string, temps map[string]bool) []string {
	sql = ddlLineComment.ReplaceAllString(sql, "")
	// Only a literal that is SQL from its first word: an injection payload
	// ("x'; DROP TABLE t; --") or a message is data, not a statement.
	if !sqlStart.MatchString(sql) {
		return nil
	}
	var out []string
	for _, stmt := range strings.Split(sql, ";") {
		stmt = strings.TrimSpace(stmt)
		m := ddlStatement.FindStringSubmatch(stmt)
		if m == nil {
			continue
		}
		get := func(name string) string { return m[ddlStatement.SubexpIndex(name)] }
		if get("temp") != "" {
			continue
		}
		name := strings.ToLower(strings.Trim(firstNonEmpty(get("iname"), get("cname"), get("aname"), get("dname"), get("tname")), `"`))
		if strings.HasPrefix(name, "pg_temp.") || temps[name] {
			continue
		}
		if t := get("tname"); t != "" && appRoleTruncate[strings.TrimPrefix(name, "public.")] {
			continue
		}
		out = append(out, shorten(stmt))
	}
	return out
}

// tempNames returns the names a file creates as TEMP objects, so dropping or
// altering them is not schema DDL.
var tempCreate = regexp.MustCompile(`(?is)CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP|TEMPORARY)\s+(?:TABLE|VIEW|SEQUENCE)\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)`)

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return s
}

// scanDDLOwner analyses the given test files (path relative to server/ ->
// source). Non-test files of the same directories may be passed too: their
// functions count as helpers but are not checked.
func scanDDLOwner(files map[string][]byte) ([]ddlFinding, error) {
	type fn struct {
		key, dir string
		check    bool
		body     ast.Node
		calls    map[string]bool // package-local functions called
		owner    bool            // references an owner helper directly
		ddl      []string
	}
	fset := token.NewFileSet()
	var fns []*fn
	byDir := map[string]map[string][]*fn{} // dir -> local function name -> fns
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, files[path], parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		dir := filepath.Dir(path)
		temps := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					for _, m := range tempCreate.FindAllStringSubmatch(s, -1) {
						temps[strings.ToLower(strings.Trim(m[1], `"`))] = true
					}
				}
			}
			return true
		})
		testdbName := ""
		for _, imp := range f.Imports {
			if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/internal/testdb") {
				testdbName = "testdb"
				if imp.Name != nil {
					testdbName = imp.Name.Name
				}
			}
		}
		inTestdb := strings.HasSuffix(filepath.ToSlash(dir), "internal/testdb")
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				name = recvName(fd.Recv.List[0].Type) + "." + name
			}
			x := &fn{key: filepath.ToSlash(path) + ":" + name, dir: dir, check: strings.HasSuffix(path, "_test.go"),
				body: fd.Body, calls: map[string]bool{}}
			hasExec := false
			var lits []string
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					switch fun := n.Fun.(type) {
					case *ast.Ident:
						x.calls[fun.Name] = true
						if inTestdb && ddlOwnerHelpers[fun.Name] {
							x.owner = true
						}
					case *ast.SelectorExpr:
						if ddlExecMethods[fun.Sel.Name] {
							hasExec = true
						}
					}
				case *ast.SelectorExpr:
					if id, ok := n.X.(*ast.Ident); ok && testdbName != "" && id.Name == testdbName && ddlOwnerHelpers[n.Sel.Name] {
						x.owner = true
					}
				case *ast.BasicLit:
					if n.Kind == token.STRING {
						if s, err := strconv.Unquote(n.Value); err == nil {
							if ddlOwnerEnv[s] {
								x.owner = true
							}
							lits = append(lits, s)
						}
					}
				}
				return true
			})
			if hasExec {
				for _, s := range lits {
					x.ddl = append(x.ddl, ddlStatements(s, temps)...)
				}
			}
			fns = append(fns, x)
			if fd.Recv == nil {
				if byDir[dir] == nil {
					byDir[dir] = map[string][]*fn{}
				}
				byDir[dir][fd.Name.Name] = append(byDir[dir][fd.Name.Name], x)
			}
		}
	}
	// A local helper that reaches an owner helper is one itself.
	for changed := true; changed; {
		changed = false
		for _, x := range fns {
			if x.owner {
				continue
			}
			for c := range x.calls {
				for _, h := range byDir[x.dir][c] {
					if h.owner {
						x.owner, changed = true, true
					}
				}
			}
		}
	}
	var out []ddlFinding
	for _, x := range fns {
		if x.check && !x.owner && len(x.ddl) > 0 {
			out = append(out, ddlFinding{Key: x.key, Stmt: x.ddl[0]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvName(t.X)
	}
	return "?"
}

// loadDDLAllowlist reads path:Function entries; a reason after " # " is
// required.
func loadDDLAllowlist(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open allowlist: %v", err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, reason, ok := strings.Cut(line, " # ")
		if !ok || strings.TrimSpace(reason) == "" {
			t.Fatalf("%s:%d: want `path:Function # reason`", path, n)
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(reason)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDBTestsRunDDLThroughSchemaOwner(t *testing.T) {
	root := repoRoot(t)
	files := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "testdata", "vendor", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// Only directories with DB-backed tests matter; their non-test files
		// may hold helpers.
		rel, _ := filepath.Rel(root, p)
		files[rel] = src
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Keep the directories that have a test file talking to a database.
	keepDir := map[string]bool{}
	for p, src := range files {
		if strings.HasSuffix(p, "_test.go") && (strings.Contains(string(src), "testdb.") || strings.Contains(string(src), "DATABASE_URL")) {
			keepDir[filepath.Dir(p)] = true
		}
	}
	for p := range files {
		if !keepDir[filepath.Dir(p)] {
			delete(files, p)
		}
	}
	findings, err := scanDDLOwner(files)
	if err != nil {
		t.Fatal(err)
	}
	allow := loadDDLAllowlist(t, filepath.Join(root, "tests", "unit", "testdata", "test_ddl_owner_allowlist.txt"))
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.Key] = true
		if _, ok := allow[f.Key]; ok {
			continue
		}
		t.Errorf("%s runs DDL on a connection that cannot own schema objects: %q\n"+
			"\tThe merge queue runs DB tests as the least-privilege app role, where this fails with \"permission denied\".\n"+
			"\tRun it on testdb.OpenMigrator / testdb.MigratorURL() (schema DDL), testdb.OpenAdmin / AdminURL() (superuser only),\n"+
			"\tor in testdb.PrivateDatabase; a CREATE TEMP object needs none of these. See docs/development/testing.md.", f.Key, f.Stmt)
	}
	var stale []string
	for k := range allow {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("no longer run DDL without an owner connection: delete them from testdata/test_ddl_owner_allowlist.txt (the list only shrinks):\n  %s", strings.Join(stale, "\n  "))
	}
}

// The test the merge queue failed on (before it moved its DDL to the
// migrator) and the shapes the check must let through.
func TestDBTestsRunDDLThroughSchemaOwner_Detects(t *testing.T) {
	const imports = "package integration\n\nimport (\n\t\"context\"\n\t\"testing\"\n\n\t\"github.com/openctemio/openctem/server/internal/testdb\"\n)\n\nvar _ = testdb.URL\n"
	cases := []struct {
		name, src string
		want      []string
	}{
		{"trigger on the app connection (the queue failure)", imports + `
func TestLedger(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()
	t.Run("insert failure", func(t *testing.T) {
		_, err := db.ExecContext(ctx, ` + "`" + `CREATE OR REPLACE FUNCTION t143_ledger_fail() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'boom'; END $$` + "`" + `)
		_ = err
		_, _ = db.ExecContext(ctx, ` + "`" + `
			CREATE TRIGGER t143_ledger_fail BEFORE INSERT ON vuln_catalog_chunks FOR EACH ROW EXECUTE FUNCTION t143_ledger_fail()` + "`" + `)
	})
}`, []string{"x_test.go:TestLedger"}},
		{"migrator connection", imports + `
func TestMig(t *testing.T) {
	db := testdb.OpenMigrator(t)
	_, _ = db.ExecContext(context.Background(), "ALTER TABLE assets ADD COLUMN x int")
}`, nil},
		{"local helper reaching the migrator", imports + `
func ownerDB(t *testing.T) any { return testdb.MigratorURL() }
func TestHelper(t *testing.T) {
	db := ownerDB(t)
	_, _ = db.Exec("DROP TRIGGER IF EXISTS x ON assets")
}`, nil},
		{"temporary objects", imports + `
func TestTemp(t *testing.T) {
	db := setupTestDB(t)
	_, _ = db.Exec("CREATE TEMP TABLE stage (id int)")
	_, _ = db.Exec("CREATE INDEX ON stage (id); DROP TABLE IF EXISTS stage")
	_, _ = db.Exec("TRUNCATE epss_scores")
}`, nil},
		{"truncate and grant", imports + `
func TestTrunc(t *testing.T) {
	db := setupTestDB(t)
	_, _ = db.Exec("TRUNCATE findings")
}
func TestGrant(t *testing.T) {
	db := setupTestDB(t)
	_, _ = db.Exec("-- lead\nGRANT SELECT ON assets TO someone")
}
func TestNoExec(t *testing.T) {
	_ = "CREATE TABLE only_a_fixture (id int)"
}
func TestPayloadsAndMessages(t *testing.T) {
	db := setupTestDB(t)
	_, _ = db.Exec("SELECT $1", "'; DROP TABLE scans; --")
	t.Fatalf("grant to another tenant's user = %d", 1)
	t.Log("truncate the chain")
}`, []string{"x_test.go:TestGrant", "x_test.go:TestTrunc"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scanDDLOwner(map[string][]byte{"x_test.go": []byte(tc.src)})
			if err != nil {
				t.Fatal(err)
			}
			var keys []string
			for _, f := range got {
				keys = append(keys, f.Key)
			}
			if strings.Join(keys, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}
