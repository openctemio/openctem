package unit

import (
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
	"time"
)

// Every table needs a reader and a writer in the product. A table nobody reads
// is storage without a use; a table nobody writes makes its readers answer
// "nothing found" for ever. Both come from a feature that was removed or never
// finished, and nothing else notices.
//
// The test takes the tables the migration chain leaves (the parser of
// migration_ledger_tables_test.go) and looks for each name in the SQL of
//   - the server's Go code: every string, with constants, + and fmt.Sprintf
//     resolved where the parts are constants. Tests, the demo seed, the test
//     helpers and the lint tools do not count;
//   - the functions, triggers and views the migrations leave behind.
// INSERT INTO, COPY and MERGE INTO write; FROM, JOIN and USING read, except
// DELETE FROM. An UPDATE or DELETE writes nothing new, and reads only when it
// hands the rows back (RETURNING). An INSERT in a migration is a writer too
// (reference rows), so a table that only one-time conversions filled is found
// by its missing reader, not by its missing writer.
//
// Two uses are invisible here: SQL whose table name is not a constant, and an
// INSERT ... ON CONFLICT whose own answer is the read (a claim: "was this mail
// sent already"). Those tables belong in tablesUsedIndirectly.

// tableUsageAllowlist: a table without a reader or a writer -> why it is still
// there and the date (YYYY-MM-DD) by which it is dropped, or used.
var tableUsageAllowlist = map[string]struct{ expires, reason string }{
	"campaign_work_item_events": {
		expires: "2027-06-30",
		reason:  "history of each change to a campaign job, written with the change so that nothing is lost; the job page that shows it is a later part of the campaign jobs plan",
	},
	"exposures": {
		expires: "2027-02-28",
		reason: "replaced by exposure_events, which has a copy of every row (copy_old_exposures); servers up to v0.36.3 still update it " +
			"when they merge assets, so it is dropped one release after this one",
	},
	"finding_decision_suspensions": {
		expires: "2027-02-28",
		reason:  "history of decisions the platform took back before 002154; copy the rows to the finding's timeline, then drop it",
	},
	"asset_technology_backfill_removed": {
		expires: "2027-03-31",
		reason:  "record of the links the technology conversion removed; goes together with that conversion's code",
	},
	"runtime_telemetry_events": {
		expires: "2027-06-30",
		reason:  "detection checks read it, but nothing has stored events since the inbound route was removed; decide it together with ioc_matches when inbound events return",
	},
	"platform_role_permissions": {
		expires: "2027-12-31",
		reason:  "the server takes a built-in platform role's permissions from code and a test compares them with these rows; custom platform roles (RFC-134) will read them, drop it if those are given up",
	},
	"advisory_card_revisions": {
		expires: "2027-06-30",
		reason:  "the only lasting copy of the earlier revisions of an advisory card; show what changed on the card",
	},
	"software_product_merges": {
		expires: "2027-12-31",
		reason:  "the only record of what a product merge moved; an operator splits a wrong merge with it, never drop it before that has another way",
	},
	"audit_chain_rebaseline_entries": {
		expires: "2027-12-31",
		reason:  "evidence of rewritten audit entries, never dropped; read by hand (docs/architecture/audit-hash-chain.md) until the console can export it",
	},
}

// tablesUsedIndirectly: a table in use whose reader or writer the test cannot
// see -> the file with that code. The file must still name the table.
var tablesUsedIndirectly = map[string]string{
	// The table name is an argument of the statement that writes it.
	"instance_scan_zone_sensors": "internal/infra/postgres/instance_scan_zone_repository.go",
	"instance_scan_zone_tenants": "internal/infra/postgres/instance_scan_zone_repository.go",
	// The INSERT answers whether the row was there.
	"easm_alert_throttle":          "internal/infra/postgres/easm_alert_repository.go",
	"finding_approval_digest_sent": "internal/infra/postgres/finding_approval_repository.go",
	"session_organization_marks":   "internal/infra/postgres/session_organization_marks.go",
	"tracker_history_imports":      "internal/infra/postgres/tracker_history_repository.go",
	"work_email_due_sent":          "internal/infra/postgres/work_mail_repository.go",
}

type tableUse struct{ read, written bool }

var (
	sqlName      = `(?:only\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`
	tableWriteRe = regexp.MustCompile(`(?i)\b(?:insert\s+into|merge\s+into|copy)\s+` + sqlName)
	tableReadRe  = regexp.MustCompile(`(?i)(\bdelete\s+)?\b(?:from|join|using)\s+(?:lateral\s+)?\(?\s*` + sqlName)
	// The second and later tables of FROM a, b x, c.
	tableListRe = regexp.MustCompile(`(?i)\bfrom\s+[a-z_][\w.]*(?:\s+(?:as\s+)?[a-z_]\w*)?((?:\s*,\s*(?:lateral\s+)?[a-z_][\w.]*(?:\s+(?:as\s+)?[a-z_]\w*)?)+)`)
	sqlObjectRe = regexp.MustCompile(`(?i)\b(create|drop)\s+(?:or\s+replace\s+)?(?:materialized\s+)?(function|procedure|view)\s+(?:if\s+(?:not\s+)?exists\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	rowsBackRe  = regexp.MustCompile(`(?i)\b(?:delete\s+from|update)\s+` + sqlName + `\s[^;]*\breturning\b`)
	// SQL in Go code has its keywords in capitals; "from findings" in a message
	// is no query.
	goSQLRe     = regexp.MustCompile(`\b(?:SELECT|INSERT|UPDATE|DELETE|MERGE|COPY|FROM|JOIN|USING)\b`)
	dollarTagRe = regexp.MustCompile(`\$[a-z_]*\$`)
)

// noteTableUse records what the SQL in text does with each table.
func noteTableUse(text string, uses map[string]*tableUse) {
	use := func(name string) *tableUse {
		name = strings.ToLower(name)
		if uses[name] == nil {
			uses[name] = &tableUse{}
		}
		return uses[name]
	}
	for _, m := range tableWriteRe.FindAllStringSubmatch(text, -1) {
		use(m[1]).written = true
	}
	for _, m := range tableReadRe.FindAllStringSubmatch(text, -1) {
		if m[1] == "" {
			use(m[2]).read = true
		}
	}
	for _, m := range rowsBackRe.FindAllStringSubmatch(text, -1) {
		use(m[1]).read = true
	}
	for _, m := range tableListRe.FindAllStringSubmatch(text, -1) {
		for _, item := range strings.Split(m[1], ",") {
			f := strings.Fields(item)
			if len(f) > 0 && strings.EqualFold(f[0], "lateral") {
				f = f[1:]
			}
			if len(f) > 0 {
				use(strings.TrimPrefix(f[0], "public.")).read = true
			}
		}
	}
}

// constantStrings adds the string constants and variables of a package's files
// to names. Those of other packages are in names as "pkg.Name".
func constantStrings(files []*ast.File, names map[string]string) {
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				spec, ok := n.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, id := range spec.Names {
					if _, known := names[id.Name]; known || i >= len(spec.Values) || id.Name == "_" {
						continue
					}
					if s, ok := stringValue(spec.Values[i], names); ok {
						names[id.Name], changed = s, true
					}
				}
				return true
			})
		}
	}
}

// unknownPart stands for a part of a string that is only known at run time.
const unknownPart = " ? "

// stringValue evaluates literals, constants, + and fmt.Sprintf. ok is false
// when e is not a string expression with at least one known part.
func stringValue(e ast.Expr, names map[string]string) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return stringValue(x.X, names)
	case *ast.Ident:
		s, ok := names[x.Name]
		return s, ok
	case *ast.SelectorExpr:
		if pkg, isIdent := x.X.(*ast.Ident); isIdent {
			s, ok := names[pkg.Name+"."+x.Sel.Name]
			return s, ok
		}
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		l, lok := stringValue(x.X, names)
		r, rok := stringValue(x.Y, names)
		if !lok && !rok {
			return "", false
		}
		if !lok {
			l = unknownPart
		}
		if !rok {
			r = unknownPart
		}
		return l + r, true
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Sprintf" || len(x.Args) == 0 {
			return "", false
		}
		format, ok := stringValue(x.Args[0], names)
		if !ok {
			return "", false
		}
		return expandVerbs(format, x.Args[1:], names), true
	}
	return "", false
}

var formatVerbRe = regexp.MustCompile(`%(?:\[(\d+)\])?[-+# 0-9.]*[a-zA-Z%]`)

func expandVerbs(format string, args []ast.Expr, names map[string]string) string {
	next := 0
	return formatVerbRe.ReplaceAllStringFunc(format, func(verb string) string {
		if strings.HasSuffix(verb, "%") {
			return "%"
		}
		if m := formatVerbRe.FindStringSubmatch(verb); m[1] != "" {
			next, _ = strconv.Atoi(m[1])
			next--
		}
		i := next
		next++
		if i >= 0 && i < len(args) {
			if s, ok := stringValue(args[i], names); ok {
				return s
			}
		}
		return unknownPart
	})
}

// notProduct are the folders whose SQL does not make a table used.
var notProduct = map[string]bool{"cmd/seed": true, "tests": true, "tools": true, "internal/testdb": true}

func noteGoTableUse(t *testing.T, root string, uses map[string]*tableUse) {
	t.Helper()
	packages := map[string][]*ast.File{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if notProduct[filepath.ToSlash(rel)] || d.Name() == "testdata" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) < 100 {
		t.Fatalf("only %d Go packages under %s: is this the server folder?", len(packages), root)
	}
	own := map[string]map[string]string{}
	exported := map[string]string{}
	for dir, files := range packages {
		own[dir] = map[string]string{}
		constantStrings(files, own[dir])
		for name, s := range own[dir] {
			if ast.IsExported(name) {
				exported[files[0].Name.Name+"."+name] = s
			}
		}
	}
	for dir, files := range packages {
		names := own[dir]
		for name, s := range exported {
			names[name] = s
		}
		constantStrings(files, names)
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				if call, isCall := e.(*ast.CallExpr); isCall {
					noteCopyIn(call, names, uses)
				}
				if s, ok := stringValue(e, names); ok && goSQLRe.MatchString(s) {
					noteTableUse(s, uses)
				}
				return true
			})
		}
	}
}

// noteCopyIn counts pq.CopyIn("table", ...) as a write.
func noteCopyIn(call *ast.CallExpr, names map[string]string, uses map[string]*tableUse) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !strings.HasPrefix(sel.Sel.Name, "CopyIn") {
		return
	}
	for _, a := range call.Args {
		if s, ok := stringValue(a, names); ok {
			noteTableUse("COPY "+s, uses)
			if sel.Sel.Name == "CopyIn" {
				return
			}
		}
	}
}

// noteMigrationTableUse adds the INSERTs of the migrations, and what the
// functions and views that are left at the end of the chain read and write.
func noteMigrationTableUse(t *testing.T, dir string, uses map[string]*tableUse) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.up.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations in %s (%v)", dir, err)
	}
	sort.Slice(files, func(i, j int) bool { return migrationNumber(files[i]) < migrationNumber(files[j]) })
	objects := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := sqlLineComment.ReplaceAllString(string(b), "")
		for _, m := range tableWriteRe.FindAllStringSubmatch(s, -1) {
			noteTableUse("INSERT INTO "+m[1], uses)
		}
		replaySQLObjects(s, objects)
	}
	for _, body := range objects {
		noteTableUse(body, uses)
	}
}

func migrationNumber(path string) int64 {
	name := filepath.Base(path)
	n, _ := strconv.ParseInt(name[:strings.IndexByte(name, '_')], 10, 64)
	return n
}

// replaySQLObjects applies CREATE and DROP of functions and views to objects
// (kind and name -> definition).
func replaySQLObjects(s string, objects map[string]string) {
	for _, m := range sqlObjectRe.FindAllStringSubmatchIndex(s, -1) {
		kind, name := strings.ToLower(s[m[4]:m[5]]), strings.ToLower(s[m[6]:m[7]])
		key := kind + " " + name
		if strings.EqualFold(s[m[2]:m[3]], "drop") {
			delete(objects, key)
			continue
		}
		rest := s[m[1]:]
		end := strings.IndexByte(rest, ';')
		if tag := dollarTagRe.FindStringIndex(rest); kind != "view" && tag != nil && (end < 0 || tag[0] < end) {
			mark := rest[tag[0]:tag[1]]
			if c := strings.Index(rest[tag[1]:], mark); c >= 0 {
				end = tag[1] + c
			}
		}
		if end < 0 {
			end = len(rest)
		}
		objects[key] = rest[:end]
	}
}

func TestEveryTableHasAReaderAndAWriter(t *testing.T) {
	const root = "../.."
	tables := tablesAfterChain(t, filepath.Join(root, "migrations"), func(string) bool { return true })
	uses := map[string]*tableUse{}
	noteGoTableUse(t, root, uses)
	noteMigrationTableUse(t, filepath.Join(root, "migrations"), uses)

	names := make([]string, 0, len(tables))
	for name := range tables {
		names = append(names, name)
	}
	sort.Strings(names)
	today := time.Now().UTC().Format("2006-01-02")
	for _, name := range names {
		u := uses[name]
		if u == nil {
			u = &tableUse{}
		}
		missing := ""
		switch {
		case !u.read && !u.written:
			missing = "no reader and no writer"
		case !u.read:
			missing = "no reader"
		case !u.written:
			missing = "no writer"
		}
		entry, excused := tableUsageAllowlist[name]
		file, indirect := tablesUsedIndirectly[name]
		switch {
		case missing == "" && (excused || indirect):
			t.Errorf("%s has a reader and a writer now: remove its entry from this test", name)
		case missing == "" || indirect && !excused:
		case !excused:
			t.Errorf("%s (created by %s) has %s in the product. Drop it, finish the feature, "+
				"or add it to tableUsageAllowlist with a reason and an end date.", name, tables[name], missing)
		case entry.expires == "" || entry.reason == "":
			t.Errorf("tableUsageAllowlist[%s] needs both an end date and a reason", name)
		case entry.expires < today:
			t.Errorf("tableUsageAllowlist[%s] ended on %s (%s; %s): drop the table or use it", name, entry.expires, missing, entry.reason)
		}
		if indirect {
			b, err := os.ReadFile(filepath.Join(root, file))
			if err != nil || !strings.Contains(string(b), name) {
				t.Errorf("tablesUsedIndirectly[%s]: %s no longer names the table (%v)", name, file, err)
			}
		}
	}
	for name := range tableUsageAllowlist {
		if _, ok := tables[name]; !ok {
			t.Errorf("tableUsageAllowlist[%s]: the table is gone; remove the entry", name)
		}
	}
	for name := range tablesUsedIndirectly {
		if _, ok := tables[name]; !ok {
			t.Errorf("tablesUsedIndirectly[%s]: the table is gone; remove the entry", name)
		}
	}
}

// The reading of one statement: who reads, who writes, and what is neither.
func TestTableUseParsing(t *testing.T) {
	cases := []struct{ name, sql, read, written string }{
		{"select", `SELECT a FROM public.x JOIN y ON true`, "x y", ""},
		{"table list", `SELECT 1 FROM x a, y AS b, z WHERE true`, "x y z", ""},
		{"insert from select", `INSERT INTO x (a) SELECT a FROM y`, "y", "x"},
		{"delete is no reader", `DELETE FROM x WHERE id = 1`, "", ""},
		{"delete that returns its rows", `DELETE FROM x WHERE id = 1 RETURNING a`, "x", ""},
		{"delete using", `DELETE FROM x USING y WHERE x.id = y.id`, "y", ""},
		{"update is no writer", `UPDATE x SET a = 1`, "", ""},
		{"copy", `COPY x (a) FROM STDIN`, "stdin", "x"},
	}
	for _, c := range cases {
		uses := map[string]*tableUse{}
		noteTableUse(c.sql, uses)
		var read, written []string
		for name, u := range uses {
			if u.read {
				read = append(read, name)
			}
			if u.written {
				written = append(written, name)
			}
		}
		sort.Strings(read)
		sort.Strings(written)
		if strings.Join(read, " ") != c.read || strings.Join(written, " ") != c.written {
			t.Errorf("%s: read %v, written %v; want %q, %q", c.name, read, written, c.read, c.written)
		}
	}

	// A name put together from constants is found; one only known at run time is not.
	src := `package p
import "fmt"
const table = "x"
var q = "SELECT a FROM " + table
func f(t string) { _ = fmt.Sprintf("INSERT INTO %[1]s SELECT a FROM %[2]s", table, t) }`
	file, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	constantStrings([]*ast.File{file}, names)
	uses := map[string]*tableUse{}
	ast.Inspect(file, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if s, ok := stringValue(e, names); ok {
				noteTableUse(s, uses)
			}
		}
		return true
	})
	if x := uses["x"]; x == nil || !x.read || !x.written || len(uses) != 1 {
		t.Errorf("names put together from constants: %v", uses)
	}

	// The last definition of a function counts, and a dropped one does not.
	objects := map[string]string{}
	replaySQLObjects(`CREATE FUNCTION a() RETURNS void AS $$ BEGIN DELETE FROM p; INSERT INTO old VALUES (1); END $$;`, objects)
	replaySQLObjects(`CREATE OR REPLACE FUNCTION public.a() RETURNS void AS $fn$ BEGIN DELETE FROM p; INSERT INTO new VALUES (1); END $fn$;
		CREATE VIEW v AS SELECT * FROM w; DROP VIEW IF EXISTS v;`, objects)
	if len(objects) != 1 || !strings.Contains(objects["function a"], "INTO new") || strings.Contains(objects["function a"], "INTO old") {
		t.Errorf("functions and views left: %v", objects)
	}
}
