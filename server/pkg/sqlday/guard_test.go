package sqlday

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// sessionDay is SQL whose day depends on the time zone of the session.
// date_trunc of a wall clock (AT TIME ZONE, sqlday.Now, sqlday.Clock) or of a
// date does not: those are written with an expression the pattern leaves out.
var sessionDay = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bcurrent_date\b`),
	regexp.MustCompile(`(?i)\b(localtimestamp|localtime|current_time)\b`),
	regexp.MustCompile(`(?i)\b(now\(\)|current_timestamp)\s*::\s*date\b`),
	regexp.MustCompile(`(?i)\b\w+_at\s*::\s*date\b`),
	regexp.MustCompile(`(?i)\bcast\(\s*(now\(\)|current_timestamp|[\w.]+_at)\s+as\s+date\s*\)`),
	regexp.MustCompile(`\b(DATE|date)\(\s*[\w.]+_at\s*\)`),
	regexp.MustCompile(`(?i)\bdate_trunc\(\s*'(day|week|month|quarter|year)'\s*,\s*(now\(\)|current_timestamp|[\w.]+_at)\s*(\)|[-+])`),
}

// firstGuardedMigration: migrations before it are applied and cannot change.
const firstGuardedMigration = "20261222180000"

// TestNoSessionDay fails on SQL that takes a day from the time zone of the
// session, in the server's Go code and in new migrations.
func TestNoSessionDay(t *testing.T) {
	root := "../.."
	files := 0
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			files++
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, hit := range goSessionDays(path, src) {
				t.Errorf("%s: this day follows the session's time zone; use pkg/sqlday (Today, Of, Clock, Start)", hit)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 1000 {
		t.Fatalf("read only %d files: the walk is broken", files)
	}
	ups, err := filepath.Glob(filepath.Join(root, "migrations", "*.up.sql"))
	if err != nil || len(ups) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	for _, path := range ups {
		if version, _, _ := strings.Cut(filepath.Base(path), "_"); len(version) < 14 || version < firstGuardedMigration {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			code, _, _ := strings.Cut(line, "--")
			if isSessionDay(code) {
				t.Errorf("%s:%d: this day follows the session's time zone; use (now() AT TIME ZONE 'UTC')::date", path, i+1)
			}
		}
	}
}

func isSessionDay(sql string) bool {
	for _, re := range sessionDay {
		if re.MatchString(sql) {
			return true
		}
	}
	return false
}

// goSessionDays lists the string literals of a Go file that hold such SQL,
// without their SQL comments.
func goSessionDays(path string, src []byte) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", path, err)}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		text, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		for i, line := range strings.Split(text, "\n") {
			code, _, _ := strings.Cut(line, "--")
			if isSessionDay(code) {
				out = append(out, fmt.Sprintf("%s:%d", path, fset.Position(lit.Pos()).Line+i))
			}
		}
		return true
	})
	return out
}

// TestSessionDayGuardSees proves what the guard refuses and what it leaves.
func TestSessionDayGuardSees(t *testing.T) {
	for _, sql := range []string{
		`WHERE day = CURRENT_DATE`, `day >= current_date - 7`, `now()::date`, `NOW() :: DATE`, `CURRENT_TIMESTAMP::date`,
		`e.updated_at::date`, `CAST(f.created_at AS date)`, `CAST(now() AS DATE)`, `DATE(changed_at)`, `date(h.changed_at)`,
		`date_trunc('month', NOW())`, `date_trunc('week', f.resolved_at)`, `date_trunc('week', NOW() - $1::interval)`,
		`LOCALTIMESTAMP`,
	} {
		if !isSessionDay(sql) {
			t.Errorf("not refused: %s", sql)
		}
	}
	for _, sql := range []string{
		Today, Now, Of("created_at"), Start("$1::date"), Start(Today + " - $2::int"),
		`date_trunc('month', ` + Now + `)`, `date_trunc('week', ` + Clock("f.resolved_at") + `)`,
		`date_trunc('hour', now())`, `$1::date`, `snapshot_date`, `(created_at AT TIME ZONE 'UTC')::date`,
		`now() - interval '7 days'`, `created_at >= $1`, `update(created_at)`,
	} {
		if isSessionDay(sql) {
			t.Errorf("refused by mistake: %s", sql)
		}
	}
	src := "package p\n\n// CURRENT_DATE in a comment is fine.\nconst q = `SELECT 1\n-- nor CURRENT_DATE here\nWHERE d = CURRENT_DATE`\n"
	if got := goSessionDays("p.go", []byte(src)); len(got) != 1 || got[0] != "p.go:6" {
		t.Errorf("sites = %v, want p.go:6", got)
	}
}
