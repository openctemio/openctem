package postgres

import (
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

// The inner *sql.DB does not carry an agent's label. A repository may pass it
// only to the helpers that do (withStatementTimeout) or that only read, or to
// code that no request of an agent reaches and that writes no labeled table.
func TestViaLabel_NoWriteGoesAroundTheLabel(t *testing.T) {
	inner := regexp.MustCompile(`\bdb\.DB\b`)
	allowed := []string{
		"withStatementTimeout(ctx, r.db.DB,", // hands the label over itself
		"execWithTimeout(ctx, r.db.DB,", "queryRowWithTimeout(ctx, r.db.DB,", "withFactBound(ctx, r.db.DB,",
		"beginRead(ctx, r.db.DB,", "beginRead(ctx, db.DB,", "beginReadSnapshot(ctx, r.db.DB,", "beginReadSnapshot(ctx, r.q.db.DB,",
		"deferQueueHead(ctx, r.db.DB,",
		"NewBusinessContextLookupRepo(r.db.DB)", "SyncSoftwareTechnologies(ctx, r.db.DB,",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "connection.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
	lines:
		for i, line := range strings.Split(string(src), "\n") {
			if !inner.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, a := range allowed {
				if strings.Contains(line, a) {
					continue lines
				}
			}
			t.Errorf("%s:%d uses the inner *sql.DB, which does not carry an AI agent's label: %s\nUse r.db, or a helper listed in this test.",
				f, i+1, strings.TrimSpace(line))
		}
	}
}

// auditLabelKey is the metadata key of the label in an audit entry.
const auditLabelKey = "via_label"

// writesAuditLabelKey reports whether a Go string names the label's key the
// way a writer does: the key itself, a JSON key or field, or an SQL builder.
// Reading it in SQL (metadata->'via_label') is allowed.
func writesAuditLabelKey(s string) bool {
	return s == auditLabelKey || strings.Contains(s, `"`+auditLabelKey+`"`) || auditLabelTagRe.MatchString(s) || auditLabelBuildRe.MatchString(s)
}

var (
	auditLabelTagRe   = regexp.MustCompile(`json:"` + auditLabelKey + `[",]`)
	auditLabelBuildRe = regexp.MustCompile(`(?i)(?:jsonb?_(?:build_object|object|object_agg)\s*\([^;]*'` + auditLabelKey + `'|\{\s*` + auditLabelKey + `\s*[,}])`)
)

func TestWritesAuditLabelKey(t *testing.T) {
	for s, want := range map[string]bool{
		"via_label":                                           true,
		`{"via_label": {"name":"x"}}`:                         true,
		`json:"via_label,omitempty"`:                          true,
		"SELECT jsonb_build_object('n', 1, 'via_label', $1)":  true,
		"SELECT jsonb_set(metadata, '{via_label}', $1)":       true,
		"SELECT metadata->'via_label'->>'id' FROM audit_logs": false,
		"openctem.via_label":                                  false,
		"via_labels":                                          false,
	} {
		if got := writesAuditLabelKey(s); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

// Only the database function puts the label into an audit entry: no Go code
// writes its key, so the value there is always the platform's.
func TestViaLabel_NoCodeWritesTheAuditKey(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	files := 0
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			files++
			set := token.NewFileSet()
			f, err := parser.ParseFile(set, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if s, err := strconv.Unquote(lit.Value); err == nil && writesAuditLabelKey(s) {
					t.Errorf("%s writes the audit key %q; only the database function stamp_audit_via_label may. Use another key.", set.Position(lit.Pos()), auditLabelKey)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 1000 {
		t.Errorf("scanned %d files: the check looks in the wrong place", files)
	}
}

// A statement is recognized as a write of a guarded table in the spellings
// repositories use, and reads never are.
func TestRefuseUnlabeled_RecognizesWrites(t *testing.T) {
	for q, table := range map[string]string{
		"INSERT INTO finding_comments (id) VALUES ($1) RETURNING id":                       "finding_comments",
		"\n\t-- why\n\tinsert into  public.finding_comments (id) VALUES ($1)":              "finding_comments",
		"/* why */ UPDATE findings f SET x = 1 RETURNING f.id":                             "findings",
		"WITH c AS (SELECT 1), u AS (UPDATE ONLY findings SET x = 1 RETURNING 1) SELECT 1": "findings",
		`DELETE FROM "notifications" WHERE id = $1 RETURNING id`:                           "notifications",
		"SELECT * FROM findings WHERE id = $1":                                             "",
		"SELECT 1 FROM findings FOR UPDATE":                                                "",
		"UPDATE mcp_oauth_grants SET x = 1 RETURNING id":                                   "",
		"SELECT 'x' -- INSERT INTO findings":                                               "",
		"SELECT promote_branch_only_findings($1, $2)":                                      "promote_branch_only_findings",
		"SELECT x FROM public.Refresh_Branch_Finding_Counts ($1) x":                        "refresh_branch_finding_counts",
		"SELECT promote_branch_only FROM t":                                                "",
	} {
		got := guardedTarget(q)
		if got != table {
			t.Errorf("%q: guarded table %q, want %q", q, got, table)
		}
	}
}
