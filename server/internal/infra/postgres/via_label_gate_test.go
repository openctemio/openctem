package postgres

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The inner *sql.DB does not carry an agent's label. A repository may pass it
// only to the helpers that do (withStatementTimeout) or that only read, or to
// code that no request of an agent reaches and that writes no labeled table.
func TestViaLabel_NoWriteGoesAroundTheLabel(t *testing.T) {
	inner := regexp.MustCompile(`\bdb\.DB\b`)
	allowed := []string{
		"execWithTimeout(ctx, r.db.DB,", "queryRowWithTimeout(ctx, r.db.DB,", "withFactBound(ctx, r.db.DB,",
		"beginRead(ctx, r.db.DB,", "beginRead(ctx, db.DB,", "beginReadSnapshot(ctx, r.db.DB,",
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
