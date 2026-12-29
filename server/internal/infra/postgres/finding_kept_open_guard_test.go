package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// closesWithoutKeepOpenCheck are the declarations that write a closed status
// (or a status that may be one) without the shared condition, each with the
// reason. A rule of the platform does not belong here: a person's "Keep open"
// stands against it. The one that still does says so.
var closesWithoutKeepOpenCheck = map[string]string{
	// A person's act.
	"ConfirmClosureProposals":   "a person confirms; proposalEligibleSQL asks before",
	"statusWriteSQL":            "the general status write of a person's act (TestAutoClose_GeneralStatusWriteIsAPersons)",
	"Update":                    "writes the whole finding as a person's act left it",
	"BulkUpdateStatusByFilter":  "a person changes the findings of a filter",
	"pentestAcceptanceWriteSQL": "a person accepts the risk of a pentest finding",
	"SetPentestDuplicate":       "a person marks a pentest finding a duplicate",
	"RetirePipeline":            "a person retires a pipeline; the confirmation counts the kept ones",
	"ArchiveBatch":              "a person retires a source; the confirmation counts the kept ones",
	"CloseOutOfScope":           "a person takes the asset out of scope; the confirmation counts the kept ones, the timeline names the person",
	"moveFindingInTx":           "a retest; Settle refuses one nobody asked for (keptOpenSQL)",
	// Two rows of one finding: the choice moves to the one that stays.
	"mergeFindingInto": "two rows of one finding: the choice moves to the one that stays",
	"foldLoser":        "two rows of one finding: the choice moves to the one that stays",
	"applyGroup":       "raises the status of the row that stays; it closes nothing",
	"revertOne":        "undoes a merge: each row gets its own state back",
	// Not covered yet.
	"applySuppressionChunk": "NOT COVERED YET: approving a suppression rule closes kept findings too; the changelog says so",
	// Reopens, or moves only what is closed already.
	"ReopenNotGone":        "reopens",
	"ReopenBackInScope":    "reopens",
	"ReopenFindings":       "reopens",
	"RestoreBatch":         "reopens",
	"RestoreReclassified":  "reopens",
	"release":              "reopens",
	"autoReopenSQL":        "reopens",
	"liftSuppressionsInTx": "reopens, or moves a suppressed finding to the rule that still covers it",
	// Writes no status.
	"dismissProposalsSQL": "makes the choice: the branch counts the finding as open again",
	"SetFindingSeverity":  "changes the severity only",
	"interopUpdate":       "changes source data only (interopColumns)",
	"applyKEVMark":        "sets or clears the known-exploited mark only (kevFlag, kevUnflag)",
}

var (
	branchFixedRe  = regexp.MustCompile("(?is)UPDATE\\s+finding_branch_occurrences\\b[^`]*?\\bSET\\b[^`]*?status\\s*=\\s*'auto_fixed'")
	updateFindRe   = regexp.MustCompile(`(?is)UPDATE\s+findings\b(?:\s+(?:AS\s+)?[a-z]+)?\s+SET\b(.*?)(?:\bWHERE\b|\bFROM\b|$)`)
	statusValueRe  = regexp.MustCompile(`(?is)(?:^|[\s,(])status\s*=\s*('[a-z_]+'|[^\s,]+)`)
	openStatusVals = []string{"'new'", "'confirmed'", "'in_progress'", "'fix_applied'", "'draft'", "'in_review'"}
)

// mayClose says whether the source of a declaration holds a statement that
// writes a status other than an open one, or marks a branch row fixed.
func mayClose(src string) bool {
	if branchFixedRe.MatchString(src) {
		return true
	}
	for _, m := range updateFindRe.FindAllStringSubmatch(src, -1) {
		// The SET list comes from a variable: it may hold a status.
		if strings.HasPrefix(strings.TrimSpace(m[1]), "`") {
			return true
		}
		for _, v := range statusValueRe.FindAllStringSubmatch(m[1], -1) {
			if !slices.Contains(openStatusVals, v[1]) {
				return true
			}
		}
	}
	return false
}

// Every statement of this package that closes a finding, or marks it fixed on
// a branch, asks first whether a person keeps it open, or is a person's own
// act on the list above.
func TestAutoClose_EveryRuleRespectsKeepOpen(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	type decl struct{ name, file, src string }
	var decls []decl
	shared := map[string]bool{"autoCloseableSQL": true, "keptOpenSQL": true}
	var vars []decl
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f, raw, 0)
		if err != nil {
			t.Fatal(err)
		}
		text := func(n ast.Node) string {
			return string(raw[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				decls = append(decls, decl{d.Name.Name, f, text(d)})
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						vars = append(vars, decl{v.Names[0].Name, f, text(v)})
					}
				}
			}
		}
	}
	uses := func(src string) bool {
		for name := range shared {
			if regexp.MustCompile(`\b` + name + `\b`).MatchString(src) {
				return true
			}
		}
		return false
	}
	// A condition built from the shared one counts as it.
	for changed := true; changed; {
		changed = false
		for _, v := range vars {
			if !shared[v.name] && uses(v.src) {
				shared[v.name], changed = true, true
			}
		}
	}
	found := map[string]bool{}
	for _, d := range append(decls, vars...) {
		if !mayClose(d.src) {
			continue
		}
		found[d.name] = true
		if _, ok := closesWithoutKeepOpenCheck[d.name]; ok || uses(d.src) {
			continue
		}
		t.Errorf("%s: %s closes findings or marks them fixed on a branch without asking whether a person keeps them open: use autoCloseableSQL on the row it writes, or, for a person's own act, add it to closesWithoutKeepOpenCheck with the reason", d.file, d.name)
	}
	for name, why := range closesWithoutKeepOpenCheck {
		if !found[name] || why == "" {
			t.Errorf("closesWithoutKeepOpenCheck lists %s (%q), which closes nothing or has no reason", name, why)
		}
	}
}

// The plain list of open statuses does not close anything by itself: only the
// shared condition uses it.
func TestAutoClose_StatusListOnlyInTheSharedCondition(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "finding_status_sql.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "autoResolveFromSQL") {
			t.Errorf("%s uses autoResolveFromSQL: use autoCloseableSQL to close, stillOpenSQL to read", f)
		}
	}
}

// The general status write takes any closed status, so only the finding service
// may use it, for a person's act. A rule of the platform closes through a
// statement of its own (TestAutoClose_EveryRuleRespectsKeepOpen).
func TestAutoClose_GeneralStatusWriteIsAPersons(t *testing.T) {
	allowed := map[string]bool{
		"finding/status_effects.go":        true, // moveStatusBatch, called for a person's status change
		"finding/vulnerability_service.go": true, // the steps of a person's bulk change
	}
	call := regexp.MustCompile(`\.(UpdateStatusBatch|UpdateStatusBatchFrom|MoveStatusBatch|AcceptUntil)\(`)
	err := filepath.WalkDir("../../app", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if rel := filepath.ToSlash(strings.TrimPrefix(p, "../../app/")); call.Match(src) && !allowed[rel] {
			t.Errorf("%s writes a finding status through the general write: a rule that closes findings needs its own statement with autoCloseableSQL", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
