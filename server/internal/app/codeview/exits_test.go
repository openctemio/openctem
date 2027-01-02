package codeview_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// SECURITY: code of a finding leaves only through this package. A line that
// takes it from a finding, or masks code by itself, is counted here; a file
// with more or fewer such lines than listed fails. A new way out reads the code
// with For (or ForSubject) and needs no entry.
func TestFindingCode_LeavesOnlyThroughCodeview(t *testing.T) {
	getter := regexp.MustCompile(`\.(?:Snippet|ContextSnippet|FixCode|RelatedLocations|Stacks|Attachments|DataFlows|FixRegex)\(\)|codesecret\.(?:Mask|Received)\b`)
	// What goes to a reader of this package on the same line.
	through := regexp.MustCompile(`codeview\.For\([^()]*\)\.(?:Snippet|Context)\(\)|` +
		`\b(?:code|read|b\.read|p\.read)\.(?:Snippet|Context)\(\)|` +
		`\b(?:code\.Text|toFixRegexResponse|convertDataFlowsToResponse|readable(?:Locations|Stacks|Attachments))\(.*`)

	type entry struct {
		lines int
		why   string
	}
	listed := map[string]entry{
		"cmd/ai-check-eval/ask.go":                             {2, "made-up cases of the evaluation: a yes/no and the names to mask"},
		"internal/app/aieval/set.go":                           {1, "made-up cases, asks only whether there is some"},
		"internal/app/aievidence/compose.go":                   {1, "masks tool text; file code goes through the reader"},
		"internal/app/aiprompt/aiprompt.go":                    {1, "masks again what was read through this package"},
		"internal/app/aiquestion/flow.go":                      {2, "asks which flows there are, counts stored lines"},
		"internal/app/aitriage/check_question.go":              {1, "asks only whether there is some"},
		"internal/app/findingdetails/findingdetails.go":        {2, "asks whether there is code; the name of a place"},
		"internal/app/findingdetails/secret.go":                {6, "the lines of a secret finding with the value hidden"},
		"internal/app/ingest/processor_findings.go":            {3, "checks before storing"},
		"internal/app/ingest/secret_redact.go":                 {1, "masks what is received"},
		"internal/infra/http/handler/vulnerability_handler.go": {1, "asks whether there is a data flow"},
		"internal/infra/postgres/finding_repository.go":        {9, "storage"},
		"pkg/domain/vulnerability/data_flow.go":                {2, "joins stored steps; the handler and the ticket read them through this package"},
		"pkg/domain/vulnerability/finding_source_record.go":    {1, "copies it for storage"},
		"pkg/domain/vulnerability/taint_source.go":             {1, "a hash, hands no text out"},
	}

	root := filepath.Join("..", "..", "..")
	found := map[string][]int{}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/app/codeview/") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") || strings.HasPrefix(line, "func ") && !strings.Contains(line, "return") {
					continue
				}
				if getter.MatchString(through.ReplaceAllString(line, "")) {
					found[rel] = append(found[rel], i+1)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel, lines := range found {
		if len(lines) != listed[rel].lines {
			t.Errorf("%s: %d lines take or mask code of a finding (lines %v), %d listed: read it with codeview.For", rel, len(lines), lines, listed[rel].lines)
		}
	}
	for rel, e := range listed {
		if e.lines > 0 && len(found[rel]) == 0 {
			t.Errorf("%s no longer takes code of a finding: take it off the list", rel)
		}
	}
}
