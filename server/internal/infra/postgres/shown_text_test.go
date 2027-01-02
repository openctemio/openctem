package postgres

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestShown(t *testing.T) {
	for _, src := range []any{`Found setPassword("sunflower") here`, []byte(`Found setPassword("sunflower") here`)} {
		var title string
		if err := shown(&title).Scan(src); err != nil {
			t.Fatal(err)
		}
		if title != `Found setPassword("[REDACTED]") here` {
			t.Errorf("%T: got %q", src, title)
		}
	}
	title := "before"
	if err := shown(&title).Scan(nil); err != nil || title != "" {
		t.Errorf("NULL: %q, %v", title, err)
	}
	if err := shown(&title).Scan(3); err == nil {
		t.Error("a number was taken as a text")
	}
}

// SECURITY: a row that is read for somebody (a list, a figure, a notice) takes
// what the scanner said through shown(). Each file that selects the title, the
// message, the description or the recommendation of a finding is counted here: how
// many lines select one and how many reads are hidden. A file with other numbers
// fails: read the text into shown(&row.Title), then correct the count.
func TestFindingWords_AreReadThroughShown(t *testing.T) {
	type entry struct {
		selects, shown int
		why            string // why some are not hidden
	}
	listed := map[string]entry{
		"ai_answer_repository.go":                {2, 1, "one is a search"},
		"ai_check_groups.go":                     {2, 2, ""},
		"ai_check_reads.go":                      {5, 4, "one is the expression itself"},
		"approval_batch_repository.go":           {1, 1, ""},
		"asset_group_repository.go":              {1, 1, ""},
		"asset_merge_findings.go":                {3, 0, "a fingerprint, hands no text out"},
		"asset_risk_queue_repository.go":         {1, 1, ""},
		"branch_repository.go":                   {2, 1, "two halves of one list"},
		"ci_run_repository.go":                   {1, 1, ""},
		"component_repository.go":                {2, 1, "one is the inner query"},
		"dashboard_repository.go":                {3, 3, ""},
		"dashboard_widget_repository.go":         {1, 1, ""},
		"finding_closure_proposal_repository.go": {2, 2, ""},
		"finding_correlation_repository.go":      {1, 1, ""},
		"finding_duplicate_candidates.go":        {1, 1, ""},
		"finding_group_repository.go":            {1, 1, ""},
		"finding_issue_link_repository.go":       {1, 1, ""},
		"finding_package_fix.go":                 {1, 1, ""},
		"finding_rule_facts.go":                  {1, 0, "compared with a rule; the test of a rule hides it in its answer"},
		"finding_text_check.go":                  {4, 0, "checks whether a text hides a value, hands no text out"},
		"info_reclassify_repository.go":          {1, 0, "picks the kind of a finding"},
		"ingest_receipt_read.go":                 {1, 2, "the other is the title kept on the receipt"},
		"ioc_repository.go":                      {2, 2, ""},
		"notification_facts_repository.go":       {1, 0, "goes into a notice, which hides it"},
		"remediation_claim.go":                   {1, 1, ""},
		"remediation_suggestion_repository.go":   {2, 4, "two more are stored suggestions"},
		"remediation_task_query_repository.go":   {2, 2, ""},
		"remediation_task_repository.go":         {2, 1, "one is the expression itself"},
		"softwarematch_repository.go":            {2, 0, "writes the title"},
		"support_read_repository.go":             {2, 1, "one is a search"},
		"suppression_apply.go":                   {1, 1, ""},
		"web_endpoint_path_repository.go":        {2, 1, "one is the inner query"},
	}
	findings := regexp.MustCompile(`(?:FROM|JOIN)\s+findings\b`)
	words := regexp.MustCompile(`\b(?:f|findings)\.(?:title|message|description|recommendation)\b|\bc\.message\b|FindingDisplayTitleSQL|findingMessageSQL|aiCheckTitle`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !findings.Match(b) {
			continue
		}
		var selects, hidden int
		for _, line := range strings.Split(string(b), "\n") {
			if s := strings.TrimSpace(line); strings.HasPrefix(s, "//") || strings.HasPrefix(s, "--") {
				continue
			}
			if words.MatchString(line) {
				selects++
			}
			hidden += strings.Count(line, "shown(&")
		}
		want := listed[name]
		if selects != want.selects || hidden != want.shown {
			t.Errorf("%s: %d lines select words of a finding and %d reads hide them, listed %d and %d: read them into shown()",
				name, selects, hidden, want.selects, want.shown)
		}
		seen[name] = true
	}
	for name := range listed {
		if !seen[name] {
			t.Errorf("%s no longer reads findings: take it off the list", name)
		}
	}
}
