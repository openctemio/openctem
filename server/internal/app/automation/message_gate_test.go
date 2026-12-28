package automation

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// checkMessageFindings looks at the findings stepSubjects names: "finding"
// and "finding_id". A message can write only the event values listed in
// placeholders.go. When a new one is, or lists, findings, teach stepSubjects
// to read it first, then add it here.
func TestMessageNamesNoFindingTheGateDoesNotRead(t *testing.T) {
	read := []string{"finding", "finding_id"}
	other := []string{
		"asset", "asset_count", // names and counts of assets
		"changes",                                            // the old and new status
		"scan",                                               // ids, status and the number of findings of one scan run
		"false_positive_likelihood", "false_positive_reason", // AI triage, always with finding_id
		"business_impact", "error_message", "event_type", "exploitability", "exploitability_details",
		"internet_facing", "internet_facing_count", "needs_review", "priority_rank", "risk_score",
		"severity_assessment", "severity_justification", "summary", "triage_id", "truncated", "validation_warnings",
	}
	names := append(slices.Collect(maps.Keys(triggerObjects)), triggerValues...)
	for _, n := range names {
		if !slices.Contains(read, n) && !slices.Contains(other, n) {
			t.Errorf("a message can now write trigger.%s: does it hold findings? See the comment of this test", n)
		}
	}
	for object, fields := range triggerObjects {
		for _, f := range fields {
			if object != "finding" && strings.Contains(f, "finding") && f != "total_findings" {
				t.Errorf("a message can now write trigger.%s.%s: does it hold findings?", object, f)
			}
		}
	}
}
