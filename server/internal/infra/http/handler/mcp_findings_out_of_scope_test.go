package handler

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// list_findings passes out_of_scope to the findings list's own parser, which
// refuses unknown values, and its schema tells a polling client to send it.
func TestMCPListFindingsOutOfScopeArg(t *testing.T) {
	strict := filterspec.Options{Unknown: filterspec.UnknownStrict}
	for _, v := range []string{"exclude", "only", "Include"} {
		q, err := findingListArgs{OutOfScope: v}.values()
		if err != nil {
			t.Fatal(err)
		}
		if q.Get("out_of_scope") != strings.ToLower(v) {
			t.Fatalf("values = %v", q)
		}
		if _, err := filterspec.ParseValues(q, vulnerability.FindingFields, strict); err != nil {
			t.Fatalf("the findings registry refused out_of_scope=%s: %v", v, err)
		}
	}
	bad, _ := findingListArgs{OutOfScope: "yes"}.values()
	if _, err := filterspec.ParseValues(bad, vulnerability.FindingFields, strict); err == nil || !strings.Contains(err.Error(), "out_of_scope") {
		t.Fatalf("an unknown value must be refused, got %v", err)
	}
	if !strings.Contains(mcpFindingListSchema, `"out_of_scope"`) || !strings.Contains(mcpFindingListSchema, "To poll for changes also send out_of_scope=include") {
		t.Fatal("the list_findings schema does not tell a polling client about out_of_scope")
	}
}
