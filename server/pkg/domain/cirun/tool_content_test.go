package cirun

import (
	"fmt"
	"strings"
	"testing"
)

// The content of a run's tool is a bounded, sorted union of what its reports
// declared, in one form whatever the order or the spelling.
func TestSanitizeTools_Content(t *testing.T) {
	a := ToolContent{Name: "Rules A", SHA256: strings.Repeat("AB", 32)}
	b := ToolContent{Name: "rules-b", Version: "1.2.0"}
	one := SanitizeTools([]ToolLabel{{Name: "semgrep", Content: []ToolContent{a}}, {Name: "Semgrep", Content: []ToolContent{b, a}}})
	two := SanitizeTools([]ToolLabel{{Name: "semgrep", Content: []ToolContent{b, a, {Name: "!!"}}}})
	if len(one) != 1 || len(one[0].Content) != 2 || fmt.Sprint(one) != fmt.Sprint(two) {
		t.Fatalf("content depends on the order: %+v / %+v", one, two)
	}
	if got := one[0].Content[1]; got.Name != "rulesa" || got.SHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("content not in the stored form: %+v", got)
	}
	many := make([]ToolContent, 0, 40)
	for i := range 40 {
		many = append(many, ToolContent{Name: fmt.Sprintf("r%d", i)})
	}
	if got := SanitizeTools([]ToolLabel{{Name: "semgrep", Content: many}}); len(got[0].Content) != maxToolContent {
		t.Fatalf("%d content releases stored, want at most %d", len(got[0].Content), maxToolContent)
	}
}
