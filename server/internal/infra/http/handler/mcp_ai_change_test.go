package handler

import "testing"

// Every tool that changes something is either recorded when its change runs
// at once, or listed with the reason it is not (docs/specs/ai-acts.md).
func TestAIChange_EveryChangingToolIsRecordedOrListed(t *testing.T) {
	changing := map[string]bool{}
	for _, tool := range changingTools(newFullMCP()) {
		changing[tool.Name] = true
		_, recorded := mcpRecordedChanges[tool.Name]
		why, listed := mcpUnrecordedChanges[tool.Name]
		switch {
		case recorded == listed:
			t.Errorf("%s: recorded %t, listed %t; it must be exactly one", tool.Name, recorded, listed)
		case listed && why == "":
			t.Errorf("%s: listed without a reason", tool.Name)
		}
	}
	for name := range mcpRecordedChanges {
		if !changing[name] {
			t.Errorf("%s is recorded but is no changing tool", name)
		}
	}
	for name := range mcpUnrecordedChanges {
		if !changing[name] {
			t.Errorf("%s is listed but is no changing tool", name)
		}
	}
}
