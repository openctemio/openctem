package handler

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
)

// Every tool that changes data has a class, written down in one table; only
// what stays inside (work on findings that can be put back, pentest drafts)
// is not held to the limit of what reaches a target or a ticket.
func TestActClass_EveryChangingToolHasOne(t *testing.T) {
	tools := changingTools(newFullMCP())
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
		class, ok := mcpActClasses[tool.Name]
		if !ok {
			t.Errorf("%s changes data and has no class in mcpActClasses", tool.Name)
		}
		if class != actWork {
			continue
		}
		groups := tool.Acts
		if g, known := aiact.GroupOf(tool.actPerm()); known {
			groups = append(slices.Clone(groups), g)
		}
		for _, g := range groups {
			if !slices.Contains([]aiact.Group{aiact.GroupComment, aiact.GroupStatus, aiact.GroupRequest, aiact.GroupFix, aiact.GroupPentestDraft}, g) {
				t.Errorf("%s is classed as work on findings and does %q", tool.Name, g)
			}
		}
	}
	for name := range mcpActClasses {
		if !slices.Contains(names, name) {
			t.Errorf("mcpActClasses names %s, which is no changing tool", name)
		}
	}
	if classOfAct("a_tool_nobody_placed") != actOther {
		t.Error("a tool without a class must be held to the limit of what reaches outside")
	}
}

// Work on findings has no limit of an hour by default: a long list goes on.
func TestActLimit_WorkPassesAThousand(t *testing.T) {
	b := newManyBench(t, 1)
	for i := range 1000 {
		if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids...)); isErr {
			t.Fatalf("call %d: %s", i+1, text)
		}
	}
}

// refusedAct is the error of a call the server did not let run.
func refusedAct(t *testing.T, res map[string]any) (out struct {
	Say   string `json:"say"`
	Error struct {
		Code      string       `json:"code"`
		Message   string       `json:"message"`
		Retryable bool         `json:"retryable"`
		Wait      int          `json:"retry_after_seconds"`
		Limit     *changeLimit `json:"change_limit"`
		ChangeAt  string       `json:"change_at"`
	} `json:"error"`
}) {
	t.Helper()
	var wire map[string]any
	blob, _ := json.Marshal(map[string]any{"result": res})
	_ = json.Unmarshal(blob, &wire)
	text, _ := resultText(wire)
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return out
}
