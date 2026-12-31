package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
)

// Every tool that changes data has a class, written down in one table; only
// work on findings that can be put back is left out of the acts' limits.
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
			if !slices.Contains([]aiact.Group{aiact.GroupComment, aiact.GroupStatus, aiact.GroupRequest, aiact.GroupFix}, g) {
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
		t.Error("a tool without a class must be counted")
	}
}

// Work on findings is not stopped by the limits of acts: a long list goes on.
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
		Code      string `json:"code"`
		Message   string `json:"message"`
		Retryable bool   `json:"retryable"`
		Wait      int    `json:"retry_after_seconds"`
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

// Every other act keeps 100 an hour, and the refusal says how long to wait.
func TestActLimit_OtherKeepsItsLimit(t *testing.T) {
	b := newManyBench(t, 1)
	perms := []string{"findings:read", "findings:fix_apply"}
	ctx, tool := b.ctx(perms), newFullMCP().toolNamed("report_fix")
	args := json.RawMessage(`{"finding_ids":["` + b.ids[0] + `"],"note":"patched"}`)
	for i := range 101 {
		res, run := b.h.beforeAct(httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", nil), tool, wtTenant, args)
		if i < 100 {
			if run == nil {
				t.Fatalf("call %d: %+v", i+1, refusedAct(t, res))
			}
			continue
		}
		if run != nil {
			t.Fatal("the 101st act of the hour ran")
		}
		out := refusedAct(t, res)
		if out.Error.Code != mcpErrRateLimited || !out.Error.Retryable || out.Error.Wait < 3500 || out.Error.Wait > 3600 ||
			!strings.Contains(out.Error.Message, "go on with the rest") || strings.Contains(out.Say+out.Error.Message, "later") {
			t.Errorf("%+v", out)
		}
	}
}

// A call of 200 counts 200 records, and the refusal over them says how long to wait.
func TestActLimit_ACallCountsItsRecords(t *testing.T) {
	b := newManyBench(t, 200)
	b.h.SetActRecordLimit(newMemoryActCounter(201, time.Hour))
	if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids...)); isErr {
		t.Fatal(text)
	}
	if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids[:2]...)); !isErr || !strings.Contains(text, `"retry_after_seconds"`) {
		t.Fatalf("two with one left: %s", text)
	}
	if _, text, isErr := b.call(t, bulkPerms, b.args(b.ids[0])); isErr {
		t.Fatalf("one with one left: %s", text)
	}
}
