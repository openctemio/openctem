package handler

import (
	"strings"
	"testing"
)

// A call of a name that is no tool is a result the model reads, with the
// nearest name among the tools this person can use.
func TestAnUnknownToolNamesTheNearestOneThePersonCanUse(t *testing.T) {
	h := newFullMCP()
	h.ListEveryTool()
	ask := func(perms []string, name string) (map[string]any, string) {
		res, _ := wtRequest(t, h, true, perms, callBody(name, `{}`))["result"].(map[string]any)
		if res == nil {
			t.Fatalf("%s: no result", name)
		}
		out, text, isErr := answerOf(t, res)
		fault, _ := out["error"].(map[string]any)
		if !isErr || out["state"] != "nothing_changed" || fault["code"] != "unknown_tool" || fault["retryable"] != false {
			t.Errorf("%s: %s", name, text)
		}
		say, _ := out["say"].(string)
		if !strings.HasPrefix(say, "NOT DONE. There is no tool with this name.") || len([]rune(say)) > 200 {
			t.Errorf("%s: say %q", name, say)
		}
		return out, say
	}

	if _, say := ask(everyPerm(h), "list_findings_now"); !strings.Contains(say, " list_findings.") {
		t.Errorf("say %q", say)
	}
	// A tool this person may not use is not named to them.
	out, _ := ask([]string{"assets:read"}, "list_findings_now")
	for i := range h.tools {
		tool := &h.tools[i]
		if tool.Name == "list_findings" && strings.Contains(out["say"].(string)+out["next"].(string), tool.Name) {
			t.Errorf("named a tool the person cannot use: %v", out)
		}
	}
	// Nothing near: no name, and the name asked for is not echoed.
	if out, say := ask(everyPerm(h), "zzz_qqq"); strings.Contains(say, "nearest") || strings.Contains(say+out["next"].(string), "zzz") {
		t.Errorf("%v", out)
	}
}
