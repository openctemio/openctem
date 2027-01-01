package handler

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
)

// Every tool that changes something belongs to a kind of work, can describe
// itself on the page where the person confirms it, and takes the id of that
// confirmation.
func TestEveryChangeCanBeAsked(t *testing.T) {
	n := 0
	for _, tool := range newFullMCP().tools {
		if !tool.changes() {
			continue
		}
		n++
		if way := aiact.DecideAct(aiact.Settings{}, tool.actPerm(), aiact.Facts{}, tool.Acts...); way == aiact.WayNever {
			t.Errorf("%s: no kind of work allows %s", tool.Name, tool.actPerm())
		}
		if (tool.prepare == nil) == (tool.plan == nil) || !slices.Contains(schemaProperties(tool.InputSchema), "confirmation_id") {
			t.Errorf("%s cannot ask", tool.Name)
		}
	}
	if n < 5 {
		t.Errorf("only %d tools change something: the test checks too little", n)
	}
}

func TestScopesToAskFor(t *testing.T) {
	wide, work, comment := mcpoauth.ScopeWrite, mcpoauth.ScopeWork, mcpoauth.ScopeFindingsComment
	for name, c := range map[string]struct {
		offered []string
		want    mcpoauth.Scope
	}{
		"nothing chosen":         {nil, wide},
		"offered":                {[]string{string(work)}, work},
		"only the older offered": {[]string{string(comment)}, comment},
	} {
		if got := scopesToAskFor(c.offered, "findings:comment", true); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A request another person decides runs at once with its own, narrower scope.
	if got := scopesToAskFor(nil, "findings:request", false); len(got) != 1 || got[0] != mcpoauth.ScopeFindingsPropose {
		t.Errorf("filing a request: %v", got)
	}
	// Where the organization keeps "work for you", work on findings has a scope
	// of its own.
	for _, c := range []struct {
		offered []string
		want    mcpoauth.Scope
	}{
		{nil, wide},
		{[]string{"mcp:findings.work", string(wide)}, wide},
		{[]string{"mcp:findings.work", string(work)}, "mcp:findings.work"},
		{[]string{string(wide), string(work)}, wide},
	} {
		if got := scopesToAskFor(c.offered, "findings:status", true); len(got) != 1 || got[0] != c.want {
			t.Errorf("work on findings with %v offered: %v, want %s", c.offered, got, c.want)
		}
	}
	if got := scopesToAskFor(nil, "findings:delete", true); len(got) != 1 || got[0] != wide {
		t.Errorf("deleting: %v", got)
	}
	if got := scopesToAskFor(nil, "findings:read", false); len(got) != 1 || got[0] != mcpoauth.ScopeFindingsRead {
		t.Errorf("reading: %v", got)
	}
}

func TestMergeActNotice(t *testing.T) {
	stored := &notificationdom.Message{Code: "mcp.acted", Params: map[string]any{"app": "Helper", "fixed": float64(3), "withdrawn": float64(1)}}
	m, title, body, err := mergeActNotice(stored, actNotice("Helper", 1, 0))
	if err != nil || noticeCount(m, noticeFixed) != 4 || noticeCount(m, noticeWithdrawn) != 1 || title != "Helper made changes for you" ||
		body != "Findings reported as fixed: 4. Requests withdrawn: 1." {
		t.Errorf("%v %q %q %v", m, title, body, err)
	}
	if _, _, _, err := mergeActNotice(&notificationdom.Message{Code: "other"}, stored); err == nil {
		t.Error("two different notices were merged")
	}
}
