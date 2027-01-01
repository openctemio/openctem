package handler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/redis"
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

// The narrowest scope that gives what is missing, among those the organization
// offers; a wide one on its list stands for the narrower ones inside it.
func TestScopesToAskFor(t *testing.T) {
	const comment, work, onFindings, wide = "mcp:findings.comment", "mcp:work", "mcp:findings.work", "mcp:write"
	for name, c := range map[string]struct {
		offered []string
		needs   []string
		want    string
	}{
		"a comment":                              {nil, []string{"findings:comment"}, comment},
		"a comment, only everyday work listed":   {[]string{work}, []string{"findings:comment"}, comment},
		"a comment, only the wide one listed":    {[]string{wide}, []string{"findings:comment"}, comment},
		"a request":                              {nil, []string{"findings:write or findings:request"}, "mcp:findings.propose"},
		"a fix":                                  {nil, []string{"findings:fix_apply"}, work},
		"a status":                               {nil, []string{"findings:status"}, onFindings},
		"a status, everyday work listed too":     {[]string{onFindings, work}, []string{"findings:status"}, onFindings},
		"a status, not offered":                  {[]string{work}, []string{"findings:status"}, ""},
		"deleting":                               {nil, []string{"findings:delete"}, wide},
		"a draft":                                {nil, []string{"pentest:findings:write"}, "mcp:pentest.draft"},
		"reading":                                {nil, []string{"findings:read"}, "mcp:findings.read"},
		"two rights one scope gives":             {nil, []string{"findings:comment", "findings:fix_apply"}, work},
		"two rights, a narrow scope for each":    {[]string{comment, onFindings}, []string{"findings:comment", "findings:status"}, comment + " " + onFindings},
		"two rights, one of them there already":  {nil, []string{"assets:read", "findings:status"}, onFindings},
		"approving, which no application may do": {nil, []string{"findings:approve"}, ""},
	} {
		ctx := connectionWith(t, &mcpoauthapp.Principal{HeldAll: true}, c.offered, "assets:read")
		if got := mcpoauth.Join(scopesToAskFor(ctx, c.needs...)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// What the person does not hold is not asked for.
	ctx := connectionWith(t, &mcpoauthapp.Principal{Held: []string{"findings:request"}}, nil)
	if got := scopesToAskFor(ctx, "findings:status", "findings:write or findings:request"); mcpoauth.Join(got) != "mcp:findings.propose" {
		t.Errorf("a right the person lacks: %v", got)
	}
}

func TestMemoryActCounter(t *testing.T) {
	c := newMemoryActCounter(2, time.Hour)
	ask := func(key string) bool {
		r, err := c.Allow(context.Background(), key)
		return err == nil && r.Allowed
	}
	if first, second, third := ask("a"), ask("a"), ask("a"); !first || !second || third || !ask("b") {
		t.Error("two in the window, for each application on its own")
	}
	c.seen["a"][0] = time.Now().Add(-2 * time.Hour)
	if !ask("a") || ask("a") {
		t.Error("one that is older than the window counts no more")
	}
}

type brokenCounter struct{}

func (brokenCounter) Allow(context.Context, string) (*redis.MiddlewareRateLimitResult, error) {
	return nil, errors.New("down")
}

func TestChangesOfOneApplicationHaveALimit(t *testing.T) {
	h, ctx := newFullMCP(), context.Background()
	p := func(client string) *mcpoauthapp.Principal {
		return &mcpoauthapp.Principal{TenantID: "t", UserID: "u", ClientID: client}
	}
	spend := func(ctx context.Context, p *mcpoauthapp.Principal) *mcpError {
		return h.spendAct(context.WithValue(ctx, middleware.MCPPrincipalKey, p), p.TenantID, p.UserID)
	}
	for i := range MCPActsPerHour {
		if e := spend(ctx, p("a")); e != nil {
			t.Fatalf("change %d: %+v", i+1, e)
		}
	}
	if e := spend(ctx, p("a")); e == nil || e.Code != mcpErrRateLimited || !strings.Contains(e.Message, "nothing was changed") {
		t.Errorf("one more than the limit: %+v", e)
	}
	if e := spend(ctx, p("b")); e != nil {
		t.Errorf("another application: %+v", e)
	}
	// What cannot be counted does not run.
	h.SetActLimits(brokenCounter{}, brokenCounter{})
	if e := spend(ctx, p("c")); e == nil || e.Code != mcpErrUnavailable {
		t.Errorf("no counter: %+v", e)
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
