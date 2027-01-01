package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// limitBench asks the server about changes of one application, on a clock of
// its own. Nothing is changed: only the decision before the change runs.
type limitBench struct {
	h      *MCPHandler
	now    time.Time
	limits map[string]int
	p      mcpoauthapp.Principal
	told   []notificationdom.NotificationParams
}

func newLimitBench(limits map[string]int) *limitBench {
	b := &limitBench{h: newFullMCP(), now: time.Unix(time.Now().Unix()/3600*3600, 0), limits: limits,
		p: mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, ClientID: "c1", ClientName: "Helper", HeldAll: true,
			Scopes: []mcpoauth.Scope{mcpoauth.ScopeWrite}, RunsAtOnce: true}}
	b.h.webBase = "https://console.example.com"
	b.h.acts.Notifier = b
	b.h.SetChangeQuota(redis.NewMemoryQuota(func() time.Time { return b.now }))
	return b
}

func (b *limitBench) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	b.told = append(b.told, p)
	return nil
}

func (b *limitBench) ctx() context.Context {
	perms := append(everyPerm(b.h), string(permission.FindingsBulkUpdate))
	p := b.p
	p.Permissions = perms
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, p.TenantID)
	ctx = context.WithValue(ctx, middleware.UserIDKey, p.UserID)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, mcpPolicyKey{}, tenant.MCPSettings{ActsLimits: b.limits})
	return context.WithValue(ctx, middleware.MCPPrincipalKey, &p)
}

type limitAnswer struct {
	Code, Message, ChangeAt string
	Retryable               bool
	Wait                    int
	Limit                   *actLimit
}

// ask returns nil when the change may run now.
func (b *limitBench) ask(t *testing.T, tool *mcpTool, args string) *limitAnswer {
	t.Helper()
	res, run := b.h.beforeAct(httptest.NewRequestWithContext(b.ctx(), http.MethodPost, "/api/v1/mcp", nil), tool, b.p.TenantID, json.RawMessage(args))
	if run != nil {
		return nil
	}
	e := refusedAct(t, res).Error
	return &limitAnswer{Code: e.Code, Message: e.Message, ChangeAt: e.ChangeAt, Retryable: e.Retryable, Wait: e.Wait, Limit: e.Limit}
}

// fix asks to report n findings as fixed, which can reach a target or a ticket.
func (b *limitBench) fix(t *testing.T, n int) *limitAnswer {
	t.Helper()
	return b.ask(t, b.h.toolNamed("report_fix"), `{"finding_ids":[`+someFindings(n)+`],"note":"patched"}`)
}

// status asks to change n findings, which stays inside.
func (b *limitBench) status(t *testing.T, n int) *limitAnswer {
	t.Helper()
	entries := make([]string, n)
	for i := range n {
		entries[i] = fmt.Sprintf(`{"finding_id":%q,"status":"confirmed","reason":"seen"}`, shared.NewID())
	}
	return b.ask(t, b.h.toolNamed("update_findings"), `{"changes":[`+strings.Join(entries, ",")+`]}`)
}

func someFindings(n int) string {
	ids := make([]string, n)
	for i := range n {
		ids[i] = fmt.Sprintf("%q", shared.NewID())
	}
	return strings.Join(ids, ",")
}

func (b *limitBench) left(t *testing.T, l tenant.ActsLimit) int {
	t.Helper()
	ctx := b.ctx()
	got := b.h.changeLimits(ctx, middleware.GetMCPPrincipal(ctx))[l]
	if got == nil || got.Left == nil {
		t.Fatalf("%s has no count: %+v", l, got)
	}
	return *got.Left
}

func wantLimited(t *testing.T, when string, e *limitAnswer, words ...string) {
	t.Helper()
	if e == nil || e.Code != mcpErrRateLimited {
		t.Fatalf("%s: not refused by a limit: %+v", when, e)
	}
	for _, w := range words {
		if !strings.Contains(e.Message, w) {
			t.Errorf("%s: no %q in %q", when, w, e.Message)
		}
	}
}

func wantRuns(t *testing.T, when string, e *limitAnswer) {
	t.Helper()
	if e != nil {
		t.Fatalf("%s: %+v", when, e)
	}
}

// By default one application reports 1,000 findings an hour as fixed for one
// person, however many calls it makes of them; then it waits.
func TestChangesOfOneApplicationHaveALimit(t *testing.T) {
	b := newLimitBench(nil)
	for i := range 1000 {
		if e := b.fix(t, 1); e != nil {
			t.Fatalf("fix %d: %+v", i+1, e)
		}
	}
	e := b.fix(t, 1)
	wantLimited(t, "1001", e, "Nothing was changed", "1000 findings an hour", "0 are left now")
	if !e.Retryable || e.Wait < 3600 || e.Wait > 3660 || e.Limit == nil || e.Limit.Limit != 1000 || *e.Limit.Left != 0 || e.Limit.MoreFrom == "" {
		t.Errorf("%+v %+v", e, e.Limit)
	}
	b.p.ClientID = "c2"
	wantRuns(t, "another application", b.fix(t, 1))
	b.p.ClientID, b.p.UserID = "c1", shared.NewID().String()
	wantRuns(t, "another person", b.fix(t, 1))
}

func TestReportFixCountsFindingsNotCalls(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 100})
	wantRuns(t, "60 of 100", b.fix(t, 60))
	if left := b.left(t, tenant.ActsLimitOutside); left != 40 {
		t.Errorf("%d left, want 40", left)
	}
	wantLimited(t, "41 with 40 left", b.fix(t, 41), "40 are left now", "Send 40 now")
	wantRuns(t, "40 with 40 left", b.fix(t, 40))
}

func TestRequestRetestCountsEveryFinding(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 10})
	tool := b.h.requestRetestTool()
	wantRuns(t, "7 of 10", b.ask(t, &tool, `{"finding_ids":[`+someFindings(7)+`]}`))
	wantLimited(t, "4 with 3 left", b.ask(t, &tool, `{"finding_ids":[`+someFindings(4)+`]}`), "3 are left now")
	// Fix reports and re-checks share the limit: both reach the target.
	wantLimited(t, "a fix report", b.fix(t, 4))
	if e := b.ask(t, &tool, `{"finding_ids":["nothing"]}`); e == nil || e.Code != mcpErrInvalidArgument {
		t.Errorf("no finding: %+v", e)
	}
	if left := b.left(t, tenant.ActsLimitOutside); left != 3 {
		t.Errorf("%d left, want 3: a call that cannot be read costs nothing", left)
	}
}

// The refusal says what the tool does: fix reports and re-checks by name,
// everything else that shares their limit as a change.
func TestRefusalSaysWhatTheToolDoes(t *testing.T) {
	const fixes = "report fixes and ask for re-checks on 1 findings"
	for name, want := range map[string]string{"report_fix": fixes, "request_retest": fixes, "a_tool_nobody_placed": "lets this application change 1 findings"} {
		b := newLimitBench(map[string]int{"outside": 1})
		ctx := b.ctx()
		p := middleware.GetMCPPrincipal(ctx)
		if _, e := b.h.spendChange(ctx, p, &mcpTool{Name: name}, 1); e != nil {
			t.Fatalf("%s: %+v", name, e)
		}
		if _, e := b.h.spendChange(ctx, p, &mcpTool{Name: name}, 1); e == nil || !strings.Contains(e.Message, want) {
			t.Errorf("%s: no %q in %+v", name, want, e)
		}
	}
}

func TestPentestDraftsHaveNoHourlyLimit(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 1})
	for range 3 {
		wantRuns(t, "a draft", b.ask(t, b.h.toolNamed("draft_pentest_finding"), draftArgs))
	}
}

func TestUnnamedToolCountsAsOutside(t *testing.T) {
	if got := limitOfAct("a_tool_nobody_placed"); got != tenant.ActsLimitOutside {
		t.Errorf("it counts against %s", got)
	}
}

func TestOrganizationLimitHoldsFromTheNextCall(t *testing.T) {
	b := newLimitBench(nil)
	wantRuns(t, "no limit of an hour", b.status(t, 50))
	b.limits = map[string]int{"work": 60}
	wantLimited(t, "a limit set later knows what was done", b.status(t, 11), "change 60 findings an hour", "10 are left now")
	b.limits = map[string]int{"work": 5}
	wantLimited(t, "lowered below what was done", b.status(t, 1))
	b.limits = map[string]int{"work": 200}
	wantRuns(t, "raised", b.status(t, 11))
}

func TestNoHourlyLimitStillHasTheDay(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 0, "day": 30})
	wantRuns(t, "20 status", b.status(t, 20))
	e := b.fix(t, 11)
	wantLimited(t, "the day counts both kinds together", e, "30 findings a day", "10 are left now")
	if e.Wait < 24*3600 {
		t.Errorf("wait %d s, want a day", e.Wait)
	}
}

func TestDayLimitIsTheOrganizationsChoice(t *testing.T) {
	b := newLimitBench(nil)
	if left := b.left(t, tenant.ActsLimitDay); left != 50_000 {
		t.Errorf("the default of a day: %d", left)
	}
	b.limits = map[string]int{"day": 3}
	wantRuns(t, "3 of 3", b.status(t, 3))
	wantLimited(t, "the fourth", b.status(t, 1), "3 findings a day")
	b.now = b.now.Add(23 * time.Hour)
	wantLimited(t, "23 hours later", b.status(t, 1))
	b.now = b.now.Add(80 * time.Minute)
	wantRuns(t, "a day later", b.status(t, 1))
}

// Without any limit a call is still bounded in size.
func TestAllThreeOffStillHasLastStops(t *testing.T) {
	b := newLimitBench(map[string]int{"work": 0, "outside": 0, "day": 0})
	for range 300 {
		wantRuns(t, "200 in a call", b.status(t, 200))
	}
	if e := b.status(t, 201); e == nil || e.Code != mcpErrInvalidArgument {
		t.Errorf("201 in one call: %+v", e)
	}
	ctx := b.ctx()
	for l, v := range b.h.changeLimits(ctx, middleware.GetMCPPrincipal(ctx)) {
		if !v.NoLimit || v.Left != nil {
			t.Errorf("%s: %+v", l, v)
		}
	}
}

// What a person presses is their own act: it counts against no limit, and a
// used up limit does not stop it.
func TestPressIsNotCounted(t *testing.T) {
	b := newManyBench(t, 1)
	b.asks, b.conf.perms = true, bulkPerms
	b.policy.ActsLimits = map[string]int{"work": 1, "day": 1}
	ctx := b.ctx(bulkPerms)
	p := middleware.GetMCPPrincipal(ctx)
	if _, e := b.h.spendChange(ctx, p, b.h.toolNamed("update_findings"), 1); e != nil {
		t.Fatalf("%+v", e)
	}
	b.call(t, bulkPerms, b.args(b.ids...))
	if b.conf.asked() != 1 {
		t.Fatalf("%d confirmations", b.conf.asked())
	}
	v, err := b.conf.press(b.h)
	if err != nil || resultOf(t, v).Outcome != outcomeDone || len(b.moved) != 1 {
		t.Fatalf("press: %+v, %v, moved %v", v, err, b.moved)
	}
	b.policy.ActsLimits = nil
	if got := b.h.changeLimits(b.ctx(bulkPerms), p)[tenant.ActsLimitDay]; *got.Left != 49_999 {
		t.Errorf("%d left of the day, want 49999", *got.Left)
	}
}

// The time to wait is when the whole call fits, not when one finding does.
func TestRetryTimeIsWhenAllFit(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 100})
	wantRuns(t, "10", b.fix(t, 10))
	b.now = b.now.Add(30 * time.Minute)
	wantRuns(t, "90", b.fix(t, 90))
	if e := b.fix(t, 10); e == nil || e.Wait < 1800 || e.Wait > 1860 {
		t.Errorf("10 fit when the first 10 are an hour old: %+v", e)
	}
	e := b.fix(t, 50)
	if e == nil || e.Wait < 3600 || e.Wait > 3660 {
		t.Fatalf("50 fit when the 90 are an hour old: %+v", e)
	}
	b.now = b.now.Add(time.Duration(e.Wait) * time.Second)
	wantRuns(t, "after the wait it named", b.fix(t, 50))
	// Waiting never helps a call that is larger than the limit.
	if e := b.fix(t, 101); e == nil || e.Retryable || !strings.Contains(e.Message, "at most 100 findings") {
		t.Errorf("more than the limit: %+v", e)
	}
}

func TestDailyRefusalSpendsNothing(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 100, "day": 10})
	wantRuns(t, "8", b.fix(t, 8))
	for range 5 {
		wantLimited(t, "3 with 2 left of the day", b.fix(t, 3), "10 findings a day")
	}
	if hour, day := b.left(t, tenant.ActsLimitOutside), b.left(t, tenant.ActsLimitDay); hour != 92 || day != 2 {
		t.Errorf("%d and %d left, want 92 and 2", hour, day)
	}
}

// A stored value no page can have written is not "no limit".
func TestBadStoredLimitIsTheDefault(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": -1, "day": tenant.MaxActsLimit + 1})
	if hour, day := b.left(t, tenant.ActsLimitOutside), b.left(t, tenant.ActsLimitDay); hour != 1000 || day != 50_000 {
		t.Errorf("%d and %d left", hour, day)
	}
}

// countingQuota sums what was counted and refuses nothing.
type countingQuota struct{ n int }

func (c *countingQuota) Take(ctx context.Context, n int, windows ...redis.QuotaWindow) (redis.QuotaResult, error) {
	c.n += n
	return redis.NewMemoryQuota(time.Now).Take(ctx, n, windows...)
}

type brokenQuota struct{}

func (brokenQuota) Take(context.Context, int, ...redis.QuotaWindow) (redis.QuotaResult, error) {
	return redis.QuotaResult{}, errors.New("down at 192.0.2.10")
}

func TestUncountableChangeIsRefused(t *testing.T) {
	b := newLimitBench(nil)
	b.h.SetChangeQuota(brokenQuota{})
	if e := b.fix(t, 1); e == nil || e.Code != mcpErrUnavailable || !e.Retryable || strings.Contains(e.Message, "192.0.2.10") {
		t.Errorf("%+v", e)
	}
	b.limits = map[string]int{"outside": 0, "day": 0}
	wantRuns(t, "there is no limit to hold", b.fix(t, 1))
}

func TestLimitOfOneTenantIsNotAnothers(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 5})
	wantRuns(t, "5 of 5", b.fix(t, 5))
	wantLimited(t, "the sixth", b.fix(t, 1))
	b.p.TenantID = shared.NewID().String()
	wantRuns(t, "the same person and application in another organization", b.fix(t, 5))
}

// Only who may change the limit is shown where; the others are told who can.
func TestRefusalNamesWhoMayChange(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 1})
	wantRuns(t, "the first", b.fix(t, 1))
	e := b.fix(t, 1)
	wantLimited(t, "an administrator", e, "The user may change this limit at https://console.example.com"+pathAIActs)
	if !strings.HasPrefix(e.ChangeAt, "https://console.example.com"+pathAIActs) {
		t.Errorf("link %q", e.ChangeAt)
	}
	b.p.HeldAll = false
	e = b.fix(t, 1)
	wantLimited(t, "a member", e, "An administrator of the organization can change this limit")
	if e.ChangeAt != "" || strings.Contains(e.Message, pathAIActs) {
		t.Errorf("a member gets the link: %+v", e)
	}
}

func TestLimitNoticeIsOnePerHour(t *testing.T) {
	b := newLimitBench(map[string]int{"outside": 2})
	wantRuns(t, "2 of 2", b.fix(t, 2))
	if len(b.told) != 0 {
		t.Fatal("told before the limit")
	}
	for range 20 {
		wantLimited(t, "over", b.fix(t, 1))
	}
	if len(b.told) != 1 {
		t.Fatalf("%d notices, want 1", len(b.told))
	}
	n := b.told[0]
	if n.TenantID.String() != wtTenant || n.AudienceID == nil || n.AudienceID.String() != wtUser || n.Audience != notificationdom.AudienceUser ||
		n.URL != pathAIActs || n.Message.Code != "mcp.limit_reached_fixes" || n.Message.Params["app"] != "Helper" {
		t.Errorf("%+v %+v", n, n.Message)
	}
	b.p.HeldAll = false
	b.now = b.now.Add(62 * time.Minute)
	wantRuns(t, "an hour later", b.fix(t, 2))
	wantLimited(t, "over again", b.fix(t, 1))
	if len(b.told) != 2 || b.told[1].URL == pathAIActs {
		t.Errorf("%d notices, the last to %q", len(b.told), b.told[len(b.told)-1].URL)
	}

	// A newer one takes the place of the unread one; what the application did
	// for the person is another notice and stays.
	newer := limitNotice("Helper", "mcp.limit_reached_day", 9, b.now)
	if m, title, _, err := n.ListMerge(n.Message, newer); err != nil || m != newer || title != "Helper paused changes" {
		t.Errorf("%v %q %v", m, title, err)
	}
	for _, other := range []*notificationdom.Message{nil, actNotice("Helper", 1, 0)} {
		if _, _, _, err := n.ListMerge(other, newer); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%+v was replaced: %v", other, err)
		}
	}
	if _, _, _, err := mergeActNotice(n.Message, actNotice("Helper", 1, 0)); err == nil {
		t.Error("the notice of a limit was replaced by what the application did")
	}
}

// The notice names what was paused by the rule of the refusal.
func TestLimitNoticeSaysWhatWasPaused(t *testing.T) {
	for _, c := range []struct{ limit, tool, code, title string }{
		{"outside", "report_fix", "mcp.limit_reached_fixes", "Helper paused fix reports and re-checks"},
		{"outside", "request_retest", "mcp.limit_reached_fixes", "Helper paused fix reports and re-checks"},
		{"outside", "a_tool_nobody_placed", "mcp.limit_reached_changes", "Helper paused changes"},
		{"work", "update_findings", "mcp.limit_reached_changes", "Helper paused changes"},
		{"day", "report_fix", "mcp.limit_reached_day", "Helper paused changes"},
	} {
		b := newLimitBench(map[string]int{c.limit: 1})
		ctx := b.ctx()
		p := middleware.GetMCPPrincipal(ctx)
		for range 2 {
			b.h.spendChange(ctx, p, &mcpTool{Name: c.tool}, 1)
		}
		if len(b.told) != 1 || b.told[0].Message.Code != c.code || b.told[0].Title != c.title {
			t.Errorf("%s over %s: %+v, want %s %q", c.tool, c.limit, b.told, c.code, c.title)
		}
	}
}

// The answer of a change says when little is left, and only then.
func TestAnswerSaysWhenLittleIsLeft(t *testing.T) {
	b := newManyBench(t, 10)
	b.policy.ActsLimits = map[string]int{"work": 10}
	if out, text, isErr := b.call(t, bulkPerms, b.args(b.ids[:7]...)); isErr || out["change_limit"] != nil {
		t.Errorf("3 of 10 left: %s", text)
	}
	out, text, _ := b.call(t, bulkPerms, b.args(b.ids[7]))
	if l, _ := out["change_limit"].(map[string]any); out["state"] != answerDone || l["left"] != float64(2) || l["limit"] != float64(10) || l["per"] != "hour" || l["more_from"] == nil {
		t.Errorf("2 of 10 left: %s", text)
	}
	l := &actLimit{Per: "hour"}
	for _, raw := range []string{`[1]`, `{}`, `"x"`, ``} {
		if got := string(l.with([]byte(raw))); got != raw {
			t.Errorf("%q became %q", raw, got)
		}
	}
}

func TestAboutConnection_SaysWhatIsLeft(t *testing.T) {
	h, _ := newIdentityMCP(t)
	if text, isErr := guideCall(t, h, true, []string{"findings:read"}, "about_connection", `{}`); isErr || strings.Contains(text, "change_limits") {
		t.Errorf("a connection that only reads: %s", text)
	}
	perms := []string{"findings:read", "findings:write", "findings:triage", "findings:comment"}
	for range 2 {
		text, isErr := guideCall(t, h, true, perms, "about_connection", `{}`)
		if isErr || !strings.Contains(text, `"outside":{"limit":1000,"per":"hour","left":1000}`) || !strings.Contains(text, `"work":{"no_limit":true,"per":"hour"}`) ||
			!strings.Contains(text, `"left":50000`) {
			t.Errorf("reading the limits counts nothing and says them all: %s", text)
		}
	}
	h.SetChangeQuota(brokenQuota{})
	if text, isErr := guideCall(t, h, true, perms, "about_connection", `{}`); isErr || strings.Contains(text, "change_limits") {
		t.Errorf("without a count: %s", text)
	}
}
