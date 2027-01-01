package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// assignBench is a tool with plan and carry over records in memory.
type assignBench struct {
	h    *MCPHandler
	conf *fakeConfirmer
	open []string // records the caller may change now
	// left are records the caller names that stay as they are.
	left []string
	done []string
	// carryCtx is the context the change ran in.
	carryCtx context.Context
	answer   func(ids []string) ([]ChangeResult, error)
	tier     stepup.Tier
	planErr  error
}

func newAssignBench(t *testing.T, open ...string) *assignBench {
	t.Helper()
	b := &assignBench{h: newFullMCP(), conf: &fakeConfirmer{}, open: open}
	b.h.confirmer = b.conf
	b.h.tools = append(b.h.tools, mcpTool{
		Name: "assign_bench", Description: "Assign.", Write: true, RequiredPerm: "findings:assign",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"to":{"type":"string"},` + mcpConfirmationArg + `}}`),
		plan: func(_ context.Context, _ string, args json.RawMessage, only []string) (Change, error) {
			if b.planErr != nil {
				return Change{}, b.planErr
			}
			var a struct{ To string }
			_ = json.Unmarshal(args, &a)
			var c Change
			for _, id := range b.left {
				if only == nil || slices.Contains(only, id) {
					c.View.LeftOut = addCounts(c.View.LeftOut, []ChangeCount{{What: "no_change", Count: 1}})
				}
			}
			for _, id := range b.open {
				if only != nil && !slices.Contains(only, id) {
					continue
				}
				c.Items = append(c.Items, ChangeItem{ID: id, Name: "Finding " + id, Severity: "low", Fields: []ChangeField{{Name: "assignee", Type: "person", New: ChangeValue{Value: a.To, Label: a.To}}}})
				c.View.Examples = append(c.View.Examples, ChangeRecord{ID: id, Name: "Finding " + id})
			}
			if len(c.Items) == 0 {
				return c, shared.ErrNotFound
			}
			c.View.Act, c.View.Kind, c.View.Count, c.View.Undo = "finding.assign", "finding", len(c.Items), undoYes
			c.View.Fields = []ChangeField{{Name: "assignee", Type: "person", New: ChangeValue{Value: a.To, Label: a.To}}}
			return c, nil
		},
		carry: func(ctx context.Context, _ string, _ json.RawMessage, items []ChangeItem) ([]ChangeResult, error) {
			b.carryCtx = ctx
			b.done = append(b.done, itemIDs(items)...)
			if b.answer != nil {
				return b.answer(itemIDs(items))
			}
			out := make([]ChangeResult, 0, len(items))
			for _, it := range items {
				out = append(out, ChangeResult{ID: it.ID, Outcome: outcomeDone})
			}
			return out, nil
		},
	})
	return b
}

// asksSignIn makes the tool one whose press needs a sign-in of b.tier.
func (b *assignBench) asksSignIn(tier stepup.Tier) {
	b.tier = tier
	b.h.toolNamed("assign_bench").signIn = func(json.RawMessage) stepup.Tier { return b.tier }
}

func (b *assignBench) call(t *testing.T, atOnce bool, args string) (map[string]any, bool) {
	t.Helper()
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, wtTenant)
	ctx = context.WithValue(ctx, middleware.UserIDKey, wtUser)
	ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{"findings:assign"})
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth)
	ctx = context.WithValue(ctx, middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser, ClientID: "c1", RunsAtOnce: atOnce})
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"assign_bench","arguments":`+args+`}}`)))
	var resp, out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: %v", rec.Body.String(), err)
	}
	text, isErr := resultText(resp)
	_ = json.Unmarshal([]byte(text), &out)
	return out, isErr
}

func (b *assignBench) ask(t *testing.T) {
	t.Helper()
	if out, isErr := b.call(t, false, `{"to":"An"}`); isErr || out["status"] != statusConfirmationRequired {
		t.Fatalf("ask: %v", out)
	}
	if len(b.done) != 0 {
		t.Fatal("asking changed something")
	}
}

func TestPress_CarriesOutWhatWasAsked(t *testing.T) {
	b := newAssignBench(t, "1", "2")
	b.ask(t)
	v, err := b.conf.press(b.h)
	if err != nil {
		t.Fatal(err)
	}
	if r := resultOf(t, v); r.Outcome != outcomeDone || r.Counts[outcomeDone] != 2 || !slices.Equal(b.done, []string{"1", "2"}) {
		t.Errorf("result %+v, changed %v", r, b.done)
	}
	if _, err := b.conf.press(b.h); !errors.Is(err, mcpoauth.ErrNotFound) || len(b.done) != 2 {
		t.Errorf("a second press: %v, changed %v", err, b.done)
	}
}

// The change runs as the connection does: nothing of the person's session,
// an administrator's here, reaches it.
func TestPress_WithTheRightsOfNow(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	if _, err := b.conf.press(b.h); err != nil {
		t.Fatal(err)
	}
	ctx := b.carryCtx
	if middleware.IsAdmin(ctx) || middleware.HasPermission(ctx, "findings:delete") || middleware.GetRole(ctx) != "" || middleware.GetSessionID(ctx) != "" {
		t.Error("the session's rights reached the change")
	}
	if p := middleware.GetMCPPrincipal(ctx); p == nil || p.ClientName != "Desk" || !middleware.IsDelegatedCredential(ctx) || !middleware.HasPermission(ctx, "findings:assign") {
		t.Error("the change did not run as the connection")
	}

	for name, set := range map[string]func(*assignBench){
		"connection ended": func(b *assignBench) { b.conf.ended = true },
		"permission lost":  func(b *assignBench) { b.conf.perms = []string{"findings:read"} },
	} {
		b := newAssignBench(t, "1")
		b.ask(t)
		set(b)
		if _, err := b.conf.press(b.h); !errors.Is(err, errPressEnded) || len(b.done) != 0 || !slices.Equal(b.conf.stopped, []string{mcpoauthapp.StoppedEnded}) {
			t.Errorf("%s: %v, changed %v, recorded %v", name, err, b.done, b.conf.stopped)
		}
	}
}

// Rights that cannot be read stop the press, and the same proposal can be
// pressed again.
func TestPress_WaitsWhileTheRightsCannotBeRead(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	b.conf.unread = true
	if _, err := b.conf.press(b.h); !errors.Is(err, mcpoauthapp.ErrRightsUnread) || len(b.done) != 0 || len(b.conf.stopped) != 0 {
		t.Errorf("%v, changed %v, recorded %v", err, b.done, b.conf.stopped)
	}
	if st := b.conf.shown().Status; st != mcpoauth.ConfirmationPending {
		t.Errorf("it is %s", st)
	}
	b.conf.unread = false
	if _, err := b.conf.press(b.h); err != nil || len(b.done) != 1 {
		t.Errorf("pressed again: %v, changed %v", err, b.done)
	}
}

// The request comes in with rights from before; what runs, or is asked, has
// those of now.
func TestCall_ChangesOnlyWithTheRightsOfNow(t *testing.T) {
	cases := map[string]struct {
		set  func(*fakeConfirmer)
		code string
	}{
		"unread":  {func(f *fakeConfirmer) { f.unread = true }, mcpErrUnavailable},
		"ended":   {func(f *fakeConfirmer) { f.ended = true }, mcpErrPermissionDenied},
		"lowered": {func(f *fakeConfirmer) { f.perms = []string{"findings:read"} }, mcpErrPermissionDenied},
	}
	for name, c := range cases {
		for _, atOnce := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s at once %t", name, atOnce), func(t *testing.T) {
				b := newAssignBench(t, "1")
				c.set(b.conf)
				out, isErr := b.call(t, atOnce, `{"to":"An"}`)
				if fault, _ := out["error"].(map[string]any); !isErr || fault["code"] != c.code {
					t.Errorf("answer: %v", out)
				}
				if len(b.done) != 0 || len(b.conf.rows) != 0 {
					t.Errorf("changed %v, asked %d", b.done, len(b.conf.rows))
				}
			})
		}
	}
}

func TestPress_IsForThePersonInTheirSession(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	id, tenant, user := shared.MustIDFromString(b.conf.last), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser)
	r := webSession()
	if _, err := b.h.Press(r, tenant, shared.NewID(), id, b.conf.shown().ViewDigest); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Errorf("another member: %v", err)
	}
	if _, err := b.h.Press(r, shared.NewID(), user, id, b.conf.shown().ViewDigest); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Errorf("another organization: %v", err)
	}
	r = r.WithContext(context.WithValue(r.Context(), middleware.AuthProviderKey, middleware.AuthProviderMCPOAuth))
	if _, err := b.h.Press(r, tenant, user, id, b.conf.shown().ViewDigest); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Errorf("the application itself: %v", err)
	}
	if len(b.done) != 0 {
		t.Error("something changed")
	}
}

func TestPress_ChangedMeanwhile(t *testing.T) {
	b := newAssignBench(t, "1", "2", "3", "4")
	b.ask(t)
	old := b.conf.shown().ViewDigest
	b.open = []string{"1", "2", "3", "9"} // 4 was closed, 9 is new
	_, err := b.conf.press(b.h)
	var changed *noLongerAsShownError
	if !errors.As(err, &changed) || changed.View == nil || len(b.done) != 0 {
		t.Fatalf("press on a changed one: %v, changed %v", err, b.done)
	}
	if n := changed.View.SummaryParams["view"].(map[string]any)["count"]; n != float64(3) || !slices.Equal(b.conf.stopped, []string{mcpoauthapp.StoppedChanged}) {
		t.Errorf("shown now: %v records, recorded %v", n, b.conf.stopped)
	}
	// The page that still shows four cannot confirm, and hears what is so now.
	if _, err := b.conf.pressVersion(b.h, old); !errors.As(err, &changed) || changed.View.ViewDigest == old || len(b.done) != 0 {
		t.Errorf("an older version: %v", err)
	}
	if _, err := b.conf.pressVersion(b.h, ""); !errors.As(err, &changed) || len(b.done) != 0 {
		t.Errorf("no version: %v", err)
	}
	if _, err := b.conf.press(b.h); err != nil || !slices.Equal(b.done, []string{"1", "2", "3"}) {
		t.Errorf("the next press: %v, changed %v", err, b.done)
	}
}

// The records that stay as they are belong to the card, and are not planned
// again on the press.
func TestPress_WithRecordsLeftOut(t *testing.T) {
	leftOut := func(v *mcpoauthapp.ConfirmationView) int {
		n, err := shownLeftOut(v.SummaryParams)
		if err != nil || len(n) != 1 {
			t.Fatalf("left out: %v %v", n, err)
		}
		return n[0].Count
	}
	b := newAssignBench(t, "1", "2")
	b.left = []string{"7", "8"}
	b.ask(t)
	if _, err := b.conf.press(b.h); err != nil || !slices.Equal(b.done, []string{"1", "2"}) {
		t.Fatalf("%v, changed %v", err, b.done)
	}
	if n := leftOut(b.conf.shown()); n != 2 {
		t.Errorf("shown as left out: %d", n)
	}

	// One more stays as it is by now: the page shows three, and the next
	// press carries out what it says.
	b = newAssignBench(t, "1", "2")
	b.left = []string{"7", "8"}
	b.ask(t)
	b.open, b.left = []string{"1"}, []string{"2", "7", "8"}
	var changed *noLongerAsShownError
	if _, err := b.conf.press(b.h); !errors.As(err, &changed) || changed.View == nil || len(b.done) != 0 {
		t.Fatalf("press on a changed one: %v, changed %v", err, b.done)
	}
	if n := leftOut(changed.View); n != 3 {
		t.Errorf("shown as left out: %d", n)
	}
	if _, err := b.conf.press(b.h); err != nil || !slices.Equal(b.done, []string{"1"}) {
		t.Errorf("the next press: %v, changed %v", err, b.done)
	}
}

func TestPress_NothingLeftToDo(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	b.open = nil
	var changed *noLongerAsShownError
	if _, err := b.conf.press(b.h); !errors.As(err, &changed) || changed.View != nil || len(b.done) != 0 {
		t.Errorf("%v", err)
	}
}

func TestPress_AnsweredWhileItWasChecked(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	b.conf.beforeClaim = func() { b.conf.shown().Status = mcpoauth.ConfirmationUsed }
	if _, err := b.conf.press(b.h); !errors.Is(err, mcpoauth.ErrNotFound) || len(b.done) != 0 {
		t.Errorf("%v, changed %v", err, b.done)
	}
}

func TestPress_GoesOnWithoutTheBrowser(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	r := webSession()
	ctx, cancel := context.WithCancel(r.Context())
	b.answer = func(ids []string) ([]ChangeResult, error) {
		cancel()
		return []ChangeResult{{ID: ids[0], Outcome: outcomeDone}}, b.carryCtx.Err()
	}
	v, err := b.h.Press(r.WithContext(ctx), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser), shared.MustIDFromString(b.conf.last), b.conf.shown().ViewDigest)
	if err != nil || resultOf(t, v).Outcome != outcomeDone || len(b.conf.shown().Result) == 0 {
		t.Errorf("%v, stored %s", err, b.conf.shown().Result)
	}
}

// The checks before the claim end by themselves too, and the change has its
// whole time whatever they took.
func TestPress_IsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newAssignBench(t, "1")
		b.ask(t)
		tool := b.h.toolNamed("assign_bench")
		plan, took := tool.plan, time.Hour
		tool.plan = func(ctx context.Context, tenantID string, args json.RawMessage, only []string) (Change, error) {
			select {
			case <-time.After(took):
				return plan(ctx, tenantID, args, only)
			case <-ctx.Done():
				return Change{}, ctx.Err()
			}
		}
		start := time.Now()
		if _, err := b.conf.press(b.h); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != pressCheckTimeout || len(b.done) != 0 {
			t.Fatalf("a check without an end: %v after %s, changed %v", err, time.Since(start), b.done)
		}
		if !b.conf.shown().Waits() {
			t.Fatal("the change cannot be pressed again")
		}
		took = pressCheckTimeout - time.Second
		var left time.Duration
		b.answer = func(ids []string) ([]ChangeResult, error) {
			end, _ := b.carryCtx.Deadline()
			left = time.Until(end)
			time.Sleep(2 * time.Second) // past the end of the checks
			return []ChangeResult{{ID: ids[0], Outcome: outcomeDone}}, b.carryCtx.Err()
		}
		if v, err := b.conf.press(b.h); err != nil || resultOf(t, v).Outcome != outcomeDone || left != pressTimeout {
			t.Errorf("after slow checks: %v, the change had %s", err, left)
		}
	})
}

// A page that closes while the press is claimed leaves no change that counts
// as made and never ran.
func TestPress_BrowserClosesDuringTheClaim(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	r := webSession()
	ctx, cancel := context.WithCancel(r.Context())
	b.conf.beforeClaim = cancel
	_, err := b.h.Press(r.WithContext(ctx), shared.MustIDFromString(wtTenant), shared.MustIDFromString(wtUser), shared.MustIDFromString(b.conf.last), b.conf.shown().ViewDigest)
	if ran := len(b.done) == 1; !ran && !b.conf.shown().Waits() {
		t.Errorf("it counts as made and did not run: %v", err)
	}
}

// A tool without a card is described again too: what the person read must
// still be so.
func TestPress_ToolWithoutACard(t *testing.T) {
	b := newAssignBench(t, "1")
	title, ran := "Old title", 0
	tool := b.h.toolNamed("assign_bench")
	tool.plan, tool.carry = nil, nil
	tool.prepare = func(context.Context, string, json.RawMessage) (string, *mcpoauthapp.SummaryMessage, error) {
		if title == "" {
			return "", nil, shared.ErrConflict
		}
		return "Change " + title, &mcpoauthapp.SummaryMessage{Code: "mcp.bench", Params: map[string]any{"finding": title}}, nil
	}
	tool.call = func(context.Context, string, json.RawMessage) (any, error) {
		ran++
		return map[string]any{"status": "done"}, nil
	}
	b.ask(t)
	title = "New title"
	var changed *noLongerAsShownError
	if _, err := b.conf.press(b.h); !errors.As(err, &changed) || changed.View == nil || changed.View.SummaryParams["finding"] != title || ran != 0 {
		t.Fatalf("another title: %v, ran %d", err, ran)
	}
	if _, err := b.conf.press(b.h); err != nil || ran != 1 {
		t.Errorf("the next press: %v, ran %d", err, ran)
	}
	b.ask(t)
	title = ""
	if _, err := b.conf.press(b.h); !errors.As(err, &changed) || changed.View != nil || ran != 1 {
		t.Errorf("not possible any more: %v, ran %d", err, ran)
	}
}

// Every tool that changes something is compared with what was shown.
func TestEveryChangeIsComparedAtThePress(t *testing.T) {
	for _, tool := range newFullMCP().tools {
		if tool.changes() && !tool.Runner && tool.plan == nil && tool.changed == nil && tool.prepare == nil {
			t.Errorf("%s: nothing says what the person confirms", tool.Name)
		}
	}
}

// A tool that needs a sign-in never runs at once, whatever the organization
// and the person chose: only a person can sign in, on our page. Each tool that
// changes something is tried with the mark, so that none finds a way around.
func TestAToolWithASignInAlwaysAsks(t *testing.T) {
	h := newFullMCP()
	acts := map[string]string{}
	for i := range h.tools {
		for _, g := range aiact.KindsOf(h.tools[i].actPerm(), h.tools[i].Acts...) {
			acts[string(g)] = string(aiact.WayRun)
		}
	}
	h.policies = fakeAIPolicy{acts: acts}
	ctx := context.WithValue(context.Background(), middleware.MCPPrincipalKey, &mcpoauthapp.Principal{RunsAtOnce: true})
	ctx, err := h.withActs(ctx, wtTenant)
	if err != nil {
		t.Fatal(err)
	}
	atOnce := 0
	for i := range h.tools {
		tool := h.tools[i]
		if !tool.changes() || tool.Runner {
			continue
		}
		if way := actWay(ctx, &tool, json.RawMessage(`{}`)); way == aiact.WayRun {
			atOnce++
		}
		for _, tier := range []stepup.Tier{"", stepup.TierSensitive, stepup.TierCritical} {
			tool.signIn = func(json.RawMessage) stepup.Tier { return tier }
			for _, args := range []json.RawMessage{nil, json.RawMessage(`{}`)} {
				if way := actWay(ctx, &tool, args); way == aiact.WayRun {
					t.Errorf("%s with sign-in %q runs at once", tool.Name, tier)
				}
			}
		}
	}
	if atOnce == 0 {
		t.Error("no tool runs at once even without the mark, so this proves nothing")
	}
}

func TestPress_ResultForEachRecord(t *testing.T) {
	b := newAssignBench(t, "1", "2", "3", "4")
	b.ask(t)
	b.answer = func([]string) ([]ChangeResult, error) {
		return []ChangeResult{{ID: "1", Outcome: outcomeDone}, {ID: "2", Outcome: outcomeAsked}, {ID: "3", Outcome: outcomeFailed, Code: "Free text!"}, {ID: "77", Outcome: outcomeDone}}, nil
	}
	v, err := b.conf.press(b.h)
	if err != nil {
		t.Fatal(err)
	}
	want := []ChangeResult{{ID: "1", Outcome: outcomeDone}, {ID: "2", Outcome: outcomeAsked}, {ID: "3", Outcome: outcomeFailed, Code: mcpErrInternal}, {ID: "4", Outcome: outcomeFailed, Code: resultNoAnswer}}
	if r := resultOf(t, v); r.Outcome != outcomePartly || !slices.Equal(r.Records, want) {
		t.Errorf("%+v", r)
	}

	// Every record left out: nothing changed, and each says why.
	b = newAssignBench(t, "1", "2")
	b.ask(t)
	b.answer = func([]string) ([]ChangeResult, error) {
		return []ChangeResult{{ID: "1", Outcome: outcomeLeftOut, Code: "closed"}, {ID: "2", Outcome: outcomeLeftOut, Code: "not_yours"}}, nil
	}
	if v, err = b.conf.press(b.h); err != nil {
		t.Fatal(err)
	}
	var told struct {
		Status  string         `json:"status"`
		NotDone []ChangeResult `json:"not_done"`
	}
	r := resultOf(t, v)
	if err := json.Unmarshal(r.Answer, &told); err != nil || r.Outcome != outcomeNothing || told.Status != outcomeNothing ||
		len(told.NotDone) != 2 || told.NotDone[0].Code != "closed" || told.NotDone[1].Code != "not_yours" {
		t.Errorf("all left out: %v %+v, the application reads %s", err, r, r.Answer)
	}

	// A tool that fails, or panics, leaves no record without an answer.
	for name, answer := range map[string]func([]string) ([]ChangeResult, error){
		"error": func([]string) ([]ChangeResult, error) { return nil, shared.ErrConflict },
		"panic": func([]string) ([]ChangeResult, error) { panic("x") },
	} {
		b := newAssignBench(t, "1", "2")
		b.ask(t)
		b.answer = answer
		v, err := b.conf.press(b.h)
		want := map[string]string{"error": outcomeFailed, "panic": outcomeUnknown}[name] // a panic says nothing about what it did
		if r := resultOf(t, v); err != nil || r.Outcome != want || r.Counts[outcomeFailed] != 2 || r.Code == "" {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
}

func TestAtOnce_IsStored(t *testing.T) {
	b := newAssignBench(t, "1", "2")
	b.h.policies = fakeAIPolicy{acts: map[string]string{string(aiact.GroupAssign): string(aiact.WayAsk)}}
	if out, isErr := b.call(t, true, `{"to":"An"}`); isErr || out["status"] != statusConfirmationRequired || len(b.done) != 0 {
		t.Fatalf("an organization that asks: %v, changed %v", out, b.done)
	}
	b.h.policies = nil // one that chose nothing
	out, isErr := b.call(t, true, `{"to":"An"}`)
	row := b.conf.shown()
	if isErr || out["status"] != outcomeDone || row == nil || out["change_id"] != b.conf.last || !slices.Equal(b.done, []string{"1", "2"}) {
		t.Fatalf("%v, changed %v", out, b.done)
	}
	items, err := storedItems(row.Items)
	if err != nil || len(items) != 2 || len(items[0].Fields) != 1 || resultOf(t, row).Counts[outcomeDone] != 2 {
		t.Errorf("stored %s, %s", row.Items, row.Result)
	}
}

// signIns answers when the person signed in last.
type signIns struct{ at time.Time }

func (s signIns) RecentAuthAt(context.Context, string, string, string) (time.Time, error) {
	return s.at, nil
}

type stepRules struct{ p stepup.Policy }

func (s stepRules) StepUpPolicy(context.Context, string) (stepup.Policy, error) { return s.p, nil }

func TestPress_NewSignIn(t *testing.T) {
	b := newAssignBench(t, "1")
	b.asksSignIn(stepup.TierCritical)
	b.h.SetSignInCheck(signIns{time.Now().Add(-24 * time.Hour)}, stepRules{stepup.LegacyPolicy()})
	b.ask(t)
	if v := b.conf.shown().SummaryParams["view"].(map[string]any); v["sign_in_again"] != true {
		t.Errorf("the card does not say that a sign-in is needed: %v", v)
	}
	if _, err := b.conf.press(b.h); !errors.Is(err, middleware.ErrStepUpRequired) || len(b.done) != 0 || !b.conf.shown().Waits() {
		t.Fatalf("an old sign-in: %v, changed %v", err, b.done)
	}
	b.h.SetSignInCheck(signIns{time.Now()}, stepRules{stepup.LegacyPolicy()})
	if _, err := b.conf.press(b.h); err != nil || len(b.done) != 1 {
		t.Fatalf("a new sign-in: %v", err)
	}
	// A service with the same rule does not ask the connection again; one
	// change does not open anything for the next.
	if err := middleware.CheckStepUp(b.carryCtx, nil, nil, stepup.TierCritical); err != nil {
		t.Errorf("the service behind the tool refused: %v", err)
	}
	b.tier = ""
	b.ask2(t)
	if _, err := b.conf.press(b.h); err != nil {
		t.Fatal(err)
	}
	if err := middleware.CheckStepUp(b.carryCtx, nil, nil, stepup.TierCritical); !errors.Is(err, middleware.ErrStepUpUnavailable) {
		t.Errorf("a press without a sign-in passed for one: %v", err)
	}
}

// A press that asks for a sign-in counts once, when it runs.
func TestPress_AskingForASignInCountsNothing(t *testing.T) {
	b := newAssignBench(t, "1")
	b.asksSignIn(stepup.TierCritical)
	n := &countingActs{}
	b.h.SetActLimits(n, n)
	b.h.SetSignInCheck(signIns{time.Now().Add(-24 * time.Hour)}, stepRules{stepup.LegacyPolicy()})
	b.ask(t)
	before := n.n
	if _, err := b.conf.press(b.h); !errors.Is(err, middleware.ErrStepUpRequired) || n.n != before {
		t.Errorf("%v, counted %d", err, n.n-before)
	}
}

type countingActs struct{ n int }

func (c *countingActs) Allow(context.Context, string) (*redis.MiddlewareRateLimitResult, error) {
	c.n++
	return &redis.MiddlewareRateLimitResult{Allowed: true}, nil
}

func (b *assignBench) ask2(t *testing.T) {
	t.Helper()
	b.done = nil
	b.ask(t)
}

func TestAskingAgainWithAnID(t *testing.T) {
	b := newAssignBench(t, "1")
	b.ask(t)
	again := func(args string) map[string]any {
		t.Helper()
		out, _ := b.call(t, false, args)
		return out
	}
	code := func(out map[string]any) any {
		e, _ := out["error"].(map[string]any)
		return e["code"]
	}
	for _, id := range []string{`5`, `true`, `{}`, `["x"]`} {
		if e := again(`{"to":"An","confirmation_id":` + id + `}`); code(e) != mcpErrInvalidArgument {
			t.Errorf("confirmation_id %s: %v", id, e)
		}
	}
	args := `{"to":"An","confirmation_id":"` + b.conf.last + `"}`
	if e := again(args); code(e) != mcpErrWaiting || e[fieldState] != answerWaiting || e["poll_after_seconds"] != float64(pollConfirmationSeconds) || !strings.HasSuffix(e[fieldLink].(string), b.conf.last) {
		t.Errorf("not answered yet: %v", e)
	}
	if e := again(`{"to":"Binh","confirmation_id":"` + b.conf.last + `"}`); code(e) != otherArguments.code || e[fieldState] != answerNothingChanged {
		t.Errorf("other arguments: %v", e)
	}
	unknown := again(`{"to":"An","confirmation_id":"` + shared.NewID().String() + `"}`)
	b.conf.shown().GrantID = shared.MustIDFromString(wtOtherGrant)
	other := again(args)
	if code(unknown) != mcpErrNotConfirmed || unknown[fieldLink] != nil || !reflect.DeepEqual(other, unknown) {
		t.Errorf("unknown %v, of another connection %v", unknown, other)
	}
	b.conf.shown().GrantID = shared.MustIDFromString(wtGrant)
	if _, err := b.conf.press(b.h); err != nil {
		t.Fatal(err)
	}
	if out := again(args); out["status"] != outcomeDone || out[fieldState] != answerDone || len(b.done) != 1 {
		t.Errorf("after the press: %v, changed %v", out, b.done)
	}
	for status, want := range map[mcpoauth.ConfirmationStatus]string{mcpoauth.ConfirmationDenied: "refused", mcpoauth.ConfirmationPending: "expired"} {
		b.ask2(t)
		b.conf.shown().Status, b.conf.shown().Expired = status, status == mcpoauth.ConfirmationPending
		if e := again(`{"to":"An","confirmation_id":"` + b.conf.last + `"}`); code(e) != want {
			t.Errorf("%s: %v", want, e)
		}
	}
	if len(b.done) != 0 {
		t.Error("asking again changed something")
	}
}

// What the page gets for each way a press can end.
func TestConfirmationErrors(t *testing.T) {
	h := &MCPConnectionsHandler{log: logger.NewNop()}
	view := &mcpoauthapp.ConfirmationView{Confirmation: mcpoauth.Confirmation{ID: shared.NewID(), ViewDigest: "d2", Status: mcpoauth.ConfirmationPending}}
	for _, c := range []struct {
		err    error
		status int
		body   string
	}{
		{mcpoauth.ErrNotFound, http.StatusNotFound, "NOT_FOUND"},
		{errPressEnded, http.StatusConflict, "CONFIRMATION_ENDED"},
		{fmt.Errorf("%w: secret detail", mcpoauthapp.ErrRightsUnread), http.StatusServiceUnavailable, "emporarily unavailable"},
		{&noLongerAsShownError{View: view}, http.StatusConflict, `"digest":"d2"`},
		{&noLongerAsShownError{Findings: &ConfirmationChange{Count: 2}}, http.StatusConflict, `"count":2`},
		{&noLongerAsShownError{}, http.StatusConflict, "CONFIRMATION_CHANGED"},
		{pressLimitedError{mcpError{Code: mcpErrRateLimited}}, http.StatusTooManyRequests, "RATE_LIMIT"},
		{&middleware.StepUpRequiredError{Tier: stepup.TierCritical}, http.StatusForbidden, "STEP_UP_REQUIRED"},
		{errors.New("secret detail"), http.StatusInternalServerError, "INTERNAL"},
	} {
		rec := httptest.NewRecorder()
		h.confirmationError(rec, c.err)
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.body) || strings.Contains(rec.Body.String(), "secret detail") {
			t.Errorf("%v: %d %s", c.err, rec.Code, rec.Body.String())
		}
	}
}

// The result of an application's answer is not for the page.
func TestToMCPConfirmation_KeepsTheAnswerOut(t *testing.T) {
	v := &mcpoauthapp.ConfirmationView{Confirmation: mcpoauth.Confirmation{Status: mcpoauth.ConfirmationUsed, Result: json.RawMessage(`{"outcome":"done","answer":{"x":1}}`),
		Summary: "about a finding", SummaryCode: "mcp.change", SummaryParams: map[string]any{"finding": "x"}}}
	if out := toMCPConfirmation(v); out.Summary != "" || out.SummaryCode != "" || out.SummaryParams != nil {
		t.Errorf("an answered change still says what it was about: %+v", out)
	}
	if out := toMCPConfirmation(v); out.Status != "used" || out.Result == nil || out.Result.Outcome != outcomeDone || out.Result.Answer != nil {
		t.Errorf("%+v", out)
	}
	// Counted from the press, not from the end of the request.
	v.Result, v.DecidedAt, v.ExpiresAt = nil, time.Now().Add(-pressTimeout), time.Now().Add(-time.Hour)
	if s := toMCPConfirmation(v).Status; s != statusRunning {
		t.Errorf("no result yet: %s", s)
	}
	v.DecidedAt, v.ExpiresAt = time.Now().Add(-pressTimeout-2*time.Minute), time.Now().Add(time.Hour)
	if s := toMCPConfirmation(v).Status; s != statusUnknown {
		t.Errorf("no result for long: %s", s)
	}
}

// overTheAnswerLimit is an answer of many texts: one long text is cut before
// it counts.
func overTheAnswerLimit() any {
	return map[string]any{"texts": slices.Repeat([]string{strings.Repeat("x", 1000)}, 3*mcpMaxResultBytes/1000)}
}

// A change that ran keeps its outcome when its answer cannot be kept.
func TestPress_AnswerThatCannotBeKept(t *testing.T) {
	callTool := func(answer any) func(*assignBench) {
		return func(b *assignBench) {
			tool := b.h.toolNamed("assign_bench")
			tool.carry = nil
			tool.call = func(context.Context, string, json.RawMessage) (any, error) {
				b.done = append(b.done, "1")
				return answer, nil
			}
		}
	}
	for name, c := range map[string]struct {
		set    func(*assignBench)
		status string
		counts map[string]int
	}{
		"not JSON":              {callTool(json.RawMessage("<html>")), outcomeDone, nil},
		"over the answer limit": {callTool(overTheAnswerLimit()), outcomeDone, nil},
		"refused by the table": {func(b *assignBench) {
			b.conf.maxResult = 60
			callTool(map[string]any{"text": strings.Repeat("x", 100)})(b)
		}, outcomeDone, nil},
		"too many records": {func(b *assignBench) {
			b.conf.maxResult = 120
			b.answer = func([]string) ([]ChangeResult, error) {
				return []ChangeResult{{ID: "1", Outcome: outcomeDone}, {ID: "2", Outcome: outcomeFailed, Code: "conflict"}}, nil
			}
		}, outcomePartly, map[string]int{outcomeDone: 1, outcomeFailed: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			b := newAssignBench(t, "1", "2")
			c.set(b)
			b.ask(t)
			v, err := b.conf.press(b.h)
			if err != nil || len(b.done) == 0 {
				t.Fatalf("press: %v, changed %v", err, b.done)
			}
			for who, row := range map[string]*mcpoauthapp.ConfirmationView{"the page": v, "the row": b.conf.shown()} {
				if r := resultOf(t, row); r.Outcome != c.status || !maps.Equal(r.Counts, c.counts) || len(r.Answer) != 0 || len(r.Records) != 0 {
					t.Errorf("%s: %+v", who, r)
				}
				if s := toMCPConfirmation(row).Status; s != "used" {
					t.Errorf("%s says %s", who, s)
				}
			}
			out, isErr := b.call(t, false, `{"to":"An","confirmation_id":"`+b.conf.last+`"}`)
			if isErr || out["status"] != c.status || out["change_id"] != b.conf.last || out[answerNext] == nil {
				t.Errorf("asking again: %v", out)
			}
			ctx := context.WithValue(t.Context(), middleware.MCPPrincipalKey, &mcpoauthapp.Principal{GrantID: wtGrant, TenantID: wtTenant, UserID: wtUser})
			got, err := b.h.confirmationStatus(ctx, b.conf.last)
			if err != nil {
				t.Fatal(err)
			}
			if m := got.(map[string]any); m["outcome"] != c.status || m[argStatus] != "used" || m["result"] == nil {
				t.Errorf("get_status: %v", m)
			}
		})
	}
}

// The same without a confirmation: the application hears that the change was
// made, so that it does not make it again. A tool that failed says so.
func TestAtOnce_AnswerThatCannotBeGiven(t *testing.T) {
	for name, c := range map[string]struct {
		answer any
		err    error
	}{
		"not JSON":              {json.RawMessage("<html>"), nil},
		"over the answer limit": {overTheAnswerLimit(), nil},
		"failed":                {nil, shared.ErrConflict},
	} {
		t.Run(name, func(t *testing.T) {
			b := newAssignBench(t, "1")
			b.h.policies = fakeAIPolicy{acts: map[string]string{string(aiact.GroupAssign): string(aiact.WayRun)}}
			repo := &fakeAuditRepo{}
			b.h.SetAuditService(auditapp.NewAuditService(repo, logger.NewNop()))
			tool := b.h.toolNamed("assign_bench")
			tool.carry = nil
			ran := 0
			tool.call = func(context.Context, string, json.RawMessage) (any, error) { ran++; return c.answer, c.err }
			out, isErr := b.call(t, true, `{"to":"An"}`)
			if ran != 1 || len(repo.logs) != 1 {
				t.Fatalf("ran %d times, %d audit entries", ran, len(repo.logs))
			}
			if c.err != nil {
				if !isErr || repo.logs[0].Result() != auditdom.ResultFailure {
					t.Errorf("a failed one: %v, audited as %s", out, repo.logs[0].Result())
				}
				return
			}
			if next, _ := out[answerNext].(string); isErr || out[argStatus] != outcomeDone || !strings.Contains(next, "do not repeat") || out[fieldError] != nil {
				t.Errorf("the application gets %v (error %v)", out, isErr)
			}
			if repo.logs[0].Result() != auditdom.ResultSuccess {
				t.Errorf("audited as %s", repo.logs[0].Result())
			}
		})
	}
}

// The head of a result says "done" only of what was changed.
func TestActResult_Head(t *testing.T) {
	counts := func(done, asked, left, failed int) map[string]int {
		return map[string]int{outcomeDone: done, outcomeAsked: asked, outcomeLeftOut: left, outcomeFailed: failed}
	}
	for _, tc := range []struct {
		r          ActResult
		state, say string
	}{
		{ActResult{Outcome: outcomeDone}, answerDone, "Done. The change was made."},
		{ActResult{Outcome: outcomeDone, Counts: counts(2, 0, 0, 0)}, answerDone, "Done. Records changed: 2."},
		{ActResult{Outcome: outcomeDone, Counts: counts(2, 1, 0, 0)}, answerPartlyDone, "DONE ONLY IN PART. Records changed: 2. Of the others: 1 wait for another person to decide."},
		{ActResult{Outcome: outcomePartly, Counts: counts(3, 0, 1, 2)}, answerPartlyDone, "DONE ONLY IN PART. Records changed: 3. Of the others: 1 left as they are, 2 failed."},
		{ActResult{Outcome: outcomeDone, Counts: counts(0, 2, 0, 0)}, answerWaiting, "NOT DONE YET. Of the records, 2 wait for another person to decide."},
		{ActResult{Outcome: outcomeNothing, Counts: counts(0, 0, 2, 0)}, answerNothingChanged, "NOT DONE. Nothing was changed: 2 left as they are."},
		{ActResult{Outcome: outcomeFailed, Counts: counts(0, 0, 0, 2)}, answerNothingChanged, "NOT DONE. Nothing was changed: 2 failed."},
		{ActResult{Outcome: outcomeUnknown, Counts: counts(0, 0, 0, 2)}, answerUnknown, "This may be done already. Read the current state before you try again."},
	} {
		if state, say := tc.r.head(); state != tc.state || say != tc.say {
			t.Errorf("%+v: %s, %q", tc.r, state, say)
		}
	}
}

// Some findings changed while the fix was reported: neither the application
// nor the page is told that everything is done.
func TestPress_DoneOnlyInPart(t *testing.T) {
	b := newAssignBench(t, "1", "2", "3")
	tool := b.h.toolNamed("assign_bench")
	tool.carry = nil
	res := &finding.BulkFixAppliedResult{Updated: 3, Failed: 1, ValidationsQueued: 3}
	tool.call = func(context.Context, string, json.RawMessage) (any, error) {
		return b.h.fixReported(wtTenant, []string{"1", "2", "3", "4", "5"}, nil, res), nil
	}
	b.ask(t)
	v, err := b.conf.press(b.h)
	if err != nil {
		t.Fatal(err)
	}
	if r := resultOf(t, v); r.Outcome != outcomePartly || !maps.Equal(r.Counts, map[string]int{outcomeDone: 3, outcomeLeftOut: 1, outcomeFailed: 1}) {
		t.Errorf("the page: %+v", r)
	}
	check := func(who string, out map[string]any) {
		t.Helper()
		next, _ := out[answerNext].(string)
		if out[fieldState] != answerPartlyDone || out[fieldSay] != "DONE ONLY IN PART. Records changed: 3. Of the others: 1 left as they are, 1 failed." ||
			out[argStatus] == outcomeDone || !strings.HasPrefix(next, "Read the records that were left before you call anything again") {
			t.Errorf("%s: %v", who, out)
		}
	}
	out, isErr := b.call(t, false, `{"to":"An","confirmation_id":"`+b.conf.last+`"}`)
	if isErr {
		t.Error("a change made in part is an error")
	}
	check("asking again", out)

	// The same for a tool that names its records, and without its full answer.
	records := ActResult{Outcome: outcomePartly, Counts: map[string]int{outcomeDone: 3, outcomeLeftOut: 1, outcomeFailed: 1}}
	short, err := outcomeOnly(records, "c1")
	if err != nil {
		t.Fatal(err)
	}
	for who, raw := range map[string]json.RawMessage{"by record": carriedAnswer(&mcpTool{}, &records, "c1"), "without its answer": short} {
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		check(who, got)
	}

	// Everything reported is done.
	res.Updated, res.Failed = 5, 0
	if got := b.h.fixReported(wtTenant, []string{"1", "2", "3", "4", "5"}, nil, res); got[fieldState] != answerDone || got[argStatus] != "done" || got["not_reported"] != nil {
		t.Errorf("all of them: %v", got)
	}
}
