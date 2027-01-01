package handler

// What an application may do for its person without asking
// (docs/specs/ai-acts.md). One decision, aiact.Decide, stands in front
// of every tool that changes something; the tool's own checks come after it
// and are those of its page in the console.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const mcpErrAIActOff = "ai_act_off"

// How many changes one application makes for one person.
const (
	MCPActsPerHour = 100
	MCPActsPerDay  = 500
	// MCPActRecordsPerDay is how many records they change together: a call
	// can name many.
	MCPActRecordsPerDay = 50_000
)

type mcpPolicyKey struct{}

// withActs puts the organization's policy in ctx and keeps the kinds of
// reading it turned off for AI from every permission check that follows. It
// is read for each request, so a change holds from the next call.
func (h *MCPHandler) withActs(ctx context.Context, tenantID string) (context.Context, error) {
	if h.policies == nil {
		return h.withOrganization(ctx, tenantID, "", ""), nil // the defaults
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return ctx, err
	}
	p, name, language, err := h.readPolicy(ctx, tid)
	if err != nil {
		return ctx, err
	}
	ctx = h.withOrganization(ctx, tenantID, name, language)
	return middleware.WithAIAgentLimit(context.WithValue(ctx, mcpPolicyKey{}, p), p.AIActs().BlocksReading), nil
}

func mcpPolicyOf(ctx context.Context) tenant.MCPSettings {
	p, _ := ctx.Value(mcpPolicyKey{}).(tenant.MCPSettings)
	return p
}

// changes reports whether the tool changes something.
func (t *mcpTool) changes() bool { return t.Write || t.Propose }

func (t *mcpTool) actPerm() string {
	if t.ActPerm != "" {
		return t.ActPerm
	}
	return t.RequiredPerm
}

// actWay is what happens when the caller's application runs a tool that
// changes something. args are the canonical arguments; nil asks for the way
// of the tool in general, as the tool list needs it.
func actWay(ctx context.Context, tool *mcpTool, args json.RawMessage) aiact.Way {
	acts := tool.actsOfCall(args)
	perms := tool.permsOfCall(args)
	ways := make([]aiact.Way, len(perms))
	for i, p := range perms {
		ways[i] = aiact.DecideAct(mcpPolicyOf(ctx).AIActs(), p, aiact.Facts{}, acts...)
	}
	way := aiact.Strictest(ways...)
	if args == nil { // some call of it is possible where one kind is
		way = aiact.Loosest(ways...)
	}
	if way == aiact.WayRun && tool.signIn != nil {
		return aiact.WayAsk // only a person can sign in, on our page
	}
	if way != aiact.WayRun || args == nil {
		return way
	}
	// The person may have switched asking on for this application.
	if p := middleware.GetMCPPrincipal(ctx); p == nil || !p.RunsAtOnce {
		return aiact.WayAsk
	}
	return way
}

// actsOfCall are the kinds of work of a call: those of the tool, and many at
// once for a list of several records.
func (t *mcpTool) actsOfCall(args json.RawMessage) []aiact.Group {
	if args != nil && (t.list && t.count(args) > 1 || t.many != nil && t.many(args)) {
		return append(slices.Clone(t.Acts), aiact.GroupBulk)
	}
	return t.Acts
}

func (t *mcpTool) permsOfCall(args json.RawMessage) []string {
	if t.actPerms != nil {
		return t.actPerms(args)
	}
	return []string{t.actPerm()}
}

// count is how many records a call of the tool changes.
func (t *mcpTool) count(args json.RawMessage) int {
	if t.records == nil {
		return 1
	}
	return max(t.records(args), 1)
}

// withRightsOfNow is r with what its connection may do at this moment, read
// from the database: the request came in with permissions that a cache may
// have kept from before a role was lowered. A call that changes something runs
// with them or not at all. An API key has no connection and stays as it is.
func (h *MCPHandler) withRightsOfNow(r *http.Request) (*http.Request, *mcpError) {
	ctx := r.Context()
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return r, nil
	}
	unread := &mcpError{Code: mcpErrUnavailable, Message: "the user's rights could not be read, so this call changed nothing; try again", Retryable: true}
	tenantID, err1 := shared.IDFromString(p.TenantID)
	userID, err2 := shared.IDFromString(p.UserID)
	grantID, err3 := shared.IDFromString(p.GrantID)
	if h.confirmer == nil || errors.Join(err1, err2, err3) != nil {
		return nil, unread
	}
	now, err := h.confirmer.PrincipalOfConnection(ctx, tenantID, userID, grantID)
	if errors.Is(err, mcpoauthapp.ErrInvalidToken) {
		return nil, &mcpError{Code: mcpErrPermissionDenied, Message: "this connection has ended or is not allowed any more, so this call changed nothing. The user can connect again." + mcpPolicyDecision()}
	}
	if err != nil {
		return nil, unread // the service logged why
	}
	return r.WithContext(middleware.WithRightsOfNow(ctx, now)), nil
}

// beforeAct decides about a call that changes something: refuse it, answer
// with the page where the person confirms it, or let it run. It returns the
// result to send, or what runs exactly the arguments that were checked (the
// audit entry records what the client sent).
func (h *MCPHandler) beforeAct(r *http.Request, tool *mcpTool, tenantID string, raw json.RawMessage) (map[string]any, func(context.Context) ([]byte, *mcpError)) {
	ctx := r.Context()
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return toolErrorResult(mcpError{Code: mcpErrPermissionDenied, Message: "this tool needs a connection a person approved; API keys cannot change data." + mcpPolicyDecision()}), nil
	}
	args, canonical, err := strictArgs(tool, raw)
	if err != nil {
		//errmap:ok strictArgs names arguments in its own words, for the model that sent them
		return toolErrorResult(mcpError{Code: mcpErrInvalidArgument, Message: err.Error()}), nil
	}
	if tool.more != nil {
		for _, perm := range tool.more(canonical) {
			if !holds(ctx, perm) {
				hint := ""
				if tool.moreHint != "" && perm == string(permission.FindingsBulkUpdate) {
					hint = " " + tool.moreHint
				}
				return toolErrorResult(mcpError{Code: mcpErrPermissionDenied,
					Message: "this call needs one more permission with these arguments. " + sayMissing(ctx, perm) + hint + mcpPolicyDecision()}), nil
			}
		}
	}
	tool, err = h.withActPerms(ctx, tool, tenantID, canonical)
	if err != nil {
		h.logger.Warn("mcp acts: judge the call", "tool", tool.Name, "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err)), nil
	}
	way, records := actWay(ctx, tool, canonical), tool.count(canonical)
	if tool.list && records > 1 && way != aiact.WayRun && way != aiact.WayAsk {
		if text := h.manyRefused(ctx, tool, tenantID, canonical); text != "" {
			return toolErrorResult(mcpError{Code: mcpErrInvalidArgument, Message: text}), nil
		}
	}
	switch id := args["confirmation_id"].(type) {
	case nil:
	case string:
		if id != "" {
			return h.answerAgain(ctx, p, tool, mcpoauthapp.ArgsDigest(tool.Name, args), id), nil
		}
	default: // it asked about an earlier change; never run this one instead
		return toolErrorResult(mcpError{Code: mcpErrInvalidArgument, Message: "confirmation_id must be text"}), nil
	}
	judged, way, err := h.callWay(ctx, tool, tenantID, canonical)
	if err != nil {
		h.logger.Warn("mcp acts: judge the call", "tool", tool.Name, "error", logger.SanitizeError(err))
		return toolErrorResult(classifyMCPError(err)), nil
	}
	if way != aiact.WayRun && way != aiact.WayAsk {
		return toolErrorResult(actOffError()), nil
	}
	if tool.check != nil {
		if err := tool.check(canonical); err != nil {
			return toolErrorResult(classifyMCPError(err)), nil
		}
	}
	// A preview writes nothing, and a person is not asked to confirm nothing.
	if preview, _ := args["preview"].(bool); tool.dry != nil && (preview || way == aiact.WayAsk) {
		if res := h.dryAct(ctx, tool, tenantID, canonical); res != nil {
			return res, nil
		}
	}
	if way == aiact.WayAsk {
		return h.confirmAct(r, p, tool, tenantID, args, canonical, askCause(ctx, judged, canonical)), nil // counted when the person presses
	}
	if terr := h.spendChange(ctx, p.TenantID, p.UserID, tool, records); terr != nil {
		return toolErrorResult(*terr), nil
	}
	if n := decisionNoteOf(ctx); n != nil {
		n.atOnce = judged != tool
	}
	return nil, func(ctx context.Context) ([]byte, *mcpError) {
		// Nobody is asked about this call, so nobody looks: what it changes
		// takes no reviewer's place, whatever the tool.
		return h.runRecorded(finding.WithoutAsking(ctx), tenantID, tool, canonical)
	}
}

// withActPerms is tool with the kinds of work of this call, where the stored
// records say them (tool.actPermsOf). On an error it returns tool as it is.
func (h *MCPHandler) withActPerms(ctx context.Context, tool *mcpTool, tenantID string, args json.RawMessage) (*mcpTool, error) {
	if tool.actPermsOf == nil {
		return tool, nil
	}
	perms, err := tool.actPermsOf(ctx, tenantID, args)
	if err != nil {
		return tool, err
	}
	t := *tool
	t.actPerms = func(json.RawMessage) []string { return perms }
	return &t, nil
}

// callWay is actWay for one call, with the kinds of work these arguments add
// (tool.alsoActs). judged is the tool the call was decided as: tool itself
// unless the call adds a kind.
func (h *MCPHandler) callWay(ctx context.Context, tool *mcpTool, tenantID string, args json.RawMessage) (judged *mcpTool, way aiact.Way, err error) {
	if tool.alsoActs == nil {
		return tool, actWay(ctx, tool, args), nil
	}
	groups, err := tool.alsoActs(ctx, tenantID, args)
	if err != nil || len(groups) == 0 {
		return tool, actWay(ctx, tool, args), err
	}
	t := *tool
	t.Acts = slices.Concat(tool.Acts, groups)
	return &t, actWay(ctx, &t, args), nil
}

// dryResult marks a result of dryAct for the audit entry; it is not sent.
const dryResult = "dry"

// dryAct is the result of a call that writes nothing, or nil where the call
// has something to do.
func (h *MCPHandler) dryAct(ctx context.Context, tool *mcpTool, tenantID string, args json.RawMessage) map[string]any {
	// Run like any call: the same guard, size limit and error words.
	stand := *tool
	stand.Write, stand.Propose = false, false // nothing can be half written
	answered := false
	stand.call = func(ctx context.Context, tenantID string, args json.RawMessage) (any, error) {
		out, ok, err := tool.dry(ctx, tenantID, args)
		answered = ok
		return out, err
	}
	text, terr := h.callTool(ctx, tenantID, &stand, args)
	switch {
	case terr != nil:
		return toolErrorResult(*terr)
	case !answered:
		return nil
	}
	res := toolResult(string(text), false)
	res[dryResult] = true
	return res
}

// actOffError is the refusal of an act the organization keeps from AI.
func actOffError() mcpError {
	return mcpError{Code: mcpErrAIActOff, Message: "your organization does not let AI do this; do it in " + brand.Name() + "." + mcpPolicyDecision()}
}

// ActCounter counts the changes of one application in a window; the redis
// counters of the API implement it.
type ActCounter interface {
	Allow(ctx context.Context, key string) (*redis.MiddlewareRateLimitResult, error)
}

// RecordCounter counts the records one application changes in a window: all
// of n, or none.
type RecordCounter interface {
	AllowN(ctx context.Context, key string, n int) (*redis.MiddlewareRateLimitResult, error)
}

// SetActRecordLimit sets the counter of records of a day.
func (h *MCPHandler) SetActRecordLimit(day RecordCounter) { h.actRecords = day }

// spendChange counts a change once, before it runs: when it is made at once,
// or when the person presses it on our page. Every change counts its records;
// only a tool outside the class of work also counts as an act of the hour and
// the day.
func (h *MCPHandler) spendChange(ctx context.Context, tenantID, userID string, tool *mcpTool, records int) *mcpError {
	if classOfAct(tool.Name) != actWork {
		if terr := h.spendAct(ctx, tenantID, userID); terr != nil {
			return terr
		}
	}
	return h.spendRecords(ctx, tenantID, userID, records)
}

// actKey names what is counted: one application acting for one person.
func actKey(ctx context.Context, tenantID, userID string) string {
	key := tenantID + ":" + userID + ":"
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		key += p.ClientID
	}
	return key
}

// spendRecords counts the records of one call, before any of them changes.
func (h *MCPHandler) spendRecords(ctx context.Context, tenantID, userID string, n int) *mcpError {
	res, err := h.actRecords.AllowN(ctx, actKey(ctx, tenantID, userID), n)
	if err != nil {
		h.logger.Warn("mcp acts: count records", "error", logger.SanitizeError(err))
		return &mcpError{Code: mcpErrUnavailable, Message: "the change could not be counted, so nothing was changed; try again", Retryable: true}
	}
	if !res.Allowed {
		wait := waitSeconds(res.RetryAt)
		return &mcpError{Code: mcpErrRateLimited, Retryable: true, RetryAfterSeconds: wait,
			Message: fmt.Sprintf("this application changes at most %d records a day for the user, and this call names %d while %d are left; "+
				"nothing was changed. Wait %d seconds, then go on with the rest.", MCPActRecordsPerDay, n, res.Remaining, wait)}
	}
	return nil
}

// SetActLimits sets the counters of an hour and a day. Without them the
// handler counts in memory.
func (h *MCPHandler) SetActLimits(hour, day ActCounter) { h.actHour, h.actDay = hour, day }

// spendAct counts one change of the application that ctx belongs to. It
// refuses when the application made too many, and when they cannot be counted.
func (h *MCPHandler) spendAct(ctx context.Context, tenantID, userID string) *mcpError {
	key := actKey(ctx, tenantID, userID)
	for _, c := range []ActCounter{h.actHour, h.actDay} {
		res, err := c.Allow(ctx, key)
		if err != nil {
			h.logger.Warn("mcp acts: count", "error", logger.SanitizeError(err))
			return &mcpError{Code: mcpErrUnavailable, Message: "the change could not be counted, so nothing was changed; try again", Retryable: true}
		}
		if !res.Allowed {
			wait := waitSeconds(res.RetryAt)
			return &mcpError{Code: mcpErrRateLimited, Retryable: true, RetryAfterSeconds: wait,
				Message: fmt.Sprintf("this application made too many changes for the user (at most %d an hour and %d a day); "+
					"nothing was changed. Wait %d seconds (%d minutes), then go on with the rest.", MCPActsPerHour, MCPActsPerDay, wait, (wait+59)/60)}
		}
	}
	return nil
}

// waitSeconds is how long to wait for retryAt, at least one second.
func waitSeconds(retryAt time.Time) int {
	return max(1, int(math.Ceil(time.Until(retryAt).Seconds())))
}

// memoryActCounter is a sliding window in this process.
type memoryActCounter struct {
	limit  int
	window time.Duration

	mu   sync.Mutex
	seen map[string][]time.Time
}

func newMemoryActCounter(limit int, window time.Duration) *memoryActCounter {
	return &memoryActCounter{limit: limit, window: window, seen: map[string][]time.Time{}}
}

func (c *memoryActCounter) Allow(ctx context.Context, key string) (*redis.MiddlewareRateLimitResult, error) {
	return c.AllowN(ctx, key, 1)
}

func (c *memoryActCounter) AllowN(_ context.Context, key string, n int) (*redis.MiddlewareRateLimitResult, error) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, at := range c.seen {
		at = slices.DeleteFunc(at, func(t time.Time) bool { return now.Sub(t) >= c.window })
		if len(at) == 0 {
			delete(c.seen, k)
		} else {
			c.seen[k] = at
		}
	}
	at := c.seen[key]
	if len(at)+n > c.limit {
		retry := now.Add(c.window)
		if len(at) > 0 {
			retry = at[0].Add(c.window)
		}
		return &redis.MiddlewareRateLimitResult{Remaining: max(c.limit-len(at), 0), RetryAt: retry}, nil
	}
	c.seen[key] = append(at, slices.Repeat([]time.Time{now}, n)...)
	return &redis.MiddlewareRateLimitResult{Allowed: true, Remaining: c.limit - len(at) - n}, nil
}
