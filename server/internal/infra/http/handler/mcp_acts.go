package handler

// What an application may do for its person without asking
// (docs/specs/ai-acts.md). One decision, aiact.Decide, stands in front
// of every tool that changes something; the tool's own checks come after it
// and are those of its page in the console.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const mcpErrAIActOff = "ai_act_off"

// How many changes one application makes for one person.
const (
	MCPActsPerHour = 100
	MCPActsPerDay  = 500
)

type mcpPolicyKey struct{}

// withActs puts the organization's policy in ctx and keeps the kinds of
// reading it turned off for AI from every permission check that follows. It
// is read for each request, so a change holds from the next call.
func (h *MCPHandler) withActs(ctx context.Context, tenantID string) (context.Context, error) {
	if h.policies == nil {
		return ctx, nil // the defaults
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return ctx, err
	}
	p, err := h.policies.MCPPolicy(ctx, tid)
	if err != nil {
		return ctx, err
	}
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
func (h *MCPHandler) actWay(ctx context.Context, tenantID string, tool *mcpTool, args json.RawMessage) (aiact.Way, error) {
	way := aiact.DecideAct(mcpPolicyOf(ctx).AIActs(), tool.actPerm(), aiact.Facts{}, tool.Acts...)
	if way != aiact.WayRun || args == nil {
		return way, nil
	}
	// The person decides for each connection whether it asks, and one they
	// allowed before acts could run at once asks until they do.
	if p := middleware.GetMCPPrincipal(ctx); tool.Write && (p == nil || !p.RunsAtOnce) {
		return aiact.WayAsk, nil
	}
	if tool.asks != nil {
		ask, err := tool.asks(ctx, tenantID, args)
		if err != nil {
			return aiact.WayNever, err
		}
		if ask {
			return aiact.WayAsk, nil
		}
	}
	return way, nil
}

// beforeAct decides about a call that changes something: refuse it, answer
// with the page where the person confirms it, or let it run. It returns the
// result to send, or the canonical arguments to run the tool with.
func (h *MCPHandler) beforeAct(r *http.Request, tool *mcpTool, tenantID string, raw json.RawMessage) (map[string]any, json.RawMessage, bool) {
	ctx := r.Context()
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return toolErrorResult(mcpError{Code: mcpErrPermissionDenied, Message: "this tool needs a connection a person approved; API keys cannot change data." + mcpPolicyDecision()}), nil, true
	}
	args, canonical, err := strictArgs(tool, raw)
	if err != nil {
		//errmap:ok strictArgs names arguments in its own words, for the model that sent them
		return toolErrorResult(mcpError{Code: mcpErrInvalidArgument, Message: err.Error()}), nil, true
	}
	if tool.more != nil {
		for _, perm := range tool.more(canonical) {
			if !middleware.HasPermission(ctx, perm) {
				return toolErrorResult(mcpError{Code: mcpErrPermissionDenied,
					Message: "this call needs one more permission with these arguments. " + sayMissing(ctx, true, perm) + mcpPolicyDecision()}), nil, true
			}
		}
	}
	way, err := h.actWay(ctx, tenantID, tool, canonical)
	if err != nil {
		return toolErrorResult(classifyMCPError(err)), nil, true
	}
	if way != aiact.WayRun && way != aiact.WayAsk {
		return toolErrorResult(actOffError()), nil, true
	}
	id, _ := args["confirmation_id"].(string)
	if preview, _ := args["preview"].(bool); tool.dry != nil && id == "" && (preview || way == aiact.WayAsk) {
		if res := h.dryAct(ctx, tool, tenantID, canonical); res != nil {
			return res, nil, true
		}
	}
	if way == aiact.WayRun || id != "" {
		if terr := h.spendAct(ctx, p); terr != nil {
			return toolErrorResult(*terr), nil, true
		}
	}
	if way == aiact.WayAsk {
		return h.confirmAct(r, p, tool, tenantID, args, canonical)
	}
	return nil, canonical, false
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

// SetActLimits sets the counters of an hour and a day. Without them the
// handler counts in memory.
func (h *MCPHandler) SetActLimits(hour, day ActCounter) { h.actHour, h.actDay = hour, day }

// spendAct counts one change. It refuses when the application made too many,
// and when they cannot be counted.
func (h *MCPHandler) spendAct(ctx context.Context, p *mcpoauthapp.Principal) *mcpError {
	key := p.TenantID + ":" + p.UserID + ":" + p.ClientID
	for _, c := range []ActCounter{h.actHour, h.actDay} {
		res, err := c.Allow(ctx, key)
		if err != nil {
			h.logger.Warn("mcp acts: count", "error", logger.SanitizeError(err))
			return &mcpError{Code: mcpErrUnavailable, Message: "the change could not be counted, so nothing was changed; try again", Retryable: true}
		}
		if !res.Allowed {
			wait := time.Until(res.RetryAt).Round(time.Minute)
			if wait < time.Minute {
				wait = time.Minute
			}
			return &mcpError{Code: mcpErrRateLimited, Message: fmt.Sprintf("this application made too many changes for the user (at most %d an hour and %d a day); "+
				"nothing was changed. Tell the user, and try again in %d minutes.", MCPActsPerHour, MCPActsPerDay, int(wait.Minutes()))}
		}
	}
	return nil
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

func (c *memoryActCounter) Allow(_ context.Context, key string) (*redis.MiddlewareRateLimitResult, error) {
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
	if len(at) >= c.limit {
		return &redis.MiddlewareRateLimitResult{RetryAt: at[0].Add(c.window)}, nil
	}
	c.seen[key] = append(at, now)
	return &redis.MiddlewareRateLimitResult{Allowed: true, Remaining: c.limit - len(at) - 1}, nil
}
