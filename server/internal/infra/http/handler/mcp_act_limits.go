package handler

// How many findings one application changes for one person
// (docs/specs/ai-acts.md, R12). The organization sets the limits; what a
// person presses on our page is their own act and is not counted.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// pathAIActs is where the organization sets the limits.
const pathAIActs = "/settings/ai/actions"

// ChangeQuota counts changed findings against several limits at once
// (*redis.Quota; in this process *redis.MemoryQuota).
type ChangeQuota interface {
	Take(ctx context.Context, n int, windows ...redis.QuotaWindow) (redis.QuotaResult, error)
}

// SetChangeQuota sets the counter. Without it the handler counts in memory.
func (h *MCPHandler) SetChangeQuota(q ChangeQuota) { h.changeQuota = q }

// actLimit is one limit as an application reads it.
type actLimit struct {
	NoLimit bool   `json:"no_limit,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	Per     string `json:"per"`
	Left    *int   `json:"left,omitempty"`
	// MoreFrom is when the findings of a refused call fit, or when the next
	// one does.
	MoreFrom string `json:"more_from,omitempty"`
}

// countedCallKey marks a call that was counted before it ran.
type countedCallKey struct{}

func withCountedCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, countedCallKey{}, true)
}

// callIsCounted says whether ctx runs such a call, and not the press of a
// person.
func callIsCounted(ctx context.Context) bool {
	counted, _ := ctx.Value(countedCallKey{}).(bool)
	return counted
}

// limitOfAct is the limit of an hour a tool counts against.
func limitOfAct(tool string) tenant.ActsLimit {
	if classOfAct(tool) == actWork {
		return tenant.ActsLimitWork
	}
	return tenant.ActsLimitOutside
}

// changeWindows are the limits of the organization for the application p.
func (h *MCPHandler) changeWindows(ctx context.Context, p *mcpoauthapp.Principal, limits ...tenant.ActsLimit) []redis.QuotaWindow {
	out := make([]redis.QuotaWindow, len(limits))
	for i, l := range limits {
		n, ok := mcpPolicyOf(ctx).ActsLimit(l)
		if !ok {
			h.logger.Warn("mcp acts: the stored limit is not valid, the default holds", "limit", string(l), "tenant_id", p.TenantID)
		}
		w := redis.QuotaWindow{Key: changeKey("mcp-changes-"+string(l), p), Limit: n, Window: time.Hour, Slot: time.Minute}
		if l.PerDay() {
			w.Window, w.Slot = 24*time.Hour, 15*time.Minute
		}
		out[i] = w
	}
	return out
}

// changeKey names what is counted: one application acting for one person of
// one organization.
func changeKey(name string, p *mcpoauthapp.Principal) string {
	return redis.QuotaKey(name, p.TenantID+":"+p.UserID, p.ClientID)
}

func perOf(w redis.QuotaWindow) string {
	if w.Window > time.Hour {
		return tenant.ActsPerDay
	}
	return tenant.ActsPerHour
}

// spendChange counts the n findings of one call before any of them changes:
// all, or none when one limit does not hold them. It returns the limit that is
// nearly used up, if one is.
func (h *MCPHandler) spendChange(ctx context.Context, p *mcpoauthapp.Principal, tool *mcpTool, n int) (*actLimit, *mcpError) {
	kinds := []tenant.ActsLimit{limitOfAct(tool.Name), tenant.ActsLimitDay}
	windows := h.changeWindows(ctx, p, kinds...)
	most := 0
	for _, w := range windows {
		if w.Limit > 0 && (most == 0 || w.Limit < most) {
			most = w.Limit
		}
	}
	if most > 0 && n > most {
		return nil, &mcpError{Code: mcpErrRateLimited, say: "The call names too many findings. Send smaller calls.",
			Message: fmt.Sprintf("Nothing was changed. One call may name at most %d findings here. Send smaller calls.", most)}
	}
	res, err := h.changeQuota.Take(ctx, n, windows...)
	if err != nil {
		h.logger.Warn("mcp acts: count", "error", logger.SanitizeError(err))
		if most == 0 {
			return nil, nil // there is no limit to hold
		}
		return nil, &mcpError{Code: mcpErrUnavailable, Message: "the change could not be counted, so nothing was changed; try again", Retryable: true}
	}
	if !res.Taken {
		return nil, h.overLimit(ctx, p, tool, kinds, res, n)
	}
	return nearLimit(res), nil
}

// nearLimit is the limit with the least left, when a fifth or less of it is.
func nearLimit(res redis.QuotaResult) *actLimit {
	var near *redis.QuotaState
	for i := range res.Windows {
		w := &res.Windows[i]
		if w.Limit > 0 && w.Left()*5 <= w.Limit && (near == nil || w.Left() < near.Left()) {
			near = w
		}
	}
	if near == nil {
		return nil
	}
	return limitView(*near, near.FreeAt(near.Left()+1))
}

func limitView(w redis.QuotaState, more time.Time) *actLimit {
	if w.Limit == 0 {
		return &actLimit{NoLimit: true, Per: perOf(w.QuotaWindow)}
	}
	left := w.Left()
	out := &actLimit{Limit: w.Limit, Per: perOf(w.QuotaWindow), Left: &left}
	if !more.IsZero() {
		out.MoreFrom = more.UTC().Format(time.RFC3339)
	}
	return out
}

// overLimit is the refusal of n findings. Where two limits refuse, it names
// the one that holds longer.
func (h *MCPHandler) overLimit(ctx context.Context, p *mcpoauthapp.Principal, tool *mcpTool, kinds []tenant.ActsLimit, res redis.QuotaResult, n int) *mcpError {
	var over redis.QuotaState
	var kind tenant.ActsLimit
	var at time.Time
	left := math.MaxInt
	for i, w := range res.Windows {
		if w.Limit > 0 {
			left = min(left, w.Left())
		}
		if free := w.FreeAt(n); !w.Fits(n) && free.After(at) {
			over, kind, at = w, kinds[i], free
		}
	}
	what, per, notice := "change", "an hour", noticeLimitChanges
	switch {
	case kind.PerDay():
		per, notice = "a day", noticeLimitDay
	case kind == tenant.ActsLimitOutside && (tool.Name == toolNameReportFix || tool.Name == toolNameRequestRetest):
		what, notice = "report fixes and ask for re-checks on", noticeLimitFixes
	}
	wait := max(1, int(math.Ceil(at.Sub(res.At).Seconds())))
	next := fmt.Sprintf("Go on after %s.", waitWords(wait))
	if left > 0 {
		next = fmt.Sprintf("Send %d now, or go on with all of them after %s.", left, waitWords(wait))
	}
	// Owners and administrators hold every permission, read for this call.
	// The sentence only shows the way: the page asks for the right itself.
	may, who := p.HeldAll, " An administrator of the organization can change this limit."
	e := &mcpError{Code: mcpErrRateLimited, Retryable: true, RetryAfterSeconds: wait, ChangeLimit: limitView(over, at)}
	if may {
		who = ""
		if e.ChangeAt = h.consoleURL(pathAIActs, p.TenantID); e.ChangeAt != "" {
			who = " The user may change this limit at " + e.ChangeAt + "."
		}
	}
	e.Message = fmt.Sprintf("Nothing was changed. Your organization lets this application %s %d findings %s for the user; %d are left now. %s "+
		"The findings stay as they are.%s", what, over.Limit, per, over.Left(), next, who)
	h.tellLimit(ctx, p, notice, over.Limit, at, may)
	return e
}

// waitWords is a time to wait in whole minutes, or hours when it is long.
func waitWords(seconds int) string {
	n, unit := (seconds+59)/60, "minute"
	if n >= 120 {
		n, unit = (n+59)/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// with adds the limit to the JSON object an application gets as its answer.
func (l *actLimit) with(answer []byte) []byte {
	body := bytes.TrimSpace(answer)
	if l == nil || len(body) < 3 || body[0] != '{' || body[len(body)-1] != '}' {
		return answer
	}
	b, err := json.Marshal(l)
	if err != nil {
		return answer
	}
	return fmt.Appendf(nil, `%s,"change_limit":%s}`, body[:len(body)-1], b)
}

// changeLimits are the limits as they stand, for about_connection. Reading
// them counts nothing. Nil when they cannot be read.
func (h *MCPHandler) changeLimits(ctx context.Context, p *mcpoauthapp.Principal) map[tenant.ActsLimit]*actLimit {
	kinds := tenant.ActsLimits()
	res, err := h.changeQuota.Take(ctx, 0, h.changeWindows(ctx, p, kinds...)...)
	if err != nil {
		h.logger.Warn("mcp acts: read the limits", "error", logger.SanitizeError(err))
		return nil
	}
	out := make(map[tenant.ActsLimit]*actLimit, len(kinds))
	for i, w := range res.Windows {
		var more time.Time
		if w.Limit > 0 && w.Left() == 0 {
			more = w.FreeAt(1)
		}
		out[kinds[i]] = limitView(w, more)
	}
	return out
}

// tellLimit tells the person that their application waits, at most once an
// hour. The refusal is given whether or not this works.
func (h *MCPHandler) tellLimit(ctx context.Context, p *mcpoauthapp.Principal, code string, limit int, more time.Time, mayChange bool) {
	if h.acts.Notifier == nil {
		return
	}
	tid, err1 := shared.IDFromString(p.TenantID)
	uid, err2 := shared.IDFromString(p.UserID)
	grant, err3 := shared.IDFromString(p.GrantID)
	if err1 != nil || err2 != nil || err3 != nil {
		return
	}
	told, err := h.changeQuota.Take(ctx, 1, redis.QuotaWindow{Key: changeKey("mcp-changes-told", p), Limit: 1, Window: time.Hour, Slot: time.Minute})
	if err != nil || !told.Taken {
		return
	}
	msg := limitNotice(proposalClientName(p.ClientName, p.ClientID), code, limit, more)
	title, body := limitNoticeText(msg)
	url := "/settings/me/connected-apps"
	if mayChange {
		url = pathAIActs
	}
	ctx, cancel := afterAct(ctx)
	defer cancel()
	if err := h.acts.Notifier.Notify(ctx, notificationdom.NotificationParams{
		TenantID: tid, Audience: notificationdom.AudienceUser, AudienceID: &uid,
		NotificationType: notificationdom.TypeSystemAlert, Severity: notificationdom.SeverityMedium,
		Title: title, Body: body, Message: msg, ListMerge: mergeLimitNotice,
		ResourceType: "mcp_connection", ResourceID: &grant, URL: url,
	}); err != nil {
		h.logger.Warn("mcp acts: notice of a limit", "error", logger.SanitizeError(err))
	}
}

const (
	// What was paused: fix reports and re-checks, another change, or all
	// changes of the day.
	noticeLimitCode    = "mcp.limit_reached_"
	noticeLimitFixes   = noticeLimitCode + "fixes"
	noticeLimitChanges = noticeLimitCode + "changes"
	noticeLimitDay     = noticeLimitCode + "day"

	noticeLimit  = "limit"
	noticeMoreAt = "more_at"
)

func limitNotice(app, code string, limit int, more time.Time) *notificationdom.Message {
	return notificationdom.Msg(code, noticeApp, app, noticeLimit, limit, noticeMoreAt, more.UTC().Format(time.RFC3339))
}

func limitNoticeText(m *notificationdom.Message) (title, body string) {
	app, _ := m.Params[noticeApp].(string)
	more, _ := m.Params[noticeMoreAt].(string)
	paused, per := " paused changes", "an hour"
	switch m.Code {
	case noticeLimitFixes:
		paused = " paused fix reports and re-checks"
	case noticeLimitDay:
		per = "a day"
	}
	return app + paused, fmt.Sprintf("It reached the limit of %d findings %s. It can go on from %s. Nothing is lost: the other findings stay as they are.",
		noticeCount(m, noticeLimit), per, more)
}

// mergeLimitNotice puts the newer notice in the place of the unread one.
func mergeLimitNotice(existing, incoming *notificationdom.Message) (*notificationdom.Message, string, string, error) {
	if existing == nil || incoming == nil || !strings.HasPrefix(existing.Code, noticeLimitCode) {
		return nil, "", "", fmt.Errorf("%w: not the same notice", shared.ErrValidation)
	}
	title, body := limitNoticeText(incoming)
	return incoming, title, body, nil
}
