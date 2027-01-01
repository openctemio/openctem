package handler

// The press on Confirm carries a change out (docs/specs/agent-press.md). What
// runs is the stored proposal, with the rights its connection has now; the
// browser only says which version of it the person saw.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A press goes on after its browser is gone, so each part has its own bound:
// the checks, the claim and the change itself.
const (
	pressCheckTimeout = time.Minute
	claimTimeout      = 10 * time.Second
	pressTimeout      = 5 * time.Minute
)

// What became of one record, and of the whole change.
const (
	outcomeDone    = "done"
	outcomeAsked   = "asked"
	outcomeLeftOut = "left_out"
	outcomeFailed  = "failed"
	// outcomePartly is of the whole change only: some records failed.
	outcomePartly = "partly"
	// outcomeNothing is of the whole change only: every record was left out.
	outcomeNothing = "nothing_changed"
	// outcomeUnknown is of the whole change only: it was cut off, so nobody
	// knows whether it was made.
	outcomeUnknown = "unknown"
)

// resultNoAnswer is the code of a record the tool said nothing about.
const resultNoAnswer = "no_answer"

// ChangeResult is what became of one record.
type ChangeResult struct {
	ID string `json:"id"`
	// Outcome is done, asked (a second person decides), left_out or failed.
	Outcome string `json:"outcome"`
	// Code is why, for left_out and failed.
	Code string `json:"code,omitempty"`
	// Created is the id of a record that was created.
	Created string `json:"created,omitempty"`
}

// ActResult is what became of a change, as it is kept.
type ActResult struct {
	// Outcome is done, partly, nothing_changed, failed or unknown.
	Outcome string `json:"outcome"`
	// Code is why the whole of it failed.
	Code string `json:"code,omitempty"`
	// Counts are the records by outcome, Records each of them; a change of a
	// tool that names no records has neither.
	Counts  map[string]int `json:"counts,omitempty"`
	Records []ChangeResult `json:"records,omitempty"`
	// Answer is what the application gets.
	Answer json.RawMessage `json:"answer,omitempty" swaggertype:"object"`
}

// ConfirmationPresser carries a confirmed change out (*MCPHandler).
type ConfirmationPresser interface {
	Press(r *http.Request, tenantID, userID, id shared.ID, digest string, records ...string) (*mcpoauthapp.ConfirmationView, error)
	// OwnSettingAsks reports whether v waits only because its person switched
	// on asking, so that the page can say where to switch it off.
	OwnSettingAsks(r *http.Request, v *mcpoauthapp.ConfirmationView) bool
}

// SetPresser makes Confirm carry the change out.
func (h *MCPConnectionsHandler) SetPresser(p ConfirmationPresser) { h.presser = p }

// SetSignInCheck lets a tool ask for a new sign-in before a press.
func (h *MCPHandler) SetSignInCheck(c middleware.RecentAuthChecker, p middleware.StepUpPolicyProvider) {
	h.signIns, h.signInRules = c, p
}

// errPressEnded: the connection has ended, or may not do this any more.
var errPressEnded = errors.New("the connection may not do this now")

// pressLimitedError: the application made too many changes, or they cannot be
// counted now.
type pressLimitedError struct{ mcpError }

func (e pressLimitedError) Error() string { return e.Code }

// noLongerAsShownError: the change is not what the person saw. View is the
// change as it is now, which the next press can carry out; nil when it cannot
// be done any more. Findings say what differs where there is no card.
type noLongerAsShownError struct {
	View     *mcpoauthapp.ConfirmationView
	Findings *ConfirmationChange
}

func (e *noLongerAsShownError) Error() string { return "the change is no longer as it was shown" }

// Press carries out the confirmation id of the person who presses, in the
// version digest that they saw, and returns it with its result. Nothing runs
// on an error. records, when given, are the ones the person chose: the others
// stay as they are (only a tool with byRecord takes less than all).
func (h *MCPHandler) Press(r *http.Request, tenantID, userID, id shared.ID, digest string, records ...string) (*mcpoauthapp.ConfirmationView, error) {
	session := r.Context()
	v, err := h.confirmer.GetConfirmation(session, tenantID, userID, id)
	if err != nil {
		return nil, err
	}
	// An application cannot press for its person.
	if !v.Waits() || middleware.IsDelegatedCredential(session) {
		return nil, mcpoauth.ErrNotFound
	}
	tool := h.toolNamed(v.Tool)
	if tool == nil || !tool.changes() || len(v.Args) == 0 || (tool.plan == nil && tool.prepare == nil) {
		return nil, h.pressStopped(r, v, errPressEnded)
	}
	if digest != v.ViewDigest {
		return nil, &noLongerAsShownError{View: v}
	}
	pick, err := chosenItems(v, tool, records)
	if err != nil {
		return nil, err
	}
	ctx, cancel, err := h.pressContext(session, v)
	if err != nil {
		return nil, h.pressStopped(r, v, err)
	}
	defer cancel()
	if ctx, err = h.mayPress(ctx, v, tool); err != nil {
		return nil, h.pressStopped(r, v, err)
	}
	// stillAsShown marks a pressed decision page that still holds.
	ctx, _ = withDecisionNote(ctx, r.WithContext(ctx))
	tier, err := h.pressChosen(ctx, v, tool, &pick)
	if err != nil {
		return nil, h.pressStopped(r, v, err)
	}
	// After the checks, so that a press they refuse does not use up the
	// sign-in; before the count, so that a press that asks for one is not
	// counted twice.
	if ctx, err = middleware.SignedInAgain(session, ctx, h.signIns, h.signInRules, tier); err != nil {
		return nil, err
	}
	if terr := h.spendChange(ctx, tenantID.String(), userID.String(), tool, pick.records(tool, v.Args)); terr != nil {
		return nil, pressLimitedError{*terr}
	}
	if err := h.claim(session, v, oauthActor(r), pick.chosen...); err != nil {
		return nil, err
	}
	v.Status = mcpoauth.ConfirmationUsed
	h.runAct(ctx, r, v, tool, pick)
	return v, nil
}

// claim makes this press the one that carries v out. A browser that closes
// meanwhile must not leave a change that counts as made and never ran.
func (h *MCPHandler) claim(session context.Context, v *mcpoauthapp.ConfirmationView, actor mcpoauthapp.Actor, chosen ...string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(session), claimTimeout)
	defer cancel()
	return h.confirmer.ClaimConfirmation(ctx, v, actor, chosen...)
}

// pressContext is the context of a call of the connection that asked, with
// its rights of now. It ends after pressCheckTimeout.
func (h *MCPHandler) pressContext(session context.Context, v *mcpoauthapp.ConfirmationView) (context.Context, context.CancelFunc, error) {
	p, err := h.confirmer.PrincipalOfConnection(session, v.TenantID, v.UserID, v.GrantID)
	if errors.Is(err, mcpoauthapp.ErrInvalidToken) {
		return nil, nil, errPressEnded
	}
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(middleware.ActAsConnection(session, p), pressCheckTimeout)
	return ctx, cancel, nil
}

// mayPress checks that the connection of ctx may still make the change, and
// returns ctx with the organization's rules for AI agents.
func (h *MCPHandler) mayPress(ctx context.Context, v *mcpoauthapp.ConfirmationView, tool *mcpTool) (context.Context, error) {
	tenantID := v.TenantID.String()
	ctx, err := h.withActs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if terr := h.toolGate(ctx, tenantID, tool); terr != nil {
		return nil, cmp.Or(ctx.Err(), errPressEnded) // out of time says nothing about the connection
	}
	if tool.more != nil && slices.ContainsFunc(tool.more(v.Args), func(p string) bool { return !holds(ctx, p) }) {
		return nil, errPressEnded
	}
	tool, err = h.withActPerms(ctx, tool, tenantID, v.Args)
	if err != nil {
		return nil, err
	}
	if way := actWay(ctx, tool, v.Args); way != aiact.WayRun && way != aiact.WayAsk {
		return nil, errPressEnded
	}
	return ctx, nil
}

// pressCheck works the change out again for exactly the records that were
// shown. When it is another one now, that one is stored in its place.
// It returns the sign-in rule that the press must pass.
func (h *MCPHandler) pressCheck(ctx context.Context, v *mcpoauthapp.ConfirmationView, tool *mcpTool) (stepup.Tier, error) {
	tier := tool.signInTier(v.Args)
	now := &actProposal{Tool: tool, Args: v.Args, Digest: v.ArgsDigest}
	if tool.plan == nil && tool.changed == nil {
		var err error
		if now.Summary, now.Message, err = tool.prepare(ctx, v.TenantID.String(), v.Args); err != nil {
			return tier, err
		}
		return tier, h.stillAsShown(ctx, v, now)
	}
	if tool.plan == nil {
		c, err := tool.actChange(ctx, v.TenantID.String(), v.SummaryParams)
		if err == nil && c != nil {
			err = &noLongerAsShownError{Findings: c}
		}
		return tier, err
	}
	items, err := storedItems(v.Items)
	if err != nil {
		return tier, err
	}
	left, err := shownLeftOut(v.SummaryParams)
	if err != nil {
		return tier, err
	}
	if err := h.plan(ctx, v.TenantID.String(), now, itemIDs(items), left); err != nil {
		return tier, err
	}
	if slices.ContainsFunc(now.Items, func(i ChangeItem) bool { return !slices.Contains(itemIDs(items), i.ID) }) {
		return tier, fmt.Errorf("%s plans records that were not shown", tool.Name)
	}
	return now.SignIn, h.stillAsShown(ctx, v, now)
}

// stillAsShown compares now, the change as it is now, with what the person
// saw. Another one is stored in its place for the next press.
func (h *MCPHandler) stillAsShown(ctx context.Context, v *mcpoauthapp.ConfirmationView, now *actProposal) error {
	p, err := now.stored()
	if err != nil {
		return err
	}
	if p.Digest() == v.ViewDigest {
		// The pressed page says the decision is applied, and is the page of now.
		if n := decisionNoteOf(ctx); n != nil && p.Message != nil && strings.HasPrefix(p.Message.Code, decideFindingStatusCode) {
			n.confirmedNow = true
		}
		return nil
	}
	view, err := h.confirmer.ReplaceConfirmation(ctx, v, p)
	if err != nil {
		return err
	}
	return &noLongerAsShownError{View: view}
}

// pressStopped records why a press did nothing. An error of the tool's own
// check says that the change cannot be made any more.
func (h *MCPHandler) pressStopped(r *http.Request, v *mcpoauthapp.ConfirmationView, err error) error {
	reason := ""
	switch {
	case errors.Is(err, mcpoauth.ErrNotFound):
		return err // answered meanwhile
	case errors.Is(err, mcpoauthapp.ErrRightsUnread):
		return err // nothing is known about the change: it can be pressed again
	case errors.Is(err, errPressEnded):
		reason = mcpoauthapp.StoppedEnded
	case errors.As(err, new(mcpRestrictedError)):
		reason = mcpoauthapp.StoppedRestricted
	case errors.As(err, new(*noLongerAsShownError)):
		reason = mcpoauthapp.StoppedChanged
	default:
		if classifyMCPError(err).Retryable {
			return err
		}
		h.logger.Info("mcp press: the change cannot be made any more", "tool", v.Tool, "error", logger.SanitizeError(err))
		reason, err = mcpoauthapp.StoppedChanged, &noLongerAsShownError{}
	}
	h.confirmer.ConfirmationStopped(r.Context(), v.TenantID, v.UserID, v.ID, reason, oauthActor(r))
	return err
}

// runAct runs the claimed change v and keeps its result, in v too. It has the
// whole pressTimeout, whatever the checks took.
func (h *MCPHandler) runAct(ctx context.Context, r *http.Request, v *mcpoauthapp.ConfirmationView, tool *mcpTool, pick pressPick) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pressTimeout)
	defer cancel()
	var res *ActResult
	if tool.carry == nil {
		res = &ActResult{Outcome: outcomeDone}
		text, terr := h.callTool(withShownChange(ctx, v.SummaryParams), v.TenantID.String(), tool, v.Args)
		switch {
		case terr != nil && terr.ran:
			text = nil // the change was made; only its answer cannot be given
		case terr != nil:
			res.Outcome, res.Code = outcomeOfError(terr.Code), terr.Code
			text = errorAnswer(*terr)
		default:
			res.madeInPart(text)
		}
		res.Answer = text
	} else {
		items, err := storedItems(v.Items)
		if pick.run != nil {
			items = pick.run
		}
		if err != nil { // pressCheck read them
			res = &ActResult{Outcome: outcomeFailed, Code: mcpErrInternal}
		} else {
			res = h.carryOut(ctx, v.TenantID.String(), tool, v.Args, items, v.ID.String(), pick.skipped...)
		}
	}
	v.Result = h.keepResult(ctx, v.TenantID, v.ID, res)
	outcome := auditdom.ResultSuccess
	failed := res.Outcome == outcomeFailed || res.Outcome == outcomeUnknown
	if failed {
		outcome = auditdom.ResultFailure
	}
	h.auditToolCall(r.WithContext(ctx), v.TenantID.String(), tool, v.Args, outcome, failed, len(res.Answer),
		"confirmation_id", v.ID.String(), "outcome", res.Outcome)
}

// carryOut makes the change for exactly items. A record the tool does not
// answer for counts as failed, and one it was not given is ignored. skipped
// are records that stay as they are without the tool being asked; they are in
// the result with their reason.
func (h *MCPHandler) carryOut(ctx context.Context, tenantID string, tool *mcpTool, args json.RawMessage, items []ChangeItem, id string, skipped ...ChangeResult) *ActResult {
	got, err := h.carrySafely(ctx, tenantID, tool, args, items)
	res := &ActResult{Counts: map[string]int{}, Records: make([]ChangeResult, 0, len(items))}
	missing := resultNoAnswer
	if err != nil {
		h.logger.Warn("mcp change failed", "tool", tool.Name, "error", logger.SanitizeError(err))
		missing = classifyMCPError(err).Code
		res.Code = missing
	}
	for _, it := range items {
		c := ChangeResult{ID: it.ID, Outcome: outcomeFailed, Code: missing}
		if i := slices.IndexFunc(got, func(g ChangeResult) bool { return g.ID == it.ID }); i >= 0 {
			c = got[i].checked()
		}
		res.Counts[c.Outcome]++
		res.Records = append(res.Records, c)
	}
	switch n := res.Counts[outcomeFailed]; {
	case res.Counts[outcomeLeftOut] == len(items):
		res.Outcome = outcomeNothing
	case n == 0 && err == nil:
		res.Outcome = outcomeDone
	case n == len(items) && err != nil && interruptedCode(missing):
		res.Outcome, res.Code = outcomeUnknown, mcpErrOutcomeUnknown
	case n == len(items):
		res.Outcome = outcomeFailed
	default:
		res.Outcome = outcomePartly
	}
	for _, c := range skipped {
		res.Counts[c.Outcome]++
		res.Records = append(res.Records, c)
		// what the person did not choose was not asked of the change
		if c.Code != leftNotChosen && res.Outcome == outcomeDone {
			res.Outcome = outcomePartly
		}
	}
	res.Answer = carriedAnswer(tool, res, id)
	return res
}

func (h *MCPHandler) carrySafely(ctx context.Context, tenantID string, tool *mcpTool, args json.RawMessage, items []ChangeItem) (out []ChangeResult, err error) {
	var terr *mcpError
	defer func() {
		if terr != nil {
			err = errors.New("the tool panicked")
		}
	}()
	defer h.recoverCall(tool.Name, &terr)
	return tool.carry(ctx, tenantID, args, items)
}

var resultCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// checked keeps free text out of a result: codes only.
func (c ChangeResult) checked() ChangeResult {
	if !slices.Contains([]string{outcomeDone, outcomeAsked, outcomeLeftOut, outcomeFailed}, c.Outcome) {
		c.Outcome = outcomeFailed
	}
	if _, err := shared.IDFromString(c.Created); err != nil {
		c.Created = ""
	}
	if c.Code != "" && !resultCode.MatchString(c.Code) {
		c.Code = mcpErrInternal
	}
	return c
}

// carriedAnswer is what the application reads: the counts, and the records
// that were not simply done.
func carriedAnswer(tool *mcpTool, res *ActResult, id string) json.RawMessage {
	open := slices.DeleteFunc(slices.Clone(res.Records), func(c ChangeResult) bool { return c.Outcome == outcomeDone })
	state, say := res.head()
	out := answered(map[string]any{argStatus: res.Outcome, "change_id": id, "counts": res.Counts, "not_done": open}, state, say)
	if state == answerPartlyDone {
		out[answerNext] = nextAfterPart
	}
	for _, c := range res.Records {
		if c.Created != "" {
			out["created"] = c.Created
		}
	}
	if tool.tell != nil {
		tool.tell(out, res)
	}
	b, _ := json.Marshal(out)
	return headFirst(b)
}

// madeInPart takes over from the answer of a tool that it changed only some
// of the records, or none because a second person decides, so that the page
// does not say done either.
func (r *ActResult) madeInPart(answer json.RawMessage) {
	var a struct {
		State  string         `json:"state"`
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(answer, &a); err == nil && a.State == answerPartlyDone {
		r.Outcome, r.Counts = outcomePartly, a.Counts
	} else if a.State == answerWaiting { // a second person decides; nothing changed yet
		r.Counts = a.Counts
	}
}

// interruptedCode reports whether an error with this code says nothing about
// the outcome of a change that had started.
func interruptedCode(code string) bool {
	return code == mcpErrInternal || code == mcpErrUnavailable || code == mcpErrOutcomeUnknown
}

func outcomeOfError(code string) string {
	if interruptedCode(code) {
		return outcomeUnknown
	}
	return outcomeFailed
}

// head is the state and the sentence for what became of a change.
func (r *ActResult) head() (state, say string) {
	done, asked, left, failed := r.Counts[outcomeDone], r.Counts[outcomeAsked], r.Counts[outcomeLeftOut], r.Counts[outcomeFailed]
	var parts []string
	for _, p := range []struct {
		n    int
		text string
	}{{asked, "%d wait for another person to decide"}, {left, "%d left as they are"}, {failed, "%d failed"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf(p.text, p.n))
		}
	}
	rest := strings.Join(parts, ", ")
	switch {
	case r.Outcome == outcomeUnknown:
		return errorHead(mcpErrOutcomeUnknown)
	case len(r.Counts) == 0 && r.Outcome == outcomeDone:
		return answerDone, sayDone + "The change was made."
	case len(r.Counts) == 0:
		return errorHead(r.Code)
	case done > 0 && rest == "":
		return answerDone, sayDone + fmt.Sprintf("Records changed: %d.", done)
	case done > 0:
		return answerPartlyDone, sayPartlyDone + fmt.Sprintf("Records changed: %d. Of the others: %s.", done, rest)
	case asked > 0:
		return answerWaiting, sayNotDoneYet + "Of the records, " + rest + "."
	}
	return answerNothingChanged, sayNotDone + "Nothing was changed: " + rest + "."
}

// shownLeftOut are the records the card counted as left out.
func shownLeftOut(params map[string]any) ([]ChangeCount, error) {
	view, err := shownView(params)
	return view.LeftOut, err
}

// shownView is the card of a stored change.
func shownView(params map[string]any) (ChangeView, error) {
	var view ChangeView
	raw, err := json.Marshal(params[changeViewParam])
	if err != nil {
		return view, err
	}
	err = json.Unmarshal(raw, &view)
	return view, err
}

// keepResult stores what became of a change and returns it. The change ran
// already: a result that cannot be stored is stored without its answer and
// its records, so that its outcome is known.
func (h *MCPHandler) keepResult(ctx context.Context, tenantID, id shared.ID, res *ActResult) json.RawMessage {
	ctx, cancel := afterAct(ctx)
	defer cancel()
	raw, err := json.Marshal(res)
	if err == nil {
		err = h.confirmer.SaveConfirmationResult(ctx, tenantID, id, raw)
	}
	if err == nil {
		return raw
	}
	h.logger.Warn("mcp change: result stored without its answer", "confirmation_id", id.String(), "error", logger.SanitizeError(err))
	raw, err = json.Marshal(ActResult{Outcome: res.Outcome, Code: res.Code, Counts: res.Counts})
	if err == nil {
		err = h.confirmer.SaveConfirmationResult(ctx, tenantID, id, raw)
	}
	if err != nil {
		h.logger.Error("mcp change: result not stored", "confirmation_id", id.String(), "error", logger.SanitizeError(err))
	}
	return raw
}

// storedAnswer is what the application reads of the stored result raw of the
// change id. A result kept without its answer says how the change ended.
func storedAnswer(raw json.RawMessage, id string) (ActResult, error) {
	var res ActResult
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Answer) > 0 {
		return res, err
	}
	var err error
	res.Answer, err = outcomeOnly(res, id)
	return res, err
}

// outcomeOnly is the answer for a change that ran when its own answer cannot
// be given. id names it, "" when it was not stored.
func outcomeOnly(res ActResult, id string) (json.RawMessage, error) {
	state, say := res.head()
	out := answered(map[string]any{argStatus: res.Outcome, answerNext: "The change ran, but its full answer cannot be given. Read the records again to see what was done; do not repeat the change."}, state, say)
	if id != "" {
		out["change_id"] = id
	}
	if len(res.Counts) > 0 {
		out["counts"] = res.Counts
	}
	if res.Code != "" {
		out[fieldCode] = res.Code
	}
	if state == answerPartlyDone {
		out[answerNext] = nextAfterPart
	}
	b, err := json.Marshal(out)
	return headFirst(b), err
}

// runChange runs a change that nobody has to confirm.
func (h *MCPHandler) runChange(ctx context.Context, tenantID string, tool *mcpTool, canonical json.RawMessage) ([]byte, *mcpError) {
	if p := middleware.GetMCPPrincipal(ctx); tool.carry != nil && tool.call == nil && p != nil {
		return h.runAtOnce(ctx, p, tenantID, tool, canonical)
	}
	text, terr := h.callTool(ctx, tenantID, tool, canonical)
	if terr != nil && terr.ran {
		if out, err := outcomeOnly(ActResult{Outcome: outcomeDone}, ""); err == nil {
			return out, nil
		}
	}
	return text, terr
}

// runAtOnce is a change of a tool with carry and no call that nobody has to
// confirm. It
// is stored before it runs, with the values it replaces.
func (h *MCPHandler) runAtOnce(ctx context.Context, p *mcpoauthapp.Principal, tenantID string, tool *mcpTool, args json.RawMessage) ([]byte, *mcpError) {
	fail := func(err error) *mcpError {
		h.logger.Warn("mcp change at once", "tool", tool.Name, "error", logger.SanitizeError(err))
		e := classifyMCPError(err)
		return &e
	}
	named, canonical, err := strictArgs(tool, args)
	if err != nil {
		return nil, fail(err)
	}
	a, err := h.prepareAct(ctx, tenantID, tool, named, canonical)
	if err != nil {
		return nil, fail(err)
	}
	stored, err := a.stored()
	if err != nil {
		return nil, fail(err)
	}
	o := mcpoauthapp.OriginOf(p)
	id, err := h.confirmer.RecordChange(ctx, o, stored)
	if err != nil {
		return nil, fail(err)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pressTimeout)
	defer cancel()
	res := h.carryOut(ctx, tenantID, tool, canonical, a.Items, id.String(), a.Left...)
	h.keepResult(ctx, o.TenantID, id, res)
	if res.Outcome == outcomeFailed || res.Outcome == outcomeUnknown {
		return nil, failedChange(res)
	}
	return res.Answer, nil
}

// signInTier is the sign-in rule a press of these arguments must pass; ""
// for none.
func (t *mcpTool) signInTier(args json.RawMessage) stepup.Tier {
	if t.signIn == nil {
		return ""
	}
	return t.signIn(args)
}

// asksSignIn reports whether a press of tier can ask for a new sign-in: a
// person who gave one within the organization's time is not asked again.
func (h *MCPHandler) asksSignIn(ctx context.Context, tenantID string, tier stepup.Tier) (bool, error) {
	if tier == "" {
		return false, nil
	}
	if h.signInRules == nil {
		return true, nil
	}
	p, err := h.signInRules.StepUpPolicy(ctx, tenantID)
	return slices.ContainsFunc(middleware.SignInTiers(tier), func(t stepup.Tier) bool { return p.Rule(t).Mode != stepup.ModeOff }), err
}

func storedItems(raw json.RawMessage) ([]ChangeItem, error) {
	var items []ChangeItem
	if len(raw) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("read the records of a change: %w", err)
	}
	return items, nil
}

func itemIDs(items []ChangeItem) []string {
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ID
	}
	return ids
}

// failedChange is the answer when none of the records was changed.
func failedChange(res *ActResult) *mcpError {
	code := res.Code
	if code == "" {
		code = mcpErrConflict
	}
	if res.Outcome == outcomeUnknown {
		e := writeInterrupted(nil)
		return &e
	}
	_, say := res.head()
	return &mcpError{Code: code, Message: "none of the records was changed: " + string(res.Answer), say: say}
}
