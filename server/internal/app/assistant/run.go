package assistant

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AskInput is one question.
type AskInput struct {
	Caller         Caller
	ConversationID string
	Question       string
	Page           Page
	Audit          AuditContext
}

// Progress is one event while an answer is written: a tool that was read, or
// the model at work (Tool empty).
type Progress struct {
	Tool  string
	Rows  int
	Error string
}

// Reasons an answer ended early or failed, for the panel to explain.
const (
	EndTimeout        = "timeout"
	EndTooManySteps   = "too_many_steps"
	EndTooManyRecords = "too_many_records"
	EndCanceled       = "canceled"
	EndSession        = "session_ended"
	EndAccessChanged  = "access_changed"
	EndTurnedOff      = "assistant_off"
	EndNoAccess       = ReasonNoAccess
	EndBudget         = "budget"
	// EndOwnBudget: the organization's own monthly stop for its own key.
	EndOwnBudget = "own_budget"
	EndProvider  = "provider_error"
	EndRefused   = "provider_refused"
	EndModel     = "model_not_available"
	// EndNoCredit: the organization's own key has no credit left;
	// EndPlatformNoCredit: the platform's has none. Who can fix it differs.
	EndNoCredit         = "no_credit"
	EndPlatformNoCredit = "platform_no_credit"
	EndUnreadable       = "unreadable_reply"
	EndInternal         = "internal"
)

// Run is an accepted question about to be answered.
type Run struct {
	s        *Service
	in       AskInput
	conv     *assistantdom.Conversation
	set      assistantdom.Settings
	sess     Session
	id       string
	question string
	page     string
	release  func()
	// callTime is the longest one model call may take, limit the longest the
	// whole answer may.
	callTime, limit time.Duration
}

// Limit is the longest the answer may take.
func (r *Run) Limit() time.Duration { return r.limit }

// times returns the limits of one model call and of the whole answer. They follow
// the time the organization's AI connection has for an answer.
func (s *Service) times(ctx context.Context, tenantID string) (call, run time.Duration) {
	call, run = s.callTimeout, s.runTimeout
	p, _, err := s.d.Providers.AssistantProvider(ctx, tenantID)
	if err != nil {
		return call, run // the answer itself says what is wrong
	}
	if t := llm.AnswerTime(p); t > 0 && t+answerRoom > call {
		call = t + answerRoom
		run = max(run, 2*call)
	}
	return call, run
}

// Begin checks and records a question. Everything that can refuse it refuses
// here, before a stream is opened and before anything is sent to a model.
func (s *Service) Begin(ctx context.Context, in AskInput, sess Session) (*Run, error) {
	question, err := cleanQuestion(in.Question)
	if err != nil {
		return nil, err
	}
	page, err := in.Page.text()
	if err != nil {
		return nil, err
	}
	conv, err := s.conversation(ctx, in.Caller, in.ConversationID)
	if err != nil {
		return nil, err
	}
	set, err := s.ready(ctx, in.Caller)
	if err != nil {
		return nil, err
	}
	release, ok := s.claimSlot(in.Caller)
	if !ok {
		return nil, ErrBusy
	}
	r := &Run{s: s, in: in, conv: conv, set: set, sess: sess, id: shared.NewID().String(),
		question: question, page: page, release: release}
	r.callTime, r.limit = s.times(ctx, in.Caller.TenantID)
	started, err := s.d.Runs.Start(ctx, conv.ID.String(), r.id, r.limit+runGrace)
	if err != nil {
		release()
		return nil, errors.Join(ErrStoreDown, err)
	}
	if !started {
		release()
		return nil, ErrRunning
	}
	// Counted last, so a refused question never uses up the limit. A counter
	// that cannot be read refuses: the limit is what bounds the cost.
	allowed, retry, err := s.d.Runs.Take(ctx, in.Caller.TenantID, in.Caller.UserID, r.id, set.HourlyLimit, set.DailyLimit)
	switch {
	case err != nil:
		r.end(ctx)
		return nil, errors.Join(ErrStoreDown, err)
	case !allowed:
		r.end(ctx)
		return nil, &LimitError{RetryAfter: retry}
	}
	return r, nil
}

func (r *Run) end(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.s.d.Runs.End(ctx, r.conv.ID.String(), r.id); err != nil {
		r.s.d.Log.Warn("release the conversation", "error", logger.SanitizeError(err))
	}
	r.release()
}

// counts reports whether the question counts against the person's limit: it was
// answered, it needed more than one answer may read, or it was stopped after the
// provider was asked. Whatever else ended it was not the person's doing.
func (o *outcome) counts() bool {
	switch o.reason {
	case "", EndTooManySteps, EndTooManyRecords:
		return true
	case EndCanceled:
		return o.asked
	}
	return false
}

// giveBack uncounts a question that ended without the person's doing: they got
// nothing for it. The tokens it used still count toward the organization's budget.
func (r *Run) giveBack(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.s.d.Runs.GiveBack(ctx, r.in.Caller.TenantID, r.in.Caller.UserID, r.id); err != nil {
		r.s.d.Log.Warn("assistant: give a question back", "error", logger.SanitizeError(err))
	}
}

// outcome is how the loop ended.
type outcome struct {
	lists    map[string]listRead
	status   assistantdom.Status
	reason   string
	answer   checked
	names    map[Ref]Record // of the cited records, read with the answer
	steps    []assistantdom.Step
	provider string
	model    string
	// connection is whose model was asked: "own" (the organization's) or
	// "platform"; "" when none was.
	connection string
	prompt     int
	reply      int
	sent       string
	// level is the most sensitive class of data the last model call could hold;
	// notSentUpTo the last earlier message that was left out of it.
	level       aipolicy.Class
	notSentUpTo string
	// asked: the provider was called, so the question cost something.
	asked bool
}

// Execute writes the answer and stores it, whatever way it ends. emit gets
// progress while it runs. The person's request context cancels it.
func (r *Run) Execute(ctx context.Context, emit func(Progress)) (Message, string, error) {
	defer r.end(ctx)
	now := r.s.now().UTC()
	// The answer's context: earlier messages as the person may see them now.
	history, known, herr := r.history(ctx)

	question := &assistantdom.Message{
		ID: shared.NewID(), ConversationID: r.conv.ID, TenantID: r.conv.TenantID, UserID: r.conv.UserID,
		Role: assistantdom.RoleUser, Content: r.question, Page: r.page, Status: assistantdom.StatusComplete, CreatedAt: now,
	}
	// Kept even when the person has gone already: it is there when they return.
	qctx, qcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer qcancel()
	if err := r.s.d.Repo.AppendMessage(qctx, question, expiry(now, r.set)); err != nil {
		r.giveBack(ctx)
		return Message{}, EndInternal, err
	}

	var out outcome
	if herr != nil {
		out = outcome{status: assistantdom.StatusFailed, reason: EndInternal}
		switch {
		case errors.Is(herr, ErrSessionEnded):
			out.reason = EndSession
		case errors.Is(ctx.Err(), context.Canceled):
			out.status, out.reason = assistantdom.StatusCanceled, EndCanceled
		}
	} else {
		out = r.loop(ctx, history, known, emit)
	}

	answer := &assistantdom.Message{
		ID: shared.NewID(), ConversationID: r.conv.ID, TenantID: r.conv.TenantID, UserID: r.conv.UserID,
		Role: assistantdom.RoleAssistant, Content: out.answer.content, Steps: out.steps, Status: out.status,
		UncheckedNumbers: out.answer.uncheckedNumbers, Provider: out.provider, Model: out.model,
		PromptTokens: out.prompt, CompletionTokens: out.reply, DataClass: aidom.DataClass(out.level), CreatedAt: r.s.now().UTC(),
	}
	answer.Citations = out.answer.stored()
	if r.set.KeepPrompts && out.sent != "" {
		p := clip(out.sent, maxPromptBytes)
		answer.SentPrompt = &p
	}
	counted := out.counts()
	if !counted {
		r.giveBack(ctx)
	}
	metrics.AssistantQuestionsTotal.WithLabelValues(string(out.status)).Inc()
	if out.answer.uncheckedNumbers {
		metrics.AssistantUncheckedNumbersTotal.Inc()
	}

	// Stored and audited even when the person closed the page.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := r.s.d.Repo.AppendMessage(sctx, answer, expiry(r.s.now().UTC(), r.set))
	r.s.recordQuestion(sctx, r, out)
	if errors.Is(err, assistantdom.ErrNotFound) {
		// The person deleted the conversation meanwhile: nothing is kept.
		return Message{}, EndCanceled, err
	}
	if err != nil {
		return Message{}, EndInternal, err
	}
	msg := toMessage(answer)
	msg.Counted, msg.NotSentUpTo = counted, out.notSentUpTo
	if len(out.answer.refs) > 0 {
		if out.names == nil {
			out.names = r.describe(ctx, out.answer.refs)
		}
		msg.show(citations(answer.Citations, out.names))
	}
	return msg, out.reason, nil
}

// describe names the records an unfinished answer read. One the person can no
// longer open, or that cannot be checked now, is left out.
func (r *Run) describe(ctx context.Context, refs []Ref) map[Ref]Record {
	fresh, err := r.sess.Refresh(ctx)
	if err != nil {
		return map[Ref]Record{}
	}
	names, err := r.s.records(fresh, r.sess, refs)
	if err != nil {
		return map[Ref]Record{}
	}
	return names
}

// loop asks the model, runs the tools it names as the person, and ends with
// an answer or a reason.
func (r *Run) loop(ctx context.Context, history earlier, known map[Ref]Record, emit func(Progress)) (out outcome) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, r.limit)
	defer cancel()
	stopped := r.watchCancel(ctx, cancel)
	out.status = assistantdom.StatusFailed

	sn := newSeen()
	for ref, rec := range known {
		sn.add(ref, rec.Label, rec.Asset)
	}
	// A run that ends without an answer still says what it read.
	stop := func(status assistantdom.Status, reason string) outcome {
		switch {
		case stopped():
			status, reason = assistantdom.StatusCanceled, EndCanceled
		case parent.Err() != nil && errors.Is(parent.Err(), context.Canceled):
			status, reason = assistantdom.StatusCanceled, EndCanceled
		case ctx.Err() != nil:
			status, reason = assistantdom.StatusPartial, EndTimeout
		}
		out.status, out.reason, out.answer = status, reason, checked{}
		if status == assistantdom.StatusPartial {
			out.answer.refs = sn.order[:min(len(sn.order), partialRefs)]
		}
		return out
	}

	provider, conn, err := r.s.d.Providers.AssistantProvider(ctx, r.in.Caller.TenantID)
	if err != nil {
		r.s.d.Log.Error("assistant: AI provider unavailable", "error", logger.SanitizeError(err))
		return stop(assistantdom.StatusFailed, EndProvider)
	}
	out.provider, out.model, out.connection = provider.Name(), provider.Model(), string(conn.ID)
	limit := ceiling(r.set, conn)
	masker, err := r.masker(ctx, known)
	if err != nil {
		// Without the policy the text would leave unmasked: nothing is sent.
		r.s.d.Log.Error("assistant: masking unavailable", "error", logger.SanitizeError(err))
		return stop(assistantdom.StatusFailed, EndInternal)
	}
	in := promptInput{product: r.s.d.Product, fence: "data-" + rand.Text(), page: r.page, now: r.s.now()}

	badTurns := 0
	for {
		// The person's rights and the organization's switch, now.
		fresh, now, reason := r.rightsNow(ctx, conn)
		if reason != "" {
			return stop(assistantdom.StatusFailed, reason)
		}
		if now.AtMost(limit) {
			limit = now
		}
		// What was read while more was allowed is not sent again.
		in.calls = slices.DeleteFunc(in.calls, func(c call) bool { return !c.level.AtMost(limit) })
		out.level = limit
		in.tools = offered(r.sess.Tools(fresh), limit)
		in.closed = r.sess.Closed(fresh)
		in.last = len(out.steps) >= maxToolCalls || out.prompt+out.reply+maxCallTokens > maxRunTokens
		// Masked again on every call: a result may have named an asset the
		// question or an earlier answer mentions.
		in.question, in.history = masker.MaskText(visible(r.question)), nil
		var again []exchange
		again, out.notSentUpTo = history.within(limit)
		mask := maskFor(masker, limit)
		for _, e := range again {
			in.history = append(in.history, exchange{page: e.page, question: mask(visible(e.question)), answer: mask(visible(defuse(e.answer)))})
		}
		if in.fit(maxCallTokens) {
			// The newest result did not fit whole.
			last := &out.steps[len(out.steps)-1]
			last.Part, last.Cut = true, true
		}

		reply, err := r.complete(ctx, provider, conn.Payer(), in, &out)
		if err != nil {
			reason := providerReason(err)
			if reason == EndNoCredit && conn.Payer() == tenant.AIPayerPlatform {
				reason = EndPlatformNoCredit
			}
			o := stop(assistantdom.StatusFailed, reason)
			if o.status != assistantdom.StatusCanceled && reason != EndBudget && reason != EndOwnBudget {
				// A run that ran out of time here was waiting for the provider.
				o.status, o.answer = assistantdom.StatusFailed, checked{}
			}
			return o
		}
		t, err := parseTurn(reply)
		if a := closedArea(in.closed, t); a != nil {
			// Said by the product, from the person's permissions.
			out.steps = append(out.steps, assistantdom.Step{Tool: cmp.Or(t.Tool, a.Tools[0]), Error: "permission_denied", Needs: a.Needs})
			out.status, out.reason, out.answer = assistantdom.StatusComplete, "", checked{}
			return out
		}
		if in.repair = repairFor(t, err, in.last); in.repair != "" {
			if badTurns++; badTurns >= maxBadTurns {
				if in.last {
					return stop(assistantdom.StatusPartial, EndTooManySteps)
				}
				return stop(assistantdom.StatusFailed, EndUnreadable)
			}
			continue
		}
		badTurns = 0
		if t.Answer != nil {
			reason := r.finish(ctx, t, sn, masker.Unmasker(), &out)
			if reason != "" {
				return stop(endStatus(reason), reason)
			}
			return out
		}
		c, reason := r.callTool(ctx, t, in.tools, limit, masker, sn, &out, emit)
		if reason != "" {
			return stop(assistantdom.StatusFailed, reason)
		}
		c.level = limit
		in.calls = append(in.calls, c)
	}
}

// complete makes one model call inside the organization's budget.
func (r *Run) complete(ctx context.Context, p llm.Provider, payer tenant.AIPayer, in promptInput, out *outcome) (string, error) {
	system, user := in.system(), in.user()
	if r.s.d.Budget != nil {
		if err := r.s.d.Budget.Check(ctx, r.conv.TenantID, payer, estimateTokens(system)+estimateTokens(user)+answerTokens, true); err != nil {
			return "", err
		}
	}
	out.sent, out.asked = system+"\n\n"+user, true
	cctx, cancel := context.WithTimeout(ctx, r.callTime)
	defer cancel()
	res, err := p.Complete(cctx, llm.CompletionRequest{
		SystemPrompt: system, UserPrompt: user, MaxTokens: answerTokens, Temperature: 0.1, JSONMode: true,
	})
	if res != nil { // a declined question was paid for as well
		r.spend(ctx, payer, res, out)
	}
	if err != nil {
		r.s.d.Log.Warn("assistant: model call failed", "provider", p.Name(), "error", logger.SanitizeError(err))
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("%w: %w", errNoReply, err)
		}
		return "", err
	}
	if res.Cut() {
		// Not whole, however well it reads: the model is asked again.
		return "", nil
	}
	return res.Content, nil
}

// spend counts the tokens of a call, also when the person has gone.
func (r *Run) spend(ctx context.Context, payer tenant.AIPayer, res *llm.CompletionResponse, out *outcome) {
	out.prompt += res.PromptTokens
	out.reply += res.CompletionTokens
	if r.s.d.Budget == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.s.d.Budget.Record(ctx, r.conv.TenantID, payer, res.PromptTokens+res.CompletionTokens); err != nil {
		r.s.d.Log.Error("assistant: record token use", "error", logger.SanitizeError(err))
	}
}

// callTool runs the tool the model named, as the person, with their rights
// read again at this moment.
func (r *Run) callTool(ctx context.Context, t turn, tools []Tool, limit aipolicy.Class, masker *aimask.Masker, sn *seen,
	out *outcome, emit func(Progress)) (call, string) {
	i := slices.IndexFunc(tools, func(x Tool) bool { return x.Name == t.Tool })
	if i < 0 {
		// Not offered: a write tool, one above the data class, one the person
		// may not run, or an invention. The name is the model's text, so it is
		// not kept or shown.
		out.steps = append(out.steps, assistantdom.Step{Tool: unknownTool, Error: unknownTool})
		return call{name: "a tool that is not available", args: "{}",
			result: `{"error":"no such tool; use only the tools listed"}`}, ""
	}
	tool := tools[i]
	mask := maskFor(masker, limit)
	refuse := func(code, msg string) call {
		out.steps = append(out.steps, assistantdom.Step{Tool: tool.Name, Error: code})
		emit(Progress{Tool: tool.Name, Error: code})
		b, _ := json.Marshal(map[string]string{"error": code, "message": msg})
		return call{name: tool.Name, args: clip(mask(string(t.Args)), 500), result: mask(string(b))}
	}
	args, problem := unmaskArgs(tool, t.Args, masker.Unmasker())
	if problem != "" {
		return refuse("invalid_argument", problem), ""
	}
	fresh, err := r.sess.Refresh(ctx)
	if err != nil {
		return call{}, refreshReason(err)
	}
	var res ToolResult
	if tool.Name == HelpTool {
		res = r.s.d.Help.call(args)
	} else {
		res = r.sess.Call(fresh, tool.Name, args)
	}
	if res.Failed() {
		if res.ErrorCode == "permission_denied" {
			// The registry's own text addresses an external application.
			res.ErrorMessage = "the person asking does not have access to this"
		}
		return refuse(res.ErrorCode, res.ErrorMessage), ""
	}
	p, err := prepareResult(tool, res.Text, limit, masker, sn)
	if err != nil {
		return refuse("internal_error", "the result could not be read"), ""
	}
	out.addStep(assistantdom.Step{Tool: tool.Name, Part: p.part, LeftOut: p.leftOut, Read: p.read, Total: p.total, Capped: p.capped,
		Empty: p.empty, List: res.List}, args)
	emit(Progress{Tool: tool.Name, Rows: p.rows})
	return call{name: tool.Name, args: clip(mask(string(args)), 1000), result: p.text}, ""
}

// addStep records a call. A further page of a list read before counts on that
// list's first step: the answer then says how much of the list was read, not
// how long one page was.
func (o *outcome) addStep(st assistantdom.Step, args json.RawMessage) {
	key, page := listCall(st.Tool, args)
	first, again := o.lists[key]
	switch {
	case st.Total == 0 || key == "":
	case !again:
		if o.lists == nil {
			o.lists = map[string]listRead{}
		}
		o.lists[key] = listRead{step: len(o.steps), pages: map[string]bool{page: true}}
	default:
		if !first.pages[page] {
			first.pages[page] = true
			of := &o.steps[first.step]
			of.Read += st.Read
			of.Part = of.Cut || of.Capped || of.Read < of.Total
		}
		st.Part, st.Read, st.Total, st.Capped = false, 0, 0, false
	}
	o.steps = append(o.steps, st)
}

// listRead is one list and the pages of it that were read.
type listRead struct {
	step  int
	pages map[string]bool
}

// listCall names the list a call reads, whatever the page, and the page.
func listCall(tool string, args json.RawMessage) (key, page string) {
	var m map[string]json.RawMessage
	if json.Unmarshal(args, &m) != nil {
		return "", ""
	}
	page = "1"
	if p, ok := m[pageArg]; ok {
		page = string(p)
		delete(m, pageArg)
	}
	b, err := json.Marshal(m) // sorted by key
	if err != nil {
		return "", ""
	}
	return tool + " " + string(b), page
}

const pageArg = "page"

// partialRefs is how many of the records read an unfinished answer lists.
const partialRefs = 20

// unknownTool is the step recorded for a tool that was not offered.
const unknownTool = "unknown_tool"

// masker is the organization's masker, knowing the names earlier answers hold.
func (r *Run) masker(ctx context.Context, known map[Ref]Record) (*aimask.Masker, error) {
	m, err := r.s.d.Maskers.RunMasker(ctx, r.conv.TenantID)
	if err != nil {
		return nil, err
	}
	for ref, rec := range known {
		seedName(m, ref.Type, visible(rec.Label))
		if rec.Asset != "" {
			m.Seed(aimask.ClassHost, visible(rec.Asset))
		}
	}
	return m, nil
}

// repairFor is what to tell the model when its reply t cannot be used ("" =
// it can).
func repairFor(t turn, err error, last bool) string {
	switch {
	case err != nil:
		return repairStep
	case t.Closed != "":
		return notClosedStep
	case last && t.Answer == nil:
		return repairStep
	}
	return ""
}

// rightsNow reads the person's rights, whether they can use AI and the
// organization's switch again. It
// returns the person's fresh context and the data class allowed now, or why the
// run must end.
func (r *Run) rightsNow(ctx context.Context, conn tenant.AIConnection) (context.Context, aipolicy.Class, string) {
	fresh, err := r.sess.Refresh(ctx)
	if err != nil {
		return nil, "", refreshReason(err)
	}
	set, err := r.s.d.Settings.Assistant(ctx, r.in.Caller.TenantID)
	if err != nil {
		return nil, "", EndInternal
	}
	if !set.Enabled {
		return nil, "", EndTurnedOff
	}
	switch err := r.s.allowed(ctx, r.in.Caller); { //errmap:ok only one of them has its own reason
	case errors.Is(err, ErrNoAccess):
		return nil, "", EndNoAccess
	case err != nil:
		return nil, "", EndInternal
	}
	return fresh, ceiling(set, conn), ""
}

// closedArea is the closed area a reply names or whose tool it asks for.
func closedArea(areas []Area, t turn) *Area {
	for i := range areas {
		if (t.Closed != "" && areas[i].Name == t.Closed) || (t.Tool != "" && slices.Contains(areas[i].Tools, t.Tool)) {
			return &areas[i]
		}
	}
	return nil
}

// endStatus is how an answer that must not be shown ends: with the records it
// read when a narrower question can still be answered, else as failed.
func endStatus(reason string) assistantdom.Status {
	if reason == EndTooManyRecords {
		return assistantdom.StatusPartial
	}
	return assistantdom.StatusFailed
}

// finish checks the answer and, once more, that the person may still read
// everything it uses. It returns the reason the answer must not be shown.
func (r *Run) finish(ctx context.Context, t turn, sn *seen, u *aimask.Unmasker, out *outcome) string {
	text, _ := u.Unmask(*t.Answer)
	ans := checkAnswer(text, r.question, sn)
	rows := t.rows()
	for i := range rows {
		rows[i].Why, _ = u.Unmask(rows[i].Why)
	}
	ans.add(checkRows(rows, r.question, sn))
	if ans.content == "" {
		return EndUnreadable
	}
	if len(ans.refs) > assistantdom.MaxCitations {
		// Its records cannot all be stored, so they could not be checked later.
		return EndTooManyRecords
	}
	fresh, err := r.sess.Refresh(ctx)
	if err != nil {
		return refreshReason(err)
	}
	names, ok, err := r.s.stillReadable(fresh, r.sess, ans.refs, out.steps)
	if err != nil {
		return EndInternal
	}
	if !ok {
		return EndAccessChanged
	}
	out.status, out.reason, out.answer, out.names = assistantdom.StatusComplete, "", ans, names
	return ""
}

func refreshReason(err error) string {
	if errors.Is(err, ErrSessionEnded) {
		return EndSession
	}
	return EndInternal
}

func providerReason(err error) string {
	if errors.Is(err, aitriage.ErrOwnLimitReached) {
		return EndOwnBudget
	}
	if errors.Is(err, aitriage.ErrBudgetExceeded) || errors.Is(err, aitriage.ErrBudgetUnavailable) {
		return EndBudget
	}
	switch {
	case errors.Is(err, errNoReply), errors.Is(err, llm.ErrTimeout):
		return EndTimeout
	case errors.Is(err, llm.ErrModelNotAvailable):
		return EndModel
	case errors.Is(err, llm.ErrQuota):
		return EndNoCredit
	}
	for _, no := range declined {
		if errors.Is(err, no) {
			return EndRefused
		}
	}
	return EndProvider
}

// declined are the answers of a provider that mean "no", not "not now": to the
// question, the key, the account or the form of the request.
var declined = []error{llm.ErrRefused, llm.ErrAuthFailed, llm.ErrAccessDenied, llm.ErrInputTooLarge, llm.ErrNotSupported}

// errNoReply is a model call that ran out of time.
var errNoReply = errors.New("assistant: no reply in time")

// offered are the tools within the data class, help included.
func offered(tools []Tool, limit aipolicy.Class) []Tool {
	out := make([]Tool, 0, len(tools)+1)
	for _, t := range tools {
		if t.Class.AtMost(limit) {
			out = append(out, t)
		}
	}
	return append(out, helpTool)
}

// watchCancel stops the run when another tab asked it to. The returned
// function reports whether that happened.
func (r *Run) watchCancel(ctx context.Context, cancel context.CancelFunc) func() bool {
	hit := make(chan struct{})
	safego.Go(r.s.d.Log, "assistant:watch-cancel", func() {
		t := time.NewTicker(cancelPoll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				stop := false
				_ = safego.Run(r.s.d.Log, "assistant:cancel-poll", func() {
					ok, err := r.s.d.Runs.Canceled(ctx, r.conv.ID.String(), r.id)
					stop = err == nil && ok
				})
				if stop {
					close(hit)
					cancel()
					return
				}
			}
		}
	})
	return func() bool {
		select {
		case <-hit:
			return true
		default:
			return false
		}
	}
}

// defuse keeps an earlier answer from closing the data fence of this run.
func defuse(s string) string { return tagChars.Replace(s) }

var tagChars = strings.NewReplacer("<", "‹", ">", "›")
