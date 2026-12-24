package assistant

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/aimask"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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
	EndBudget         = "budget"
	EndProvider       = "provider_error"
	EndUnreadable     = "unreadable_reply"
	EndInternal       = "internal"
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
	call, run = callTimeout, s.runTimeout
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
	set, err := s.ready(ctx, in.Caller.TenantID)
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

// giveBack uncounts a question the AI provider failed: the person got nothing
// for it. The tokens it used still count toward the organization's budget.
func (r *Run) giveBack(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.s.d.Runs.GiveBack(ctx, r.in.Caller.TenantID, r.in.Caller.UserID, r.id); err != nil {
		r.s.d.Log.Warn("assistant: give a question back", "error", logger.SanitizeError(err))
	}
}

// outcome is how the loop ended.
type outcome struct {
	status   assistantdom.Status
	reason   string
	answer   checked
	names    map[Ref]Record // of the cited records, read with the answer
	steps    []assistantdom.Step
	provider string
	model    string
	prompt   int
	reply    int
	sent     string
	// providerFailed: the AI provider failed or did not answer in time.
	providerFailed bool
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
		Role: assistantdom.RoleUser, Content: r.question, Status: assistantdom.StatusComplete, CreatedAt: now,
	}
	if err := r.s.d.Repo.AppendMessage(ctx, question, expiry(now, r.set)); err != nil {
		return Message{}, EndInternal, err
	}

	var out outcome
	if herr != nil {
		out = outcome{status: assistantdom.StatusFailed, reason: EndInternal}
		if errors.Is(herr, ErrSessionEnded) {
			out.reason = EndSession
		}
	} else {
		out = r.loop(ctx, history, known, emit)
	}

	answer := &assistantdom.Message{
		ID: shared.NewID(), ConversationID: r.conv.ID, TenantID: r.conv.TenantID, UserID: r.conv.UserID,
		Role: assistantdom.RoleAssistant, Content: out.answer.content, Steps: out.steps, Status: out.status,
		UncheckedNumbers: out.answer.uncheckedNumbers, Provider: out.provider, Model: out.model,
		PromptTokens: out.prompt, CompletionTokens: out.reply, CreatedAt: r.s.now().UTC(),
	}
	for _, ref := range out.answer.refs {
		answer.Citations = append(answer.Citations, assistantdom.Citation{Type: ref.Type, ID: ref.ID})
	}
	if r.set.KeepPrompts && out.sent != "" {
		p := clip(out.sent, maxPromptBytes)
		answer.SentPrompt = &p
	}
	if out.providerFailed {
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
	if len(out.answer.refs) > 0 {
		if out.names == nil {
			out.names = r.describe(ctx, out.answer.refs)
		}
		msg.show(citations(out.answer.refs, out.names))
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
func (r *Run) loop(ctx context.Context, history []exchange, known map[Ref]Record, emit func(Progress)) (out outcome) {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, r.limit)
	defer cancel()
	stopped := r.watchCancel(ctx, cancel)
	out.status = assistantdom.StatusFailed

	sn := newSeen()
	for ref, rec := range known {
		sn.add(ref, rec.Label)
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

	provider, own, err := r.s.d.Providers.AssistantProvider(ctx, r.in.Caller.TenantID)
	if err != nil {
		r.s.d.Log.Error("assistant: AI provider unavailable", "error", logger.SanitizeError(err))
		return stop(assistantdom.StatusFailed, EndProvider)
	}
	out.provider, out.model = provider.Name(), provider.Model()
	limit := ceiling(r.set, own)
	masker, err := r.s.d.Maskers.RunMasker(ctx, r.conv.TenantID)
	if err != nil {
		// Without the policy the text would leave unmasked: nothing is sent.
		r.s.d.Log.Error("assistant: masking unavailable", "error", logger.SanitizeError(err))
		return stop(assistantdom.StatusFailed, EndInternal)
	}
	for ref, rec := range known {
		if ref.Type == RefAsset {
			masker.Seed(aimask.ClassHost, visible(rec.Label))
		}
	}
	in := promptInput{product: r.s.d.Product, fence: "data-" + rand.Text(), page: r.page, now: r.s.now()}

	badTurns := 0
	for {
		// The person's rights and the organization's switch, now.
		fresh, err := r.sess.Refresh(ctx)
		if err != nil {
			return stop(assistantdom.StatusFailed, refreshReason(err))
		}
		set, err := r.s.d.Settings.Assistant(ctx, r.in.Caller.TenantID)
		if err != nil {
			return stop(assistantdom.StatusFailed, EndInternal)
		}
		if !set.Enabled {
			return stop(assistantdom.StatusFailed, EndTurnedOff)
		}
		if now := ceiling(set, own); now.AtMost(limit) {
			limit = now
		}
		in.tools = offered(r.sess.Tools(fresh), limit)
		in.last = len(out.steps) >= maxToolCalls || out.prompt+out.reply+maxCallTokens > maxRunTokens
		in.repair = badTurns > 0
		// Masked again on every call: a result may have named an asset the
		// question or an earlier answer mentions.
		in.question, in.history = masker.MaskText(visible(r.question)), nil
		for _, e := range history {
			in.history = append(in.history, exchange{question: masker.MaskText(visible(e.question)), answer: masker.MaskText(visible(defuse(e.answer)))})
		}
		if in.fit(maxCallTokens) {
			// The newest result did not fit whole.
			out.steps[len(out.steps)-1].Part = true
		}

		reply, err := r.complete(ctx, provider, in, &out)
		if err != nil {
			reason := providerReason(err)
			o := stop(assistantdom.StatusFailed, reason)
			if o.status != assistantdom.StatusCanceled && reason == EndProvider {
				// A run that ran out of time here was waiting for the provider.
				o.status, o.answer, o.providerFailed = assistantdom.StatusFailed, checked{}, true
			}
			return o
		}
		t, err := parseTurn(reply)
		if err != nil || (in.last && t.Answer == nil) {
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
			reason := r.finish(ctx, *t.Answer, sn, masker.Unmasker(), &out)
			if reason != "" {
				return stop(endStatus(reason), reason)
			}
			return out
		}
		c, reason := r.callTool(ctx, t, in.tools, limit, masker, sn, &out, emit)
		if reason != "" {
			return stop(assistantdom.StatusFailed, reason)
		}
		in.calls = append(in.calls, c)
	}
}

// complete makes one model call inside the organization's budget.
func (r *Run) complete(ctx context.Context, p llm.Provider, in promptInput, out *outcome) (string, error) {
	system, user := in.system(), in.user()
	if r.s.d.Budget != nil {
		if err := r.s.d.Budget.Check(ctx, r.conv.TenantID, estimateTokens(system)+estimateTokens(user)+answerTokens, true); err != nil {
			return "", err
		}
	}
	out.sent = system + "\n\n" + user
	cctx, cancel := context.WithTimeout(ctx, r.callTime)
	defer cancel()
	res, err := p.Complete(cctx, llm.CompletionRequest{
		SystemPrompt: system, UserPrompt: user, MaxTokens: answerTokens, Temperature: 0.1, JSONMode: true,
	})
	if res != nil { // a declined question was paid for as well
		r.spend(ctx, res, out)
	}
	if err != nil {
		r.s.d.Log.Warn("assistant: model call failed", "provider", p.Name(), "error", logger.SanitizeError(err))
		return "", err
	}
	if res.Cut() {
		// Not whole, however well it reads: the model is asked again.
		return "", nil
	}
	return res.Content, nil
}

// spend counts the tokens of a call, also when the person has gone.
func (r *Run) spend(ctx context.Context, res *llm.CompletionResponse, out *outcome) {
	out.prompt += res.PromptTokens
	out.reply += res.CompletionTokens
	if r.s.d.Budget == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.s.d.Budget.Record(ctx, r.conv.TenantID, res.PromptTokens+res.CompletionTokens); err != nil {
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
	refuse := func(code, msg string) call {
		out.steps = append(out.steps, assistantdom.Step{Tool: tool.Name, Error: code})
		emit(Progress{Tool: tool.Name, Error: code})
		b, _ := json.Marshal(map[string]string{"error": code, "message": msg})
		return call{name: tool.Name, args: clip(masker.MaskText(string(t.Args)), 500), result: masker.MaskText(string(b))}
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
	out.steps = append(out.steps, assistantdom.Step{Tool: tool.Name, Part: p.part, LeftOut: p.leftOut})
	emit(Progress{Tool: tool.Name, Rows: p.rows})
	return call{name: tool.Name, args: clip(masker.MaskText(string(args)), 1000), result: p.text}, ""
}

// partialRefs is how many of the records read an unfinished answer lists.
const partialRefs = 20

// unknownTool is the step recorded for a tool that was not offered.
const unknownTool = "unknown_tool"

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
func (r *Run) finish(ctx context.Context, raw string, sn *seen, u *aimask.Unmasker, out *outcome) string {
	text, _ := u.Unmask(raw)
	ans := checkAnswer(text, r.question, sn)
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
	if errors.Is(err, aitriage.ErrBudgetExceeded) || errors.Is(err, aitriage.ErrBudgetUnavailable) {
		return EndBudget
	}
	return EndProvider
}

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
func defuse(s string) string { return strings.ReplaceAll(s, "<", "‹") }
