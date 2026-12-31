package handler

// Asking the in-product assistant (docs/architecture/ai-assistant.md).
//
// Security model: a question is answered inside the asking person's own
// request, on their own session. The handler gives the answer service one
// personSession bound to that request and nothing else, so it can read only
// what the person can, checked again before every read. API keys and MCP
// connections are refused. The stream carries tool names, counts and the
// checked answer: never a tool result, a prompt or an internal error.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aianalysis"
	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/internal/infra/http/filterquery"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/apierror"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssistantAnswers answers questions (*assistant.Service).
type AssistantAnswers interface {
	Status(ctx context.Context, c assistantapp.Caller) (assistantapp.Status, error)
	StartConversation(ctx context.Context, c assistantapp.Caller, question string) (*assistantdom.Conversation, error)
	Conversation(ctx context.Context, c assistantapp.Caller, id string, sess assistantapp.Session) (assistantapp.ConversationView, error)
	Begin(ctx context.Context, in assistantapp.AskInput, sess assistantapp.Session) (*assistantapp.Run, error)
	Cancel(ctx context.Context, c assistantapp.Caller, id string) error
}

// SetAnswers turns on asking: the answer service and the tool registry the
// person's session reads through.
func (h *AssistantHandler) SetAnswers(a AssistantAnswers, mcp *MCPHandler) {
	if a != nil && mcp != nil {
		h.answers, h.mcp = a, mcp
	}
}

// ServeAnswers reports whether the ask routes are served, and takes the
// API's own router, which the person's reads go through.
func (h *AssistantHandler) ServeAnswers(router func() http.Handler) bool {
	h.router = router
	return h.answers != nil
}

// Error codes the panel explains.
const (
	codeAssistantOff      apierror.Code = "ASSISTANT_OFF"
	codeAssistantNoModel  apierror.Code = "ASSISTANT_NO_MODEL"
	codeAssistantBudget   apierror.Code = "ASSISTANT_BUDGET_USED"
	codeAssistantOwnLimit apierror.Code = "ASSISTANT_OWN_LIMIT_USED"
	codeAssistantRunning  apierror.Code = "ASSISTANT_ANSWER_RUNNING"
	codeAssistantLimit    apierror.Code = "ASSISTANT_LIMIT_REACHED"
	codeAssistantBusy     apierror.Code = "ASSISTANT_BUSY"
	assistantMaxBody                    = 64 << 10
	assistantHeartbeat                  = 10 * time.Second
	assistantStreamMargin               = 20 * time.Second
)

var assistantAskPath = regexp.MustCompile(`^/api/v1/assistant/conversations/[0-9a-fA-F-]{36}/messages/?$`)

// aiTestPaths are the connection tests: a server's first answer can take long.
var aiTestPaths = []string{"/api/v1/organization/settings/ai/test", "/api/v1/admin/settings/ai/test"}

// aiRunPath is a run a person asks an AI agent for: the answer is the finished run.
var aiRunPath = regexp.MustCompile(`^/api/v1/findings/[0-9a-fA-F-]{36}/ai/analyze/?$`)

// extendWriteTime keeps the connection of a request that waits for a model open
// for its answer, which comes after limit at the latest.
func extendWriteTime(w http.ResponseWriter, limit time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(limit + 10*time.Second))
}

// StreamTimeout is the request time limit of the streamed answers, of the
// connection tests and of a run of an AI agent; 0 for every other request, which
// keeps the server's own limit.
func StreamTimeout(r *http.Request) time.Duration {
	if r.Method == http.MethodPost && slices.Contains(aiTestPaths, r.URL.Path) {
		return llm.MaxCheckTime + 5*time.Second
	}
	if r.Method == http.MethodPost && assistantAskPath.MatchString(r.URL.Path) {
		return assistantapp.MaxRunTimeout + assistantStreamMargin
	}
	if r.Method == http.MethodPost && aiRunPath.MatchString(r.URL.Path) {
		return aianalysis.MaxRunTime + 5*time.Second
	}
	return 0
}

// AssistantStatusResponse says whether the person can ask.
type AssistantStatusResponse struct {
	Enabled bool `json:"enabled"`
	// Reason is why not: assistant_off, ai_off, no_model, no_ai_access, budget.
	Reason string `json:"reason,omitempty"`
	// CanConfigure: the person may change the organization's AI settings.
	CanConfigure bool `json:"can_configure"`
	// ResetsAt is when the used up monthly AI budget starts again.
	ResetsAt *time.Time `json:"resets_at,omitempty"`
	// OwnLimit: with reason budget, the stop reached is the one the
	// organization set for its own AI key.
	OwnLimit bool `json:"own_limit,omitempty"`
}

// AssistantStartRequest starts a conversation; its title comes from the
// first question.
type AssistantStartRequest struct {
	Question string `json:"question"`
}

// AssistantPage is what the person has open: a record's type and id only.
type AssistantPage struct {
	Type string `json:"type" enums:"finding,asset,campaign,vulnerability,scan,sensor"`
	ID   string `json:"id"`
}

// AssistantAskRequest is one question.
type AssistantAskRequest struct {
	Question string         `json:"question"`
	Page     *AssistantPage `json:"page,omitempty"`
	// Filter is the query string of the findings list the person has open: only
	// fields whose value is one of a fixed set, an id, a number or a date.
	Filter string `json:"filter,omitempty"`
}

// AssistantCitationResponse is a record an answer uses, by its current name.
type AssistantCitationResponse struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Label string `json:"label"`
	// Href opens it: a console path, or a documentation page (type help).
	Href string `json:"href"`
	// Severity and Asset (its name) of a finding, as the record has them now.
	Severity string `json:"severity,omitempty"`
	Asset    string `json:"asset,omitempty"`
	// Due is when the finding must be fixed.
	Due *time.Time `json:"due,omitempty"`
	// Row: the answer lists the record, Why is the model's one line on it.
	Row bool   `json:"row,omitempty"`
	Why string `json:"why,omitempty"`
}

// assistantEndResponse says why an answer ended early.
type assistantEndResponse struct {
	Code string `json:"code"`
	// Counted: the question counts against the person's limit.
	Counted bool `json:"counted"`
}

// AssistantStepResponse is one tool the answer read.
type AssistantStepResponse struct {
	Tool  string `json:"tool"`
	Rows  int    `json:"rows,omitempty"`
	Error string `json:"error,omitempty"`
	// Needs is the permission the person lacks (error permission_denied).
	Needs string `json:"needs,omitempty"`
	// Part: only part of what matches was used: Read of Total rows (at least
	// Total when Capped), a result Cut because it was too long, or, without a
	// number, a longer list inside a record.
	Part   bool `json:"part,omitempty"`
	Read   int  `json:"read,omitempty"`
	Total  int  `json:"total,omitempty"`
	Capped bool `json:"capped,omitempty"`
	Cut    bool `json:"cut,omitempty"`
	// Empty: nothing matched. List is the console page that lists exactly what
	// was counted, when there is one.
	Empty bool   `json:"empty,omitempty"`
	List  string `json:"list,omitempty"`
}

// AssistantMessageResponse is a question or an AI answer. In an answer,
// [[type:id]] marks where a citation belongs.
type AssistantMessageResponse struct {
	ID        string                      `json:"id"`
	Role      string                      `json:"role" enums:"user,assistant"`
	Content   string                      `json:"content"`
	Citations []AssistantCitationResponse `json:"citations"`
	Steps     []AssistantStepResponse     `json:"steps"`
	Status    string                      `json:"status" enums:"complete,partial,canceled,failed"`
	// UncheckedNumbers: a number in the answer was not found in what it read.
	UncheckedNumbers bool `json:"unchecked_numbers"`
	// PartOfData: the answer covers only part of the data (more rows matched
	// than were read).
	PartOfData bool `json:"part_of_data"`
	// LeftOut: findings the lists leave out by default were left out.
	LeftOut bool `json:"left_out"`
	// EarlierNumbers: a reopened answer states numbers that are from then, with
	// the access the person had then.
	EarlierNumbers bool `json:"earlier_numbers,omitempty"`
	// Hidden: the answer used something the person can no longer open.
	Hidden bool `json:"hidden"`
	// AI marks text written by a model; always true for an answer.
	AI        bool      `json:"ai"`
	Model     string    `json:"model,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// NotSentUpTo: this new answer was written without the messages up to that
	// one, as in AssistantConversationDetailResponse. In the answer event only.
	NotSentUpTo string `json:"not_sent_up_to,omitempty"`
}

// AssistantConversationDetailResponse is a conversation with its messages,
// oldest first.
type AssistantConversationDetailResponse struct {
	AssistantConversationResponse
	Messages []AssistantMessageResponse `json:"messages"`
	// NotSentUpTo is the id of the last message that does not go to the AI model
	// with the next question; nothing above it does either. Absent when all of it
	// goes. It follows from the settings alone, and changes with them.
	NotSentUpTo string `json:"not_sent_up_to,omitempty"`
}

func toAssistantMessage(m assistantapp.Message) AssistantMessageResponse {
	out := AssistantMessageResponse{
		ID: m.ID, Role: string(m.Role), Content: m.Content, Status: string(m.Status), UncheckedNumbers: m.UncheckedNumbers,
		PartOfData: m.PartOfData, LeftOut: m.LeftOut, EarlierNumbers: m.EarlierNumbers, Hidden: m.Hidden, AI: m.Role == assistantdom.RoleAssistant, Model: m.Model, CreatedAt: m.CreatedAt, NotSentUpTo: m.NotSentUpTo,
		Citations: make([]AssistantCitationResponse, 0, len(m.Citations)), Steps: make([]AssistantStepResponse, 0, len(m.Steps)),
	}
	for _, c := range m.Citations {
		out.Citations = append(out.Citations, AssistantCitationResponse{Type: c.Type, ID: c.ID, Label: c.Label, Href: c.Href, Severity: c.Severity, Asset: c.Asset,
			Due: dueOf(c.Due), Row: c.Row, Why: c.Why})
	}
	for _, s := range m.Steps {
		out.Steps = append(out.Steps, AssistantStepResponse{Tool: s.Tool, Error: s.Error, Needs: s.Needs,
			Part: s.Part, Read: s.Read, Total: s.Total, Capped: s.Capped, Cut: s.Cut, Empty: s.Empty, List: s.List})
	}
	return out
}

func dueOf(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func toAssistantConversation(c *assistantdom.Conversation) AssistantConversationResponse {
	return AssistantConversationResponse{ID: c.ID.String(), Title: c.Title, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt, ExpiresAt: c.ExpiresAt}
}

func (h *AssistantHandler) session(r *http.Request) *personSession {
	return newPersonSession(h.mcp, h.router, r)
}

// failAsk answers a refused question.
func (h *AssistantHandler) failAsk(w http.ResponseWriter, err error) {
	var limit *assistantapp.LimitError
	switch { //errmap:ok each refusal has its own code the panel explains; the rest goes through h.fail
	case errors.As(err, &limit):
		w.Header().Set("Retry-After", strconv.Itoa(int(limit.RetryAfter/time.Second)+1))
		apierror.New(http.StatusTooManyRequests, codeAssistantLimit, "You have reached your question limit. Try again later.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrBusy):
		w.Header().Set("Retry-After", "10")
		apierror.New(http.StatusTooManyRequests, codeAssistantBusy, "Too many answers are being written. Try again in a moment.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrRunning):
		apierror.New(http.StatusConflict, codeAssistantRunning, "An answer is already being written in this conversation.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrOff), errors.Is(err, assistantapp.ErrAIOff):
		apierror.New(http.StatusForbidden, codeAssistantOff, "The assistant is turned off for your organization.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrNoModel):
		apierror.New(http.StatusConflict, codeAssistantNoModel, "No AI model is set up for your organization.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrNoAccess):
		apierror.New(http.StatusForbidden, aiErrAccessRequired, "You are not on the list of people who can use AI in this organization.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrOwnBudget):
		apierror.New(http.StatusConflict, codeAssistantOwnLimit, "The monthly stopping point your organization set for its own AI key is reached. An administrator of your organization can change it under Settings, AI, Limits.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrBudget):
		apierror.New(http.StatusConflict, codeAssistantBudget, "Your organization's monthly AI budget is used up.").WriteJSON(w)
	case errors.Is(err, assistantapp.ErrStoreDown):
		h.logger.Error("assistant: question counter unavailable", "error", logger.SanitizeError(err))
		w.Header().Set("Retry-After", "10")
		apierror.ServiceUnavailable("The assistant is temporarily unavailable.").WriteJSON(w)
	default:
		h.fail(w, err)
	}
}

// Status handles GET /api/v1/assistant/status
// @Summary      Whether I can ask the assistant
// @Description  Whether the in-product assistant can answer in this organization, and why not (assistant_off, ai_off, no_model, no_ai_access, budget).
// @Tags         Assistant
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AssistantStatusResponse
// @Router       /assistant/status [get]
func (h *AssistantHandler) Status(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	st, err := h.StatusOf(r.Context(), c.TenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// StatusOf is the status body of the person who asks, shared with the session bootstrap.
func (h *AssistantHandler) StatusOf(ctx context.Context, tenantID string) (AssistantStatusResponse, error) {
	st, err := h.answers.Status(ctx, assistantapp.Caller{TenantID: tenantID, UserID: middleware.GetUserID(ctx)})
	if err != nil {
		return AssistantStatusResponse{}, err
	}
	can := middleware.IsAdmin(ctx) && middleware.HasPermission(ctx, string(permission.SettingsWrite))
	return AssistantStatusResponse{Enabled: st.Enabled, Reason: st.Reason, ResetsAt: st.ResetsAt, OwnLimit: st.OwnLimit, CanConfigure: can}, nil
}

// Answering reports whether questions can be answered at all (SetAnswers).
func (h *AssistantHandler) Answering() bool { return h != nil && h.answers != nil }

// StartConversation handles POST /api/v1/assistant/conversations
// @Summary      Start an assistant conversation
// @Description  Creates an empty private conversation titled from the first question. Ask it with POST /assistant/conversations/{id}/messages.
// @Tags         Assistant
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body AssistantStartRequest true "First question"
// @Success      201  {object}  AssistantConversationResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /assistant/conversations [post]
func (h *AssistantHandler) StartConversation(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	var req AssistantStartRequest
	if !decodeAssistant(w, r, &req) {
		return
	}
	conv, err := h.answers.StartConversation(r.Context(), c, req.Question)
	if err != nil {
		h.failAsk(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAssistantConversation(conv))
}

// GetConversation handles GET /api/v1/assistant/conversations/{id}
// @Summary      Read one of my assistant conversations
// @Description  The conversation's messages, oldest first. Each record an answer used is checked again with your current access: an answer that used something you can no longer open comes back with hidden true and no text. not_sent_up_to names the last message that does not go to the AI model again, because it was written from more sensitive data than your organization sends now. Another person's conversation answers 404.
// @Tags         Assistant
// @Produce      json
// @Security     BearerAuth
// @Param        id path string true "Conversation id"
// @Success      200  {object}  AssistantConversationDetailResponse
// @Failure      404  {object}  apierror.Error
// @Router       /assistant/conversations/{id} [get]
func (h *AssistantHandler) GetConversation(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	view, err := h.answers.Conversation(r.Context(), c, r.PathValue("id"), h.session(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AssistantConversationDetailResponse{AssistantConversationResponse: toAssistantConversation(view.Conversation),
		Messages: make([]AssistantMessageResponse, 0, len(view.Messages)), NotSentUpTo: view.NotSentUpTo}
	for _, m := range view.Messages {
		out.Messages = append(out.Messages, toAssistantMessage(m))
	}
	writeJSON(w, http.StatusOK, out)
}

// CancelAnswer handles POST /api/v1/assistant/conversations/{id}/cancel
// @Summary      Stop the answer being written
// @Description  Stops the running answer of one of your conversations, from any tab. Nothing happens when none is running.
// @Tags         Assistant
// @Security     BearerAuth
// @Param        id path string true "Conversation id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /assistant/conversations/{id}/cancel [post]
func (h *AssistantHandler) CancelAnswer(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	if err := h.answers.Cancel(r.Context(), c, r.PathValue("id")); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Ask handles POST /api/v1/assistant/conversations/{id}/messages
// @Summary      Ask the assistant
// @Description  Answers a question from the data you can read, as a stream of server-sent events: step (the model is working), tool (a read tool ran: AssistantStepResponse), answer (AssistantMessageResponse), error ({"code"}), done. The assistant reads with exactly your own current access and changes nothing. Closing the request stops it. A question refused before the stream starts is an ordinary JSON error.
// @Tags         Assistant
// @Accept       json
// @Produce      text/event-stream
// @Security     BearerAuth
// @Param        id   path string              true "Conversation id"
// @Param        body body AssistantAskRequest true "Question"
// @Success      200  {object}  AssistantMessageResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /assistant/conversations/{id}/messages [post]
func (h *AssistantHandler) Ask(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	var req AssistantAskRequest
	if !decodeAssistant(w, r, &req) {
		return
	}
	in := assistantapp.AskInput{Caller: c, ConversationID: r.PathValue("id"), Question: req.Question, Audit: h.actx(r)}
	if req.Page != nil {
		in.Page = assistantapp.Page{Type: req.Page.Type, ID: req.Page.ID}
	} else if req.Filter != "" {
		filter, ferr := pageFilter(req.Filter)
		if ferr != nil {
			filterquery.WriteError(w, ferr)
			return
		}
		in.Page.Filter = filter
	}
	sess := h.session(r)
	defer sess.Close()
	run, err := h.answers.Begin(r.Context(), in, sess)
	if err != nil {
		h.failAsk(w, err)
		return
	}

	s := openStream(w, run.Limit(), h.logger)
	defer s.close()
	s.send("step", struct{}{})
	msg, reason, err := run.Execute(r.Context(), func(p assistantapp.Progress) {
		s.send("tool", AssistantStepResponse{Tool: p.Tool, Rows: p.Rows, Error: p.Error})
	})
	switch {
	case err != nil && reason == assistantapp.EndCanceled:
		// Deleted meanwhile, or the person left: nothing to say.
	case err != nil:
		h.logger.Error("assistant: answer not stored", "error", logger.SanitizeError(err))
		s.send("error", assistantEndResponse{Code: reason})
	default:
		if reason != "" {
			s.send("error", assistantEndResponse{Code: reason, Counted: msg.Counted})
		}
		s.send("answer", toAssistantMessage(msg))
	}
	s.send("done", struct{}{})
}

func decodeAssistant(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, assistantMaxBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	return true
}

// eventStream writes server-sent events. A comment every few seconds keeps
// proxies from closing a quiet stream.
type eventStream struct {
	mu   sync.Mutex
	w    http.ResponseWriter
	rc   *http.ResponseController
	stop chan struct{}
	gone sync.WaitGroup
}

func openStream(w http.ResponseWriter, limit time.Duration, log *logger.Logger) *eventStream {
	hd := w.Header()
	hd.Set("Content-Type", "text/event-stream")
	hd.Set("Cache-Control", "no-store, no-transform")
	hd.Set("X-Accel-Buffering", "no")
	s := &eventStream{w: w, rc: http.NewResponseController(w), stop: make(chan struct{})}
	// The server's write limit is for ordinary answers.
	_ = s.rc.SetWriteDeadline(time.Now().Add(limit + 2*assistantStreamMargin))
	w.WriteHeader(http.StatusOK)
	s.gone.Add(1)
	safego.Go(log, "assistant:stream-heartbeat", func() {
		defer s.gone.Done()
		t := time.NewTicker(assistantHeartbeat)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				_ = safego.Run(log, "assistant:stream-heartbeat-write", func() { s.write([]byte(": wait\n\n")) })
			}
		}
	})
	return s
}

func (s *eventStream) send(event string, data any) {
	b, err := json.Marshal(data)
	if err != nil {
		return
	}
	// JSON has no raw line break, so one data line holds it.
	s.write([]byte("event: " + event + "\ndata: " + string(b) + "\n\n"))
}

func (s *eventStream) write(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(b); err == nil {
		_ = s.rc.Flush()
	}
}

// close stops the heartbeat before the handler returns: nothing may write to
// the response after that.
func (s *eventStream) close() {
	close(s.stop)
	s.gone.Wait()
}
