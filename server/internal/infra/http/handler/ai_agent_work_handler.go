package handler

// The work a person gives to an AI agent they connected
// (docs/specs/agent-work.md).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	aiagentworkapp "github.com/openctemio/openctem/server/internal/app/aiagentwork"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AIAgentWorkService is what the routes need (*aiagentwork.Service).
type AIAgentWorkService interface {
	AIAgents(ctx context.Context, tenant, person shared.ID) ([]aiagentworkapp.AIAgent, error)
	ChooseKinds(ctx context.Context, tenant, person, client shared.ID, kinds []aiagentwork.Kind, actor mcpoauthapp.Actor) (aiagentworkapp.AIAgent, error)
	Give(ctx context.Context, in aiagentworkapp.GiveInput) (shared.ID, []aiagentwork.Given, error)
	OfFinding(ctx context.Context, tenant, person, finding shared.ID) ([]aiagentwork.Work, error)
	Stop(ctx context.Context, tenant, person, work shared.ID, admin bool, actor mcpoauthapp.Actor) error
}

// AIAgentWorkFindingScope answers whether the caller may open a finding and what
// AI says about it (*datascope.Enforcer).
type AIAgentWorkFindingScope interface {
	AssertFinding(ctx context.Context, tenantID, findingID shared.ID) error
	AssertAIAnswer(ctx context.Context, tenantID, findingID shared.ID) error
}

// AIAgentWorkHandler serves /api/v1/mcp-access/my-agents, /api/v1/agent-work and
// /api/v1/findings/{id}/agent-work.
type AIAgentWorkHandler struct {
	svc   AIAgentWorkService
	scope AIAgentWorkFindingScope
	log   *logger.Logger
}

// NewAIAgentWorkHandler builds the handler.
func NewAIAgentWorkHandler(svc AIAgentWorkService, scope AIAgentWorkFindingScope, log *logger.Logger) *AIAgentWorkHandler {
	return &AIAgentWorkHandler{svc: svc, scope: scope, log: log.With("handler", "agent-work")}
}

// AIAgentKind is one kind of work and what an agent may do of it.
type AIAgentKind struct {
	// Kind is check (is the finding real) or fix_steps (how to fix it).
	Kind string `json:"kind"`
	// Agreed: the person agreed to give this kind to the agent.
	Agreed bool `json:"agreed"`
	// Declared: the agent says it can do it, or has said nothing about itself.
	Declared bool `json:"declared"`
	// May: the person can give it now.
	May bool `json:"may"`
	// TouchesTarget: the agent may send requests to the target. True unless it
	// says otherwise, and never a promise.
	TouchesTarget bool `json:"touches_target"`
	// CWEIDs are the weakness classes the agent names, for a hint only.
	CWEIDs []string `json:"cwe_ids"`
}

// MyAIAgent is an AI agent the caller connected.
type MyAIAgent struct {
	ClientRef   string    `json:"client_ref"`
	Name        string    `json:"name"`
	Host        string    `json:"host,omitempty"`
	Verified    bool      `json:"verified"`
	ConnectedAt time.Time `json:"connected_at"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	// NeedsConsent: the person has agreed to no kind of work yet.
	NeedsConsent bool `json:"needs_consent"`
	// OffReason is why the organization gives it no work: mcp_disabled,
	// client_not_allowed, application_off, unverified_off or scope_not_allowed.
	OffReason     string        `json:"off_reason,omitempty"`
	OpenWork      int           `json:"open_work"`
	OpenWorkLimit int           `json:"open_work_limit"`
	Kinds         []AIAgentKind `json:"kinds"`
}

// MyAIAgentList is the caller's own agents.
type MyAIAgentList struct {
	Items []MyAIAgent `json:"items"`
}

// AIAgentKindsRequest is which kinds of work the person agrees to.
type AIAgentKindsRequest struct {
	Kinds []string `json:"kinds" enums:"check,fix_steps"`
}

func aiAgentKinds(a aiagentworkapp.AIAgent) []AIAgentKind {
	out := make([]AIAgentKind, 0, len(aiagentwork.Kinds()))
	for _, k := range aiagentwork.Kinds() {
		s := a.Work.Skill(k)
		kind := AIAgentKind{Kind: string(k), Declared: a.Work.Declares(k), May: a.May(k), TouchesTarget: s.TouchesTarget, CWEIDs: s.CWEIDs}
		for _, g := range a.Work.Agreed {
			kind.Agreed = kind.Agreed || g == k
		}
		if kind.CWEIDs == nil {
			kind.CWEIDs = []string{}
		}
		out = append(out, kind)
	}
	return out
}

func toMyAIAgent(a aiagentworkapp.AIAgent) MyAIAgent {
	return MyAIAgent{
		ClientRef: a.Client.ID.String(), Name: a.Client.Name, Host: a.Host, Verified: a.Verified,
		ConnectedAt: a.ConnectedAt, ExpiresAt: a.ExpiresAt, NeedsConsent: len(a.Work.Agreed) == 0, OffReason: a.Off,
		OpenWork: a.Work.Open, OpenWorkLimit: aiagentwork.MaxOpen, Kinds: aiAgentKinds(a),
	}
}

// caller is the signed-in person. An API key or an application never gives,
// agrees to or stops work, whatever route it reached.
func (h *AIAgentWorkHandler) caller(w http.ResponseWriter, r *http.Request) (tenant, person shared.ID, ok bool) {
	ctx := r.Context()
	tenant, err1 := shared.IDFromString(middleware.GetTenantID(ctx))
	person, err2 := shared.IDFromString(middleware.GetUserID(ctx))
	if err1 != nil || err2 != nil || middleware.IsDelegatedCredential(ctx) {
		apierror.Forbidden("Only a signed-in person can do this").WriteJSON(w)
		return tenant, person, false
	}
	return tenant, person, true
}

// writeAIAgentWorkError answers the errors of agent work; false: it is none.
func writeAIAgentWorkError(w http.ResponseWriter, err error) bool {
	for _, c := range []struct {
		is   error
		code apierror.Code
	}{
		{aiagentwork.ErrNotConnected, apierror.CodeAIAgentNotConnected},
		{aiagentwork.ErrOff, apierror.CodeAIAgentWorkOff},
		{aiagentwork.ErrKindNotAgreed, apierror.CodeKindNotAgreed},
		{aiagentwork.ErrTooMuchOpen, apierror.CodeAIAgentWorkLimit},
	} {
		if errors.Is(err, c.is) {
			apierror.FromCode(c.code).WriteJSON(w)
			return true
		}
	}
	return false
}

func (h *AIAgentWorkHandler) fail(w http.ResponseWriter, what string, err error) {
	if !writeAIAgentWorkError(w, err) {
		apierror.WriteServiceError(w, h.log.With("agent_work", what), err, "Work")
	}
}

// MyAIAgents serves GET /api/v1/mcp-access/my-agents.
// @Summary      List my AI agents
// @Description  The AI applications the caller connected in this organization, one entry for each application, with the kinds of work each may be given. Nobody sees another person's agents.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MyAIAgentList
// @Router       /mcp-access/my-agents [get]
func (h *AIAgentWorkHandler) MyAIAgents(w http.ResponseWriter, r *http.Request) {
	tenant, person, ok := h.caller(w, r)
	if !ok {
		return
	}
	list, err := h.svc.AIAgents(r.Context(), tenant, person)
	if err != nil {
		h.fail(w, "list agents", err)
		return
	}
	out := MyAIAgentList{Items: make([]MyAIAgent, len(list))}
	for i, a := range list {
		out.Items[i] = toMyAIAgent(a)
	}
	writeJSON(w, http.StatusOK, out)
}

// SetKinds serves PUT /api/v1/mcp-access/my-agents/{client_ref}/kinds.
// @Summary      Choose which work one of my AI agents may be given
// @Description  Replaces the kinds of work (check, fix_steps) the caller agrees to give this agent. An empty list switches work off for it, and open work of a kind left out ends. It gives the agent no right to see or change anything more. Needs a recent sign-in when the organization asks for one. Audited.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        client_ref  path  string             true  "The agent (client_ref of my-agents)"
// @Param        body        body  AIAgentKindsRequest  true  "Kinds of work"
// @Success      200  {object}  MyAIAgent
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-agents/{client_ref}/kinds [put]
func (h *AIAgentWorkHandler) SetKinds(w http.ResponseWriter, r *http.Request) {
	tenant, person, ok := h.caller(w, r)
	if !ok {
		return
	}
	client, err := shared.IDFromString(chi.URLParam(r, "client_ref"))
	if err != nil {
		apierror.NotFound("Agent").WriteJSON(w)
		return
	}
	limitBody(w, r)
	var req AIAgentKindsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Kinds == nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	kinds, err := aiagentwork.ParseKinds(req.Kinds)
	if err != nil {
		h.fail(w, "kinds", err)
		return
	}
	a, err := h.svc.ChooseKinds(r.Context(), tenant, person, client, kinds, oauthActor(r))
	if errors.Is(err, aiagentwork.ErrNotConnected) {
		apierror.NotFound("Agent").WriteJSON(w)
		return
	}
	if err != nil {
		h.fail(w, "kinds", err)
		return
	}
	writeJSON(w, http.StatusOK, toMyAIAgent(a))
}

// GiveAIAgentWorkRequest gives findings to one of the caller's agents.
type GiveAIAgentWorkRequest struct {
	ClientRef  string   `json:"client_ref"`
	Kind       string   `json:"kind" enums:"check,fix_steps"`
	FindingIDs []string `json:"finding_ids"`
	// Note goes to the agent. At most 500 characters, no secret.
	Note string `json:"note"`
	// DueOn is a day (UTC), YYYY-MM-DD.
	DueOn string `json:"due_on"`
	// Independent asks for a second look beside the agent that is on it.
	Independent bool `json:"independent"`
}

// AIAgentName names an agent. BuiltIn is an agent of the platform.
type AIAgentName struct {
	Name    string `json:"name"`
	BuiltIn bool   `json:"built_in"`
}

// AIAgentWorkPerson is who gave work.
type AIAgentWorkPerson struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// GivenAIAgentWork is what became of one finding.
type GivenAIAgentWork struct {
	FindingID string `json:"finding_id"`
	// Outcome is made, already_open (this agent has it already), busy (another
	// agent is on it) or refused.
	Outcome string `json:"outcome" enums:"made,already_open,busy,refused"`
	// Code says why it was refused.
	Code   string `json:"code,omitempty" enums:"NOT_FOUND,FINDING_KIND_NOT_ALLOWED,FINDING_CLOSED,FINDING_OUT_OF_SCOPE,AGENT_CANNOT_OPEN"`
	WorkID string `json:"work_id,omitempty"`
	// Agent, GivenBy and Since say who is on it, when it is busy.
	AIAgent *AIAgentName       `json:"agent,omitempty"`
	GivenBy *AIAgentWorkPerson `json:"given_by,omitempty"`
	Since   *time.Time         `json:"since,omitempty"`
	// IndependentPossible: the same request with independent asks for a second
	// look.
	IndependentPossible bool `json:"independent_possible"`
}

// GiveAIAgentWorkResponse is what became of each finding, in the order asked.
type GiveAIAgentWorkResponse struct {
	BatchID string             `json:"batch_id"`
	Items   []GivenAIAgentWork `json:"items"`
}

func toGiven(g aiagentwork.Given) GivenAIAgentWork {
	out := GivenAIAgentWork{FindingID: g.Finding.String(), Outcome: string(g.Outcome), Code: g.Code, IndependentPossible: g.IndependentPossible}
	if !g.Work.IsZero() {
		out.WorkID = g.Work.String()
	}
	if t := g.Taker; t != nil {
		out.AIAgent, out.Since = &AIAgentName{Name: t.AIAgentName, BuiltIn: t.BuiltIn}, &t.Since
		if !t.GivenBy.IsZero() {
			out.GivenBy = &AIAgentWorkPerson{ID: t.GivenBy.String(), Name: t.GivenByName}
		}
	}
	return out
}

func (req GiveAIAgentWorkRequest) input() (in aiagentworkapp.GiveInput, bad *apierror.Error) {
	var err error
	if in.Client, err = shared.IDFromString(req.ClientRef); err != nil {
		return in, apierror.BadRequest("client_ref is not a valid id")
	}
	in.Kind, in.Note, in.Independent = aiagentwork.Kind(req.Kind), req.Note, req.Independent
	for _, s := range req.FindingIDs {
		id, err := shared.IDFromString(s)
		if err != nil {
			return in, apierror.BadRequest("finding_ids holds something that is not a valid id")
		}
		in.Findings = append(in.Findings, id)
	}
	if req.DueOn != "" {
		day, err := time.Parse(time.DateOnly, req.DueOn)
		if err != nil {
			return in, apierror.BadRequest("due_on is a day, YYYY-MM-DD")
		}
		in.DueOn = &day
	}
	return in, nil
}

// Give serves POST /api/v1/agent-work.
// @Summary      Give findings to one of my AI agents
// @Description  Gives up to 200 findings to an AI agent the caller connected and agreed to give this kind of work. The agent works with the caller's rights and asks for the work itself. One agent at a time works on a finding: another one answers busy, with who is on it. A finding the caller cannot open answers NOT_FOUND (404 when it is the only one). Giving work is no permission to scan. Audited, without the note.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body  body  GiveAIAgentWorkRequest  true  "What to give"
// @Success      200  {object}  GiveAIAgentWorkResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /agent-work [post]
func (h *AIAgentWorkHandler) Give(w http.ResponseWriter, r *http.Request) {
	tenant, person, ok := h.caller(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req GiveAIAgentWorkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "finding_ids", &req.FindingIDs, aiagentwork.MaxFindings) {
		return
	}
	in, bad := req.input()
	if bad != nil {
		bad.WriteJSON(w)
		return
	}
	in.Tenant, in.Person, in.Actor = tenant, person, oauthActor(r)
	batch, given, err := h.svc.Give(r.Context(), in)
	if err != nil {
		h.fail(w, "give", err)
		return
	}
	if len(given) == 1 && given[0].Code == aiagentwork.RefusedNotFound {
		apierror.NotFound("Finding").WriteJSON(w)
		return
	}
	out := GiveAIAgentWorkResponse{BatchID: batch.String(), Items: make([]GivenAIAgentWork, len(given))}
	for i, g := range given {
		out.Items[i] = toGiven(g)
	}
	writeJSON(w, http.StatusOK, out)
}

// Stop serves POST /api/v1/mcp-access/work-items/{id}/cancel.
// @Summary      Stop work of an AI agent
// @Description  Ends a piece of work the caller gave, or anybody's for an administrator of the organization. Work that ended already stays as it is. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Work id"
// @Success      200  {object}  StopAIAgentWorkResponse
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/work-items/{id}/cancel [post]
func (h *AIAgentWorkHandler) Stop(w http.ResponseWriter, r *http.Request) {
	tenant, person, ok := h.caller(w, r)
	if !ok {
		return
	}
	work, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Work").WriteJSON(w)
		return
	}
	if err := h.svc.Stop(r.Context(), tenant, person, work, middleware.IsAdmin(r.Context()), oauthActor(r)); err != nil {
		h.fail(w, "stop", err)
		return
	}
	writeJSON(w, http.StatusOK, StopAIAgentWorkResponse{ID: work.String()})
}

// StopAIAgentWorkResponse names the work that has ended.
type StopAIAgentWorkResponse struct {
	ID string `json:"id"`
}

// FindingAIAgentWork is one piece of agent work on a finding.
type FindingAIAgentWork struct {
	ID   string `json:"id"`
	Kind string `json:"kind" enums:"check,fix_steps"`
	// State is waiting, working, done, stopped or no_answer.
	State string `json:"state" enums:"waiting,working,done,stopped,no_answer"`
	// Reason is why it was stopped.
	Reason  string             `json:"reason,omitempty"`
	AIAgent AIAgentName        `json:"agent"`
	GivenBy *AIAgentWorkPerson `json:"given_by,omitempty"`
	// Mine: the caller gave it.
	Mine bool `json:"mine"`
	// Note is shown to its giver only.
	Note        string     `json:"note,omitempty"`
	DueOn       string     `json:"due_on,omitempty"`
	Independent bool       `json:"independent"`
	CreatedAt   time.Time  `json:"created_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
}

// FindingAIAgentWorkList is the agent work on a finding, the newest first.
type FindingAIAgentWorkList struct {
	Items []FindingAIAgentWork `json:"items"`
}

// aiAgentWorkDone is the state of work that was answered.
const aiAgentWorkDone = "done"

func aiAgentWorkState(status string) string {
	switch aidom.RunStatus(status) {
	case aidom.RunQueued:
		return "waiting"
	case aidom.RunRunning, aidom.RunWaitingTool, aidom.RunWaitingApproval:
		return "working"
	case aidom.RunCompleted:
		return aiAgentWorkDone
	case aidom.RunCanceled:
		return "stopped"
	}
	return "no_answer"
}

// OfFinding serves GET /api/v1/findings/{id}/agent-work.
// @Summary      List the work of AI agents on a finding
// @Description  Which AI agents people gave this finding to, and how that stands. Whoever may open the finding may read it; the note is shown to its giver only.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        id   path  string  true  "Finding id"
// @Success      200  {object}  FindingAIAgentWorkList
// @Failure      404  {object}  apierror.Error
// @Router       /findings/{id}/agent-work [get]
func (h *AIAgentWorkHandler) OfFinding(w http.ResponseWriter, r *http.Request) {
	tenant, person, ok := h.caller(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	finding, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil || h.scope.AssertFinding(ctx, tenant, finding) != nil || h.scope.AssertAIAnswer(ctx, tenant, finding) != nil {
		apierror.NotFound("Finding").WriteJSON(w)
		return
	}
	list, err := h.svc.OfFinding(ctx, tenant, person, finding)
	if errors.Is(err, aiagentwork.ErrNotFound) {
		apierror.NotFound("Finding").WriteJSON(w)
		return
	}
	if err != nil {
		h.fail(w, "of a finding", err)
		return
	}
	out := FindingAIAgentWorkList{Items: make([]FindingAIAgentWork, len(list))}
	for i, a := range list {
		v := FindingAIAgentWork{ID: a.ID.String(), Kind: string(a.Kind), State: aiAgentWorkState(a.Status), Reason: string(a.StopReason),
			AIAgent: AIAgentName{Name: a.AIAgentName}, Mine: a.GivenBy == person, Note: a.Note, Independent: a.Independent,
			CreatedAt: a.CreatedAt, EndedAt: a.EndedAt}
		if !a.GivenBy.IsZero() {
			v.GivenBy = &AIAgentWorkPerson{ID: a.GivenBy.String(), Name: a.GivenByName}
		}
		if a.DueOn != nil {
			v.DueOn = a.DueOn.Format(time.DateOnly)
		}
		out.Items[i] = v
	}
	writeJSON(w, http.StatusOK, out)
}
