package handler

// What becomes of the questions people ask the AI
// (docs/specs/ai-question-results.md): one's own list, and the look at an answer.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
)

// maxAIQuestionPage keeps a page small: the place of each waiting question is
// read by itself.
const maxAIQuestionPage = 50

// maxAIQuestionSearch is the longest text to look for.
const maxAIQuestionSearch = 200

// aiWorkQuestion is the kind of an entry for one question about one finding.
const aiWorkQuestion = "question"

// AIWorkItem is a piece of work the AI does for a person: today one question
// about one finding. A check of many findings fits the same shape.
type AIWorkItem struct {
	Kind string `json:"kind" enums:"question"`
	// ID is the run that answers or has answered.
	ID    string `json:"id"`
	State string `json:"state" enums:"waiting,on_hold,working,no_answer,differs_scanner,differs_person,waits_approval,looked,agrees,closed,cannot_tell,older"`
	// NeedsLook: the answer differs and nobody has looked or decided since.
	NeedsLook bool `json:"needs_look"`
	// Findings is how many findings the work is about.
	Findings int            `json:"findings"`
	Finding  *AIWorkFinding `json:"finding,omitempty"`
	// Verdict is the answer, Reason the first of its reasons in one line, written
	// by the AI: show it as plain text. Left out while there is no answer.
	Verdict string `json:"verdict,omitempty" enums:"real,likely_false_positive,cannot_tell"`
	Reason  string `json:"reason,omitempty"`
	// SuggestedSeverity is what the AI said; made by AI.
	SuggestedSeverity string     `json:"suggested_severity,omitempty"`
	AskedAt           time.Time  `json:"asked_at"`
	EndedAt           *time.Time `json:"ended_at,omitempty"`
	// ErrorCode is why the last try failed. An earlier answer still stands.
	ErrorCode string `json:"error_code,omitempty"`
	// WaitReason is why it is on hold: paused, budget_exhausted,
	// own_limit_reached, provider_away.
	WaitReason string `json:"wait_reason,omitempty"`
	// Ahead is how many runs of the organization go before it; left out when
	// none does. AboutSeconds is a rough time.
	Ahead        *int               `json:"ahead,omitempty"`
	AboutSeconds int                `json:"about_seconds,omitempty"`
	Look         *aitriage.LookView `json:"look,omitempty"`
	// GivenBy is the person whose AI this is: who asked first.
	GivenBy *aitriage.GiverView `json:"given_by,omitempty"`
}

// AIWorkFinding is what a person knows the finding by.
type AIWorkFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Location string `json:"location,omitempty"`
}

// AIWorkCounts are the numbers of the groups, of all pages.
type AIWorkCounts struct {
	NeedsLook int `json:"needs_look"`
	Working   int `json:"working"`
	Finished  int `json:"finished"`
}

// AIWorkList is a page of a person's questions.
type AIWorkList struct {
	Data    []AIWorkItem `json:"data"`
	Counts  AIWorkCounts `json:"counts"`
	Total   int          `json:"total"`
	Page    int          `json:"page"`
	PerPage int          `json:"per_page"`
}

// ListOwnQuestions handles GET /api/v1/findings/ai-triage/requests
// @Summary      List what you asked the AI
// @Description  The findings the caller asked the AI about in the last 30 days, one entry a finding: what needs a look first, then what waits or runs, then the rest, the newest first. Only findings the caller may open now, in the rows and in the counts. Questions of AI checks are not in it. An API key without a user has none.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        group     query  string  false  "Only this group"  Enums(needs_look, working, finished)
// @Param        search    query  string  false  "A part of the finding's title or place"
// @Param        page      query  int     false  "Page"
// @Param        per_page  query  int     false  "Entries a page, at most 50"
// @Success      200  {object}  AIWorkList
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /findings/ai-triage/requests [get]
func (h *AITriageHandler) ListOwnQuestions(w http.ResponseWriter, r *http.Request) {
	paging, ok := listPageMax(w, r, 20, maxAIQuestionPage)
	if !ok {
		return
	}
	group := r.URL.Query().Get("group")
	if !aitriagedom.ValidQuestionGroup(group) {
		apierror.BadRequest("Invalid group: use needs_look, working or finished").WriteJSON(w)
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len([]rune(search)) > maxAIQuestionSearch {
		apierror.BadRequest("The search is too long").WriteJSON(w)
		return
	}
	out := AIWorkList{Data: []AIWorkItem{}, Page: paging.Page, PerPage: paging.PerPage}
	if h.triageService == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	list, counts, err := h.triageService.OwnQuestions(r.Context(), middleware.MustGetTenantID(r.Context()), middleware.GetLocalUserID(r.Context()),
		aitriagedom.QuestionFilter{Group: group, Search: search, Limit: paging.Limit(), Offset: paging.Offset()})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	for _, q := range list {
		out.Data = append(out.Data, aiWorkItem(q))
	}
	out.Counts, out.Total = AIWorkCounts(counts), counts.Of(group)
	writeJSON(w, http.StatusOK, out)
}

func aiWorkItem(q aitriage.OwnQuestion) AIWorkItem {
	it := AIWorkItem{
		Kind: aiWorkQuestion, ID: q.Run.String(), State: string(q.State), NeedsLook: q.NeedsLook, Findings: 1,
		Finding: &AIWorkFinding{ID: q.Finding.String(), Title: q.Title, Severity: q.Severity, Location: q.Location},
		Verdict: q.Verdict, Reason: q.Reason, SuggestedSeverity: q.Suggested, AskedAt: q.AskedAt, EndedAt: q.EndedAt, ErrorCode: aitriage.PublicFailureCode(q.Failure),
		Look: aitriage.LookViewOf(q.Look), GivenBy: aitriage.GiverViewOf(q.GivenBy),
	}
	if q.Waiting != nil {
		it.WaitReason, it.Ahead, it.AboutSeconds = q.Waiting.Reason, q.Waiting.Ahead, q.Waiting.AboutSeconds
	}
	return it
}

// AILookRequest names the answer a person looked at, so that a look never counts
// for a newer one they have not seen.
type AILookRequest struct {
	AnswerID string `json:"answer_id"`
}

// LookAtAnswer handles PUT /api/v1/findings/{id}/ai-triage/look
// @Summary      Note that you looked at an AI answer
// @Description  Records that a person looked at this answer and leaves the finding as it is. The first look counts for everybody; a second one returns the first. Changes neither the severity nor the status. Only a signed-in person can do it, no API key and no connected application. 409 AI_ANSWER_REPLACED: there is a newer answer.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        id        path  string  true  "Finding ID"
// @Param        body      body  AILookRequest  true  "The answer that was read"
// @Success      200  {object}  aitriage.LookView
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/{id}/ai-triage/look [put]
func (h *AITriageHandler) LookAtAnswer(w http.ResponseWriter, r *http.Request) {
	if middleware.IsDelegatedCredential(r.Context()) {
		h.handleServiceError(w, aitriagedom.ErrPersonNeeded)
		return
	}
	if h.triageService == nil {
		apierror.NotFound("AI answer").WriteJSON(w)
		return
	}
	var req AILookRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.AnswerID == "" {
		apierror.BadRequest("Say which answer: answer_id").WriteJSON(w)
		return
	}
	look, err := h.triageService.LookAt(r.Context(), middleware.MustGetTenantID(r.Context()), r.PathValue("id"), req.AnswerID,
		middleware.GetLocalUserID(r.Context()))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, look)
}
