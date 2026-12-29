package handler

// The AI work queue (docs/specs/ai-work-queue.md): taking requests back, and an
// administrator's view and pause.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// aiErrQueueFullPerson, aiErrQueueFullOrg: a limit of what may wait was
	// passed; the details carry the numbers.
	aiErrQueueFullPerson apierror.Code = "AI_QUEUE_FULL_PERSON"
	aiErrQueueFullOrg    apierror.Code = "AI_QUEUE_FULL_ORG"
	// aiErrRunStarted: a run that began is not taken back.
	aiErrRunStarted apierror.Code = "AI_RUN_STARTED"
	// aiErrRepeatLimit: the finding was asked about again as often as a day allows.
	aiErrRepeatLimit apierror.Code = "AI_REPEAT_LIMIT"
	// aiErrAnswerReplaced: a newer answer is there than the one looked at.
	aiErrAnswerReplaced apierror.Code = "AI_ANSWER_REPLACED"
)

// QueueFullDetails are the numbers of a refused request.
type QueueFullDetails struct {
	Waiting int `json:"waiting"`
	Limit   int `json:"limit"`
}

// RepeatLimitDetails say how often a day allows, and until when.
type RepeatLimitDetails struct {
	Limit int       `json:"limit"`
	Until time.Time `json:"until"`
}

// writeQueueError answers the errors of the queue; false: it is none of them.
func writeQueueError(w http.ResponseWriter, err error) bool {
	var full *aitriagedom.QueueFullError
	var repeat *aitriagedom.RepeatLimitError
	switch {
	case errors.As(err, &repeat):
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(repeat.Until).Seconds()))))
		apierror.New(http.StatusTooManyRequests, aiErrRepeatLimit, "The AI was asked again about this finding as often as one day allows, and nothing has changed. The last answer still holds.").
			WithDetails(RepeatLimitDetails{Limit: repeat.Limit, Until: repeat.Until}).WriteJSON(w)
	case errors.Is(err, aitriagedom.ErrAnswerReplaced):
		apierror.New(http.StatusConflict, aiErrAnswerReplaced, "There is a newer answer. Look at that one.").WriteJSON(w)
	case errors.Is(err, aitriagedom.ErrPersonNeeded):
		apierror.Forbidden("Only a signed-in person can do this").WriteJSON(w)
	case errors.As(err, &full):
		code, text := aiErrQueueFullOrg, "Your organization has as many AI analyses waiting as it may. Try again when some are done."
		if full.Person {
			code, text = aiErrQueueFullPerson, "You have as many AI analyses waiting as one person may. Nothing of this request was added."
		}
		apierror.New(http.StatusTooManyRequests, code, text).
			WithDetails(QueueFullDetails{Waiting: full.Waiting, Limit: full.Limit}).WriteJSON(w)
	case errors.Is(err, aitriagedom.ErrRunStarted):
		apierror.New(http.StatusConflict, aiErrRunStarted, "The analysis has started. It ends by itself.").WriteJSON(w)
	default:
		return false
	}
	return true
}

// CancelRequest handles DELETE /api/v1/findings/{id}/ai-triage/request
// @Summary      Take your AI triage request back
// @Description  Takes the caller's own request for this finding back while it waits. The analysis goes on when somebody else asked for it too. 404: the caller has no request for it. 409 AI_RUN_STARTED: it has started.
// @Tags         Findings
// @Security     BearerAuth
// @Param        id  path  string  true  "Finding ID"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/{id}/ai-triage/request [delete]
func (h *AITriageHandler) CancelRequest(w http.ResponseWriter, r *http.Request) {
	if h.triageService == nil {
		apierror.NotFound("AI triage request").WriteJSON(w)
		return
	}
	h.ended(w, h.triageService.CancelRequest(r.Context(), middleware.MustGetTenantID(r.Context()), r.PathValue("id"), middleware.GetLocalUserID(r.Context())))
}

// CancelRun handles DELETE /api/v1/findings/{id}/ai-triage/waiting
// @Summary      Cancel a waiting AI triage for everybody
// @Description  Ends the finding's waiting analysis, whoever asked for it. Owners and administrators with settings:write. 404: none waits. 409 AI_RUN_STARTED: it has started.
// @Tags         Findings
// @Security     BearerAuth
// @Param        id  path  string  true  "Finding ID"
// @Success      204
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/{id}/ai-triage/waiting [delete]
func (h *AITriageHandler) CancelRun(w http.ResponseWriter, r *http.Request) {
	if h.triageService == nil {
		apierror.NotFound("AI triage request").WriteJSON(w)
		return
	}
	h.ended(w, h.triageService.CancelRun(r.Context(), middleware.MustGetTenantID(r.Context()), r.PathValue("id"), middleware.GetLocalUserID(r.Context())))
}

func (h *AITriageHandler) ended(w http.ResponseWriter, err error) {
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// CanceledRequests is how many requests were taken back.
type CanceledRequests struct {
	Canceled int `json:"canceled"`
}

// CancelRequests handles DELETE /api/v1/findings/ai-triage/requests
// @Summary      Take all your waiting AI triage requests back
// @Description  Takes everything back the caller waits for and that has not started. Analyses other people wait for too go on for them.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  CanceledRequests
// @Router       /findings/ai-triage/requests [delete]
func (h *AITriageHandler) CancelRequests(w http.ResponseWriter, r *http.Request) {
	if h.triageService == nil {
		writeJSON(w, http.StatusOK, CanceledRequests{})
		return
	}
	n, err := h.triageService.CancelRequests(r.Context(), middleware.MustGetTenantID(r.Context()), middleware.GetLocalUserID(r.Context()))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, CanceledRequests{Canceled: n})
}

// GetQueue handles GET /api/v1/organization/settings/ai/queue
// @Summary      Read the organization's AI work queue
// @Description  How many analyses wait and run for each lane (1: one press, 2: several chosen, 3: automatic), since when the longest waits, how many findings of automatic triage wait for room, and whether the work is paused. Places are only told for the organization's own model. Owners and administrators with settings:read.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIQueueResponse
// @Router       /organization/settings/ai/queue [get]
func (h *AITriageHandler) GetQueue(w http.ResponseWriter, r *http.Request) {
	if h.triageService == nil {
		apierror.ServiceUnavailable("AI is not available").WriteJSON(w)
		return
	}
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	overview, err := h.triageService.QueueOf(ctx, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	out := AIQueueResponse{QueueOverview: *overview, MayContinue: aiAuthority(ctx) == ailimit.MayLoosen}
	if out.Paused && !out.MayContinue && h.access != nil {
		tenant, err := shared.IDFromString(tenantID)
		if err == nil {
			out.Ask, err = h.access.Givers(ctx, tenant)
		}
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// AIQueueResponse is the AI work of the organization, and who can continue it.
type AIQueueResponse struct {
	aitriage.QueueOverview
	// MayContinue: the caller can continue the work after a pause.
	MayContinue bool `json:"may_continue"`
	// Ask names up to three people who can, for a caller who cannot, while it is
	// paused.
	Ask []string `json:"ask,omitempty"`
}

// UpdateAIQueueRequest pauses or continues the AI work.
type UpdateAIQueueRequest struct {
	Paused *bool `json:"paused"`
}

// UpdateQueue handles PUT /api/v1/organization/settings/ai/queue
// @Summary      Pause or continue the organization's AI work
// @Description  While it is paused nothing new is sent to the model; what waits keeps its place and what has started ends. Audited. Pausing needs ai_settings:limit and no recent sign-in; only an owner or administrator continues it (403 AI_LOOSENING_ADMIN).
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body  body  UpdateAIQueueRequest  true  "Paused or not"
// @Success      200  {object}  AIQueueResponse
// @Failure      400  {object}  apierror.Error
// @Router       /organization/settings/ai/queue [put]
func (h *AITriageHandler) UpdateQueue(w http.ResponseWriter, r *http.Request) {
	if h.triageService == nil {
		apierror.ServiceUnavailable("AI is not available").WriteJSON(w)
		return
	}
	var req UpdateAIQueueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil || req.Paused == nil {
		apierror.BadRequest("Invalid request: send paused (true or false)").WriteJSON(w)
		return
	}
	if err := h.triageService.PauseQueue(r.Context(), middleware.MustGetTenantID(r.Context()), middleware.GetLocalUserID(r.Context()), *req.Paused, aiAuthority(r.Context())); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.GetQueue(w, r)
}
