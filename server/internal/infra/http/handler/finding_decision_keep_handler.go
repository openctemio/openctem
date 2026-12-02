package handler

// Keeping a decision under review
// (server/docs/architecture/finding-status-lifecycle.md, "Keep the decision").

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// DecisionReviewResponse is an open review flag on a decided finding.
type DecisionReviewResponse struct {
	// Reason is the review reason (taint_source_changed, ioc_match,
	// material_change, material_change_single_person, material_change_accepted,
	// proof_contradicts, acceptance_exceeds_cap, second_look_sample).
	Reason         string `json:"reason"`
	DecisionStatus string `json:"decision_status" enums:"false_positive,accepted,duplicate"`
	RaisedAt       string `json:"raised_at"`
	// Signals name the changes behind a material-change flag (empty for
	// other reasons).
	Signals []string `json:"signals"`
}

// DecisionReviewsResponse lists a finding's open review flags.
type DecisionReviewsResponse struct {
	Items []DecisionReviewResponse `json:"items"`
}

// KeepDecisionRequest keeps a finding's decision under review.
type KeepDecisionRequest struct {
	// Note says why the decision still holds (10 to 2000 characters).
	Note string `json:"note" validate:"required"`
}

// KeepDecisionResponse names the review reasons that cleared.
type KeepDecisionResponse struct {
	Cleared []string `json:"cleared"`
}

// ListDecisionReviews handles GET /api/v1/findings/{id}/decision-reviews.
// @Summary      Open review flags of a decided finding
// @Description  The reasons the finding's decision (false positive, accepted risk, duplicate) may no longer hold. Out of data scope: 404.
// @Tags         Findings
// @Produce      json
// @Param        id   path      string  true  "Finding ID"
// @Success      200  {object}  DecisionReviewsResponse
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /findings/{id}/decision-reviews [get]
func (h *VulnerabilityHandler) ListDecisionReviews(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.OpenDecisionReviews(r.Context(), middleware.GetTenantID(r.Context()), r.PathValue("id"))
	if err != nil {
		h.handleServiceError(w, err, "finding")
		return
	}
	out := DecisionReviewsResponse{Items: make([]DecisionReviewResponse, 0, len(items))}
	for _, d := range items {
		out.Items = append(out.Items, toDecisionReviewResponse(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func toDecisionReviewResponse(d vulnerability.DecisionReview) DecisionReviewResponse {
	signals := d.Signals
	if signals == nil {
		signals = []string{}
	}
	return DecisionReviewResponse{Reason: d.Reason, DecisionStatus: string(d.DecisionStatus),
		RaisedAt: d.RaisedAt.UTC().Format(time.RFC3339), Signals: signals}
}

// KeepDecision handles POST /api/v1/findings/{id}/decision-reviews/keep.
// @Summary      Keep a decision under review
// @Description  Says the finding's decision still holds: every open review flag clears, with a timeline entry and an audit row. Needs findings:approve and the finding in the caller's data scope. A delegated credential or an AI agent cannot keep a decision, and the person who asked for a decision two people approved cannot keep it alone.
// @Tags         Findings
// @Accept       json
// @Produce      json
// @Param        id    path      string               true  "Finding ID"
// @Param        body  body      KeepDecisionRequest  true  "Why the decision still holds"
// @Success      200   {object}  KeepDecisionResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /findings/{id}/decision-reviews/keep [post]
func (h *VulnerabilityHandler) KeepDecision(w http.ResponseWriter, r *http.Request) {
	// A delegated credential (an API key, an agent acting for a person)
	// never keeps a decision: it must be the person.
	if middleware.IsDelegatedCredential(r.Context()) {
		apierror.Forbidden("Access denied").WriteJSON(w)
		return
	}
	var req KeepDecisionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	cleared, err := h.service.KeepDecision(r.Context(), finding.KeepDecisionCommand{
		TenantID: middleware.GetTenantID(r.Context()), FindingID: r.PathValue("id"),
		ActorID: middleware.GetUserID(r.Context()), ActorEmail: middleware.GetEmail(r.Context()), Note: req.Note,
	})
	if err != nil {
		h.handleServiceError(w, err, "finding")
		return
	}
	writeJSON(w, http.StatusOK, KeepDecisionResponse{Cleared: cleared})
}
