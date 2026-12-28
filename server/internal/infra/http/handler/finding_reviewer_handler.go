package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FindingPersonResponse is a person named on a finding.
type FindingPersonResponse struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// FindingReviewerResponse is who checks the finding.
type FindingReviewerResponse struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	AvatarURL string    `json:"avatar_url,omitempty"`
	Since     time.Time `json:"since"`
	// SetBy put them there; absent when that account is gone.
	SetBy *FindingPersonResponse `json:"set_by,omitempty"`
	// Able is false when the person may not check any more: the place is free to
	// take. On the single finding it also says that they can still open it.
	Able bool `json:"able"`
}

// FindingPeopleResponse is who a finding names beside its assignee.
type FindingPeopleResponse struct {
	// Reviewer decides whether the finding is real and whether the fix holds;
	// absent: nobody.
	Reviewer *FindingReviewerResponse `json:"reviewer,omitempty"`
	// ReviewerAI is the person whose AI works on the finding now.
	ReviewerAI *FindingPersonResponse `json:"reviewer_ai,omitempty"`
	// TriagedBy made the last triage decision.
	TriagedBy *FindingPersonResponse `json:"triaged_by,omitempty"`
	TriagedAt *time.Time             `json:"triaged_at,omitempty"`
	// TriageDecision is what they decided, asked for or made.
	TriageDecision string `json:"triage_decision,omitempty" enums:"confirmed,false_positive,accepted,duplicate,kept_open,ai_answer_refused"`
	// TriageVia is the AI agent or API key that made it for them.
	TriageVia *ViaResponse `json:"triage_via,omitempty"`
}

func toFindingPerson(p *vulnerability.FindingPerson) *FindingPersonResponse {
	if p == nil {
		return nil
	}
	return &FindingPersonResponse{ID: p.UserID.String(), Name: p.Name}
}

func toFindingPeople(p vulnerability.FindingPeople, vias map[shared.ID]*ViaResponse) FindingPeopleResponse {
	out := FindingPeopleResponse{ReviewerAI: toFindingPerson(p.ReviewerAI)}
	if r := p.Reviewer; r != nil {
		out.Reviewer = &FindingReviewerResponse{ID: r.UserID.String(), Name: r.Name, AvatarURL: r.AvatarURL,
			Since: r.Since, SetBy: toFindingPerson(r.SetBy), Able: r.Able}
	}
	if t := p.Triage; t != nil {
		out.TriagedBy, out.TriagedAt, out.TriageDecision, out.TriageVia = toFindingPerson(&t.By), &t.At, t.Decision, vias[t.EntryID]
	}
	return out
}

// attachPeople puts who checks and who decided on rows; people are of the
// same findings.
func (h *VulnerabilityHandler) attachPeople(ctx context.Context, tenantID string, people map[shared.ID]vulnerability.FindingPeople, findings []*vulnerability.Finding, rows []FindingResponse) error {
	entries := make([]shared.ID, 0, len(people))
	for _, p := range people {
		if p.Triage != nil {
			entries = append(entries, p.Triage.EntryID)
		}
	}
	vias, err := viasOf(ctx, h.labels, tenantID, vialabel.RecordFindingActivity, entries)
	if err != nil {
		return err
	}
	for i, f := range findings {
		rows[i].FindingPeopleResponse = toFindingPeople(people[f.ID()], vias)
	}
	return nil
}

// SetFindingReviewerRequest names the new reviewer.
type SetFindingReviewerRequest struct {
	UserID string `json:"user_id" validate:"required,uuid"`
	// Replace takes a place somebody has on purpose (findings:assign).
	Replace bool `json:"replace,omitempty"`
}

// BulkReviewerRequest changes the reviewer of chosen findings: user_id gets
// the place, or free empties it.
type BulkReviewerRequest struct {
	FindingIDs []string `json:"finding_ids" validate:"required,min=1,max=1000,dive,uuid"`
	UserID     string   `json:"user_id,omitempty" validate:"omitempty,uuid"`
	Free       bool     `json:"free,omitempty"`
	Replace    bool     `json:"replace,omitempty"`
}

// reviewerChange is the change the caller asks for with the rights they hold;
// userID empty frees the place. False when it answered a refusal.
func reviewerChange(w http.ResponseWriter, r *http.Request, userID string, replace bool) (finding.ReviewerChange, bool) {
	ctx := r.Context()
	by := middleware.GetLocalUserID(ctx)
	if by.IsZero() {
		var err error
		if by, err = shared.IDFromString(middleware.GetUserID(ctx)); err != nil || by.IsZero() {
			apierror.Forbidden("Only a person changes who checks a finding").WriteJSON(w)
			return finding.ReviewerChange{}, false
		}
	}
	c := finding.ReviewerChange{By: by, Replace: replace,
		MayVerify: middleware.HasPermission(ctx, permission.FindingsVerify.String()),
		MayAssign: middleware.HasPermission(ctx, permission.FindingsAssign.String())}
	if userID != "" {
		id, err := shared.IDFromString(userID)
		if err != nil {
			apierror.BadRequest("user_id must be a UUID").WriteJSON(w)
			return c, false
		}
		c.To = &id
	}
	return c, true
}

// reviewerOneOf refuses a request that names nobody and does not say free, or
// says both: emptying many places is never an accident.
func reviewerOneOf(w http.ResponseWriter, userID string, free bool) bool {
	if (userID == "") == free {
		return true
	}
	apierror.ValidationFailed("give user_id, or free: true to empty the place", nil).WriteJSON(w)
	return false
}

func (h *VulnerabilityHandler) setReviewer(w http.ResponseWriter, r *http.Request, c finding.ReviewerChange) {
	ctx := r.Context()
	f, err := h.service.SetReviewer(ctx, middleware.MustGetTenantID(ctx), r.PathValue("id"), c)
	if err != nil {
		h.handleServiceError(w, err, "Finding")
		return
	}
	people, err := h.service.FindingPeopleOf(ctx, f)
	if err != nil {
		h.handleServiceError(w, err, "Finding")
		return
	}
	rows := make([]FindingResponse, 1)
	if err := h.attachPeople(ctx, f.TenantID().String(), map[shared.ID]vulnerability.FindingPeople{f.ID(): people}, []*vulnerability.Finding{f}, rows); err != nil {
		writeLabelsUnavailable(w, h.logger, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rows[0].FindingPeopleResponse)
}

// SetFindingReviewer handles PUT /api/v1/findings/{id}/reviewer
// @Summary      Give a finding to somebody to check
// @Description  Taking a free place needs findings:verify; giving it to somebody else, or taking it from somebody (with
// @Description  replace), needs findings:assign as well. The person must be able to check the finding (400 otherwise, without
// @Description  saying why). Somebody has it: 409 REVIEWER_TAKEN. Being the reviewer gives no access.
// @Tags         Findings
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path  string                     true  "Finding ID"
// @Param        request  body  SetFindingReviewerRequest  true  "Who checks it"
// @Success      200  {object}  FindingPeopleResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /findings/{id}/reviewer [put]
func (h *VulnerabilityHandler) SetFindingReviewer(w http.ResponseWriter, r *http.Request) {
	var req SetFindingReviewerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	if c, ok := reviewerChange(w, r, req.UserID, req.Replace); ok {
		h.setReviewer(w, r, c)
	}
}

// ClearFindingReviewer handles DELETE /api/v1/findings/{id}/reviewer
// @Summary      Let go of checking a finding
// @Description  Anybody lets go of their own place; freeing somebody else's needs findings:verify and findings:assign.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        id  path  string  true  "Finding ID"
// @Success      200  {object}  FindingPeopleResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /findings/{id}/reviewer [delete]
func (h *VulnerabilityHandler) ClearFindingReviewer(w http.ResponseWriter, r *http.Request) {
	if c, ok := reviewerChange(w, r, "", false); ok {
		h.setReviewer(w, r, c)
	}
}

// ListPossibleReviewers handles GET /api/v1/findings/{id}/possible-reviewers
// @Summary      List who could check a finding
// @Description  Active members who may verify and can open the finding. No emails.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        id     path   string  true   "Finding ID"
// @Param        q      query  string  false  "Name search"
// @Param        limit  query  int     false  "Max results (default and cap 50)"
// @Success      200  {object}  map[string][]AssignableMemberResponse
// @Failure      404  {object}  apierror.Error
// @Router       /findings/{id}/possible-reviewers [get]
func (h *VulnerabilityHandler) ListPossibleReviewers(w http.ResponseWriter, r *http.Request) {
	limit, ok := listLimit(w, r, 50, 50)
	if !ok {
		return
	}
	members, err := h.service.PossibleReviewers(r.Context(), middleware.MustGetTenantID(r.Context()), r.PathValue("id"), r.URL.Query().Get("q"), limit)
	if err != nil {
		h.handleServiceError(w, err, "Finding")
		return
	}
	items := make([]AssignableMemberResponse, 0, len(members))
	for _, m := range members {
		items = append(items, AssignableMemberResponse{UserID: m.UserID.String(), Name: m.Name, AvatarURL: m.AvatarURL, Role: m.Role})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": items}) //nolint:goconst // the envelope of a list
}

// BulkSetFindingReviewer handles POST /api/v1/findings/bulk/reviewer
// @Summary      Change who checks many findings
// @Description  Up to 1,000 findings, under the rules of PUT /findings/{id}/reviewer. Findings that do not allow it are left
// @Description  out, each with the reason in rows. The new reviewer gets one notice. More than 1,000: 400
// @Description  BULK_REVIEWER_TOO_LARGE with details.max, and nothing is changed; use POST /findings/bulk/by-filter/reviewer.
// @Tags         Findings
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body  BulkReviewerRequest  true  "Findings, and user_id or free"
// @Success      200  {object}  BulkUpdateResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /findings/bulk/reviewer [post]
func (h *VulnerabilityHandler) BulkSetFindingReviewer(w http.ResponseWriter, r *http.Request) {
	var req BulkReviewerRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBulkReviewerBody)).Decode(&req)
	var tooLong *http.MaxBytesError
	if errors.As(err, &tooLong) || len(req.FindingIDs) > finding.MaxBulkReviewer {
		apierror.FromCode(apierror.CodeBulkReviewerTooLarge).
			WithDetails(map[string]any{paramMax: finding.MaxBulkReviewer}).
			WithParams(apierror.Params{paramMax: strconv.Itoa(finding.MaxBulkReviewer)}).WriteJSON(w)
		return
	}
	if err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	if !reviewerOneOf(w, req.UserID, req.Free) {
		return
	}
	c, ok := reviewerChange(w, r, req.UserID, req.Replace)
	if !ok {
		return
	}
	res, err := h.service.BulkSetReviewer(r.Context(), middleware.MustGetTenantID(r.Context()), req.FindingIDs, c)
	if err != nil {
		h.handleServiceError(w, err, "Finding")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(BulkUpdateResponse{Updated: res.Updated, Failed: res.Failed, Errors: res.Errors, Skipped: res.Skipped, Rows: res.Rows})
}

// maxBulkReviewerBody holds far more ids than one request takes, so that one
// with too many is told the limit.
const maxBulkReviewerBody = 1 << 19

// BulkSetFindingReviewerByFilter handles POST /api/v1/findings/bulk/by-filter/reviewer
// @Summary      Change who checks every finding a filter selects
// @Description  As POST /findings/bulk/by-filter/status, with user_id or free, and replace. The scope, expected_count, cap,
// @Description  background run and audit rules are the same; the new reviewer gets one notice.
// @Tags         Findings
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body  BulkByFilterRequest  true  "Filter, expected count, and user_id or free"
// @Success      200  {object}  BulkByFilterResponse
// @Success      202  {object}  BulkByFilterResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      422  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /findings/bulk/by-filter/reviewer [post]
func (h *VulnerabilityHandler) BulkSetFindingReviewerByFilter(w http.ResponseWriter, r *http.Request) {
	h.bulkByFilter(w, r, finding.BulkVerbReviewer)
}

// FindingReviewerCountsResponse are the numbers beside the reviewer filter.
type FindingReviewerCountsResponse struct {
	// Mine is reviewer=me, Nobody reviewer=nobody, TriagedByMe triaged_by=me.
	Mine        int64 `json:"mine"`
	Nobody      int64 `json:"nobody"`
	TriagedByMe int64 `json:"triaged_by_me"`
}

// GetFindingReviewerCounts handles GET /api/v1/findings/reviewer-counts
// @Summary      Counts beside the reviewer filter
// @Description  How many findings the caller checks, nobody checks, and the caller decided last, under the other filters of the
// @Description  list (GET /findings takes the same parameters) and in the caller's scope. Read when the filter is opened.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  FindingReviewerCountsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error
// @Router       /findings/reviewer-counts [get]
func (h *VulnerabilityHandler) GetFindingReviewerCounts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !rewriteBranchStatus(w, q) {
		return
	}
	route := h.findingsListRoute()
	route.Name = "GET /findings/reviewer-counts"
	spec, ok := route.ParseValues(w, r, q)
	if !ok {
		return
	}
	n, err := h.service.CountReviewers(r.Context(), filterCaller(r), spec)
	switch {
	case errors.Is(err, vulnerability.ErrFindingCountTimeout):
		apierror.ServiceUnavailable("Counting findings took too long; try again shortly").WriteJSON(w)
		return
	case err != nil:
		if _, isFilter := filterspec.AsError(err); isFilter {
			h.handleServiceError(w, errors.Join(shared.ErrValidation, err), "Finding")
			return
		}
		h.logger.Error("failed to count reviewers", "error", logger.SanitizeError(err))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=30")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(FindingReviewerCountsResponse{Mine: n.Mine, Nobody: n.Nobody, TriagedByMe: n.TriagedByMe})
}
