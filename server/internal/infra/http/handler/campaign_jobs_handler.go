package handler

// The jobs of a campaign (docs/architecture/campaigns.md, "Jobs"). Who may
// read and change them is decided in internal/app/campaignjob.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	campaignjobapp "github.com/openctemio/openctem/server/internal/app/campaignjob"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/campaignjob"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	jobDayLayout = "2006-01-02"
	// jobCreateRoute names job creation in the Idempotency-Key store.
	jobCreateRoute = "campaign.jobs.create"
	maxJobBody     = 4 << 20
)

// SetJobs adds the jobs of a campaign. keys may be nil: a request with an
// Idempotency-Key is then refused.
func (h *CampaignsHandler) SetJobs(svc *campaignjobapp.Service, keys idempotency.Store) {
	h.jobs, h.jobKeys = svc, keys
}

// CampaignJobRequest is one job to add.
type CampaignJobRequest struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	// At most one of the two assignee fields.
	AssigneeUserID  string `json:"assignee_user_id,omitempty"`
	AssigneeGroupID string `json:"assignee_group_id,omitempty"`
	DueDate         string `json:"due_date,omitempty" example:"2027-01-31"`
}

// CampaignJobCreateRequest adds up to 200 jobs, all or none.
type CampaignJobCreateRequest struct {
	Items []CampaignJobRequest `json:"items"`
}

// CampaignJobUpdateRequest changes a job. A field that is left out stays; an
// empty assignee or due date clears it.
type CampaignJobUpdateRequest struct {
	// Version is the version the change is based on.
	Version         *int    `json:"version"`
	Title           *string `json:"title,omitempty"`
	Description     *string `json:"description,omitempty"`
	AssigneeUserID  *string `json:"assignee_user_id,omitempty"`
	AssigneeGroupID *string `json:"assignee_group_id,omitempty"`
	DueDate         *string `json:"due_date,omitempty"`
	State           *string `json:"state,omitempty" enums:"open,in_progress,done,canceled"`
	StateNote       *string `json:"state_note,omitempty"`
	Result          *string `json:"result,omitempty" enums:"full,partial,not_possible"`
	Conclusion      *string `json:"conclusion,omitempty"`
}

// CampaignJobFindingsRequest links findings to a job.
type CampaignJobFindingsRequest struct {
	FindingIDs []string `json:"finding_ids"`
}

// CampaignJob is one job of a campaign.
type CampaignJob struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Description     string `json:"description"`
	AssigneeUserID  string `json:"assignee_user_id,omitempty"`
	AssigneeGroupID string `json:"assignee_group_id,omitempty"`
	AssigneeName    string `json:"assignee_name,omitempty"`
	DueDate         string `json:"due_date,omitempty"`
	// DueAfterCampaignEnd is a warning, never a refusal.
	DueAfterCampaignEnd bool       `json:"due_after_campaign_end"`
	State               string     `json:"state" enums:"open,in_progress,done,canceled"`
	StateNote           string     `json:"state_note,omitempty"`
	Result              string     `json:"result" enums:"full,partial,not_possible"`
	Conclusion          string     `json:"conclusion"`
	DoneBy              string     `json:"done_by,omitempty"`
	DoneAt              *time.Time `json:"done_at,omitempty"`
	DoneVia             string     `json:"done_via,omitempty"`
	Version             int        `json:"version"`
	CreatedBy           string     `json:"created_by,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	// FindingIDs are the linked findings the caller may view; HiddenFindings
	// counts the others.
	FindingIDs     []string `json:"finding_ids"`
	HiddenFindings int      `json:"hidden_findings"`
}

// CampaignJobCampaign is what a reader of jobs is told about the campaign.
type CampaignJobCampaign struct {
	Kind      string     `json:"kind" enums:"test,fix"`
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	StartDate *time.Time `json:"start_date,omitempty"`
	EndDate   *time.Time `json:"end_date,omitempty"`
}

// CampaignJobListResponse is one page of jobs.
type CampaignJobListResponse struct {
	Campaign CampaignJobCampaign `json:"campaign"`
	Data     []CampaignJob       `json:"data"`
	// NextCursor is empty on the last page.
	NextCursor string `json:"next_cursor,omitempty"`
}

// CampaignJobCreateResponse lists the added jobs.
type CampaignJobCreateResponse struct {
	Data []CampaignJob `json:"data"`
}

// CampaignJobCounts counts jobs by state.
type CampaignJobCounts struct {
	Total      int `json:"total"`
	Open       int `json:"open"`
	InProgress int `json:"in_progress"`
	Done       int `json:"done"`
	Canceled   int `json:"canceled"`
	Overdue    int `json:"overdue"`
}

// CampaignWorkSummary counts a campaign's work as the caller may see it.
type CampaignWorkSummary struct {
	Jobs CampaignJobCounts `json:"jobs"`
}

func campaignJobView(c campaignjobapp.Campaign, j *campaignjob.Job) CampaignJob {
	id := func(v *shared.ID) string {
		if v == nil {
			return ""
		}
		return v.String()
	}
	out := CampaignJob{
		ID: j.ID.String(), Title: j.Title, Description: j.Description,
		AssigneeUserID: id(j.AssigneeUserID), AssigneeGroupID: id(j.AssigneeGroupID), AssigneeName: j.AssigneeName,
		State: string(j.State), StateNote: j.StateNote, Result: string(j.Result), Conclusion: j.Conclusion,
		DoneBy: id(j.DoneBy), DoneAt: j.DoneAt, DoneVia: j.DoneVia, Version: j.Version, CreatedBy: id(j.CreatedBy),
		CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt,
		FindingIDs: make([]string, 0, len(j.FindingIDs)), HiddenFindings: j.HiddenFindings,
	}
	if j.DueDate != nil {
		out.DueDate = j.DueDate.Format(jobDayLayout)
		out.DueAfterCampaignEnd = c.End != nil && out.DueDate > c.End.UTC().Format(jobDayLayout)
	}
	for _, f := range j.FindingIDs {
		out.FindingIDs = append(out.FindingIDs, f.String())
	}
	return out
}

func campaignJobViews(c campaignjobapp.Campaign, jobs []*campaignjob.Job) []CampaignJob {
	out := make([]CampaignJob, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, campaignJobView(c, j))
	}
	return out
}

// jobActor is who asks, and the campaign of the address. It answers the
// request itself and reports false when there is nothing to serve.
func (h *CampaignsHandler) jobActor(w http.ResponseWriter, r *http.Request) (campaignjobapp.Actor, shared.ID, bool) {
	ctx := r.Context()
	rawTenant := middleware.MustGetTenantID(ctx)
	tenantID, err := shared.IDFromString(rawTenant)
	campaignID, cerr := shared.IDFromString(chi.URLParam(r, "id"))
	if h.jobs == nil || err != nil || cerr != nil {
		campaignNotFound(w)
		return campaignjobapp.Actor{}, shared.ID{}, false
	}
	has := func(p permission.Permission) bool { return middleware.HasPermission(ctx, p.String()) }
	a := campaignjobapp.Actor{
		TenantID: tenantID, Admin: middleware.IsAdmin(ctx),
		TestRead: has(permission.PentestCampaignsRead), TestWrite: has(permission.PentestCampaignsWrite),
		FixRead: has(permission.RemediationRead), FixWrite: has(permission.RemediationWrite),
		Kinds: h.allowedKinds(r, rawTenant), Via: "web",
	}
	provider := middleware.GetAuthProvider(ctx)
	if provider == middleware.AuthProviderMCPOAuth {
		a.Via = "mcp"
	}
	if middleware.GetAPIKeyID(ctx) == "" && provider != middleware.AuthProviderAPIKey {
		if uid, err := shared.IDFromString(middleware.GetUserID(ctx)); err == nil {
			a.UserID = &uid
		}
	}
	return a, campaignID, true
}

// jobParam reads a job or finding id of the address.
func jobParam(w http.ResponseWriter, r *http.Request, name, resource string) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, name))
	if err != nil {
		apierror.NotFound(resource).WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *CampaignsHandler) jobError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, campaignjobapp.ErrCampaignNotFound): //errmap:ok one 404 for all refusals
		campaignNotFound(w)
	case errors.Is(err, campaignjob.ErrFindingNotFound): //errmap:ok unknown and hidden answer alike
		apierror.NotFound("Finding").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound): //errmap:ok unknown and hidden answer alike
		apierror.NotFound("Job").WriteJSON(w)
	case errors.Is(err, campaignjob.ErrVersion): //errmap:ok says what to do next
		apierror.Conflict("the job was changed by someone else; reload it and try again").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden): //errmap:ok the service words the refusal
		apierror.Forbidden(validationMessage(err)).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation): //errmap:ok the service words the refusal
		apierror.BadRequest(validationMessage(err)).WriteJSON(w)
	default:
		h.logger.Error("campaign job request failed", "error", err)
		apierror.InternalServerError("Failed to serve the campaign's jobs").WriteJSON(w)
	}
}

// ListJobs lists the jobs of a campaign.
// @Summary      List a campaign's jobs
// @Description  Jobs in the order they were added, 50 per page. A Test campaign: its lead, testers, reviewers and observers and administrators. A Fix campaign: findings:remediation:read; a caller limited by data scope gets the jobs assigned to them or their groups. A campaign the caller may not read answers the same 404 as one that does not exist.
// @Tags         Campaigns
// @Produce      json
// @Param        id        path   string  true   "Campaign ID"
// @Param        state     query  string  false  "open, in_progress, done or canceled"
// @Param        assignee  query  string  false  "me or a user id (their own and their groups' jobs)"
// @Param        overdue   query  bool    false  "Only unfinished jobs past their due date"
// @Param        cursor    query  string  false  "next_cursor of the page before"
// @Success      200  {object}  CampaignJobListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items [get]
func (h *CampaignsHandler) ListJobs(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	page, err := h.jobs.List(r.Context(), a, campaignID, campaignjobapp.ListInput{
		State: q.Get("state"), Assignee: q.Get("assignee"), Overdue: q.Get("overdue") == queryParamTrue, Cursor: q.Get("cursor"),
	})
	if err != nil {
		h.jobError(w, err)
		return
	}
	c := page.Campaign
	writeJSON(w, http.StatusOK, CampaignJobListResponse{
		Campaign: CampaignJobCampaign{
			Kind: string(c.Kind), ID: c.ID.String(), Name: c.Name, Status: c.Status, StartDate: c.Start, EndDate: c.End,
		},
		Data: campaignJobViews(c, page.Jobs), NextCursor: page.NextCursor,
	})
}

// GetJob returns one job.
// @Summary      Get a campaign job
// @Tags         Campaigns
// @Produce      json
// @Param        id   path  string  true  "Campaign ID"
// @Param        wid  path  string  true  "Job ID"
// @Success      200  {object}  CampaignJob
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items/{wid} [get]
func (h *CampaignsHandler) GetJob(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	jobID, ok := jobParam(w, r, "wid", "Job")
	if !ok {
		return
	}
	c, j, err := h.jobs.Get(r.Context(), a, campaignID, jobID)
	if err != nil {
		h.jobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, campaignJobView(c, j))
}

// WorkSummary counts a campaign's jobs by state.
// @Summary      Count a campaign's work
// @Description  Counts of the jobs the caller may read.
// @Tags         Campaigns
// @Produce      json
// @Param        id   path  string  true  "Campaign ID"
// @Success      200  {object}  CampaignWorkSummary
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-summary [get]
func (h *CampaignsHandler) WorkSummary(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	s, err := h.jobs.Summary(r.Context(), a, campaignID)
	if err != nil {
		h.jobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, CampaignWorkSummary{Jobs: CampaignJobCounts{
		Total: s.Total, Open: s.Open, InProgress: s.InProgress, Done: s.Done, Canceled: s.Canceled, Overdue: s.Overdue,
	}})
}

// CreateJobs adds jobs to a campaign.
// @Summary      Add campaign jobs
// @Description  Adds up to 200 jobs, all or none. A Test campaign: the lead or an administrator; a tester or reviewer adds jobs for themselves. A Fix campaign: someone who may edit it (findings:remediation:write). An assignee must already be able to do the work; nobody is added to a team. With an Idempotency-Key a repeat answers the first result.
// @Tags         Campaigns
// @Accept       json
// @Produce      json
// @Param        id               path    string                    true   "Campaign ID"
// @Param        Idempotency-Key  header  string                    false  "Key of this request"
// @Param        request          body    CampaignJobCreateRequest  true   "Jobs"
// @Success      201  {object}  CampaignJobCreateResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items [post]
func (h *CampaignsHandler) CreateJobs(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJobBody))
	var req CampaignJobCreateRequest
	if err != nil || json.Unmarshal(body, &req) != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	items := make([]campaignjobapp.NewItem, len(req.Items))
	for i, it := range req.Items {
		items[i] = campaignjobapp.NewItem{
			Title: it.Title, Description: it.Description, AssigneeUserID: strings.TrimSpace(it.AssigneeUserID),
			AssigneeGroupID: strings.TrimSpace(it.AssigneeGroupID), DueDate: it.DueDate,
		}
	}
	ctx := r.Context()
	idempotentStart(w, r, h.jobKeys, h.logger, jobCreateRoute, append([]byte(campaignID.String()+"\n"), body...),
		func() (int, any, error) {
			c, jobs, err := h.jobs.Create(ctx, a, campaignID, items)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusCreated, CampaignJobCreateResponse{Data: campaignJobViews(c, jobs)}, nil
		},
		func([]byte) error {
			_, err := h.jobs.Summary(ctx, a, campaignID)
			return err
		},
		giveAsIs(w),
		func(err error) { h.jobError(w, err) })
}

// UpdateJob changes a job.
// @Summary      Change a campaign job
// @Description  The assignee or a member of the assignee group moves the state and gives the result; every other change, and any move to or from canceled, needs the campaign's lead (Test) or someone who may edit the campaign (Fix). version is required; a stale one answers 409. Done needs a result, and partial or not_possible a conclusion; cancel needs a reason. Finishing a job changes no finding.
// @Tags         Campaigns
// @Accept       json
// @Produce      json
// @Param        id       path  string                    true  "Campaign ID"
// @Param        wid      path  string                    true  "Job ID"
// @Param        request  body  CampaignJobUpdateRequest  true  "Change"
// @Success      200  {object}  CampaignJob
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items/{wid} [patch]
func (h *CampaignsHandler) UpdateJob(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	jobID, ok := jobParam(w, r, "wid", "Job")
	if !ok {
		return
	}
	var req CampaignJobUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJobBody)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	c, j, err := h.jobs.Update(r.Context(), a, campaignID, jobID, campaignjobapp.UpdateInput{
		Version: req.Version, Title: req.Title, Description: req.Description, AssigneeUserID: req.AssigneeUserID,
		AssigneeGroupID: req.AssigneeGroupID, DueDate: req.DueDate, State: req.State, StateNote: req.StateNote,
		Result: req.Result, Conclusion: req.Conclusion,
	})
	if err != nil {
		h.jobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, campaignJobView(c, j))
}

// LinkJobFindings links findings to a job.
// @Summary      Link findings to a campaign job
// @Description  Records what the work found. The caller must work on or manage the job and may view every finding; a Test campaign refuses another Test campaign's findings. A link grants no access.
// @Tags         Campaigns
// @Accept       json
// @Produce      json
// @Param        id       path  string                      true  "Campaign ID"
// @Param        wid      path  string                      true  "Job ID"
// @Param        request  body  CampaignJobFindingsRequest  true  "Findings"
// @Success      200  {object}  CampaignJob
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items/{wid}/findings [post]
func (h *CampaignsHandler) LinkJobFindings(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	jobID, ok := jobParam(w, r, "wid", "Job")
	if !ok {
		return
	}
	var req CampaignJobFindingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJobBody)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "finding_ids", &req.FindingIDs, campaignjob.MaxFindings) {
		return
	}
	c, j, err := h.jobs.Link(r.Context(), a, campaignID, jobID, req.FindingIDs)
	if err != nil {
		h.jobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, campaignJobView(c, j))
}

// UnlinkJobFinding removes a finding from a job.
// @Summary      Unlink a finding from a campaign job
// @Tags         Campaigns
// @Produce      json
// @Param        id         path  string  true  "Campaign ID"
// @Param        wid        path  string  true  "Job ID"
// @Param        finding_id path  string  true  "Finding ID"
// @Success      200  {object}  CampaignJob
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id}/work-items/{wid}/findings/{finding_id} [delete]
func (h *CampaignsHandler) UnlinkJobFinding(w http.ResponseWriter, r *http.Request) {
	a, campaignID, ok := h.jobActor(w, r)
	if !ok {
		return
	}
	jobID, ok := jobParam(w, r, "wid", "Job")
	if !ok {
		return
	}
	findingID, ok := jobParam(w, r, "finding_id", "Finding")
	if !ok {
		return
	}
	c, j, err := h.jobs.Unlink(r.Context(), a, campaignID, jobID, findingID)
	if err != nil {
		h.jobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, campaignJobView(c, j))
}
