package handler

// GET /api/v1/me/inbox/summary: the signed-in person's Inbox counts in one
// call (docs/architecture/my-work.md, "Inbox summary"). Self-scoped: the
// tenant, the user and the permissions come from the authenticated context;
// the request carries no parameter.

import (
	"context"
	"errors"
	"net/http"

	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// InboxHandler serves the Inbox summary.
type InboxHandler struct {
	service *inboxapp.Service
	logger  *logger.Logger
}

// NewInboxHandler creates an InboxHandler.
func NewInboxHandler(svc *inboxapp.Service, log *logger.Logger) *InboxHandler {
	return &InboxHandler{service: svc, logger: log}
}

// InboxQueuesResponse is the caller's count of each Inbox queue. A queue the
// caller has no permission or module for is absent (its tab is left out),
// never 0.
type InboxQueuesResponse struct {
	// Assigned: open findings related to me (quick view my_queue).
	Assigned *int64 `json:"assigned,omitempty"`
	// Team: open findings of people who share an active group with me (my_team).
	Team *int64 `json:"team,omitempty"`
	// DueSoon: my open findings due within 72 hours, overdue included, those
	// reported fixed left out (my_due_soon).
	DueSoon *int64 `json:"due_soon,omitempty"`
	// Review: pending requests I may still decide (needs findings:approve).
	Review *int64 `json:"review,omitempty"`
	// Requested: my pending requests.
	Requested *int64 `json:"requested,omitempty"`
	// Expiring: my accepted risks ending within 30 days (my_accepted_expiring).
	Expiring *int64 `json:"expiring,omitempty"`
	// Tasks: open remediation tasks assigned to me or my groups (needs
	// findings:remediation:read and the remediation module).
	Tasks *int64 `json:"tasks,omitempty"`
	// ReadyToClose: closure proposals in my scope (needs findings:verify).
	ReadyToClose *int64 `json:"ready_to_close,omitempty"`
	// ToReview: findings I am the reviewer of that wait for a check
	// (to_review; needs findings:verify).
	ToReview *int64 `json:"to_review,omitempty"`
	// Checklists: checklists with items assigned to me that have no result
	// (needs pentest:campaigns:read, pentest:findings:write and the module).
	Checklists *int64 `json:"checklists,omitempty"`
}

// InboxChecklistRow is one campaign with checklist items left for the caller.
type InboxChecklistRow struct {
	CampaignID    string `json:"campaign_id"`
	CampaignName  string `json:"campaign_name"`
	ChecklistID   string `json:"checklist_id"`
	ChecklistName string `json:"checklist_name"`
	// ItemsLeft: items of this checklist assigned to the caller with no result.
	ItemsLeft int64 `json:"items_left"`
}

// InboxChecklistsResponse is the response of GET /me/inbox/checklists.
type InboxChecklistsResponse struct {
	Data []InboxChecklistRow `json:"data"`
	// Total: all such checklists; data holds at most 100.
	Total int64 `json:"total"`
}

// InboxSummaryResponse is the response of GET /me/inbox/summary.
type InboxSummaryResponse struct {
	Queues InboxQueuesResponse `json:"queues"`
	// Total is assigned + review + requested + expiring + tasks +
	// ready_to_close + to_review + checklists over the queues present (team and
	// due_soon excluded). A finding both assigned to me and waiting for my check
	// counts once.
	// Absent when a queue was not counted.
	Total *int64 `json:"total,omitempty"`
	// NotCounted names the queues whose count did not come in time; they have
	// no figure.
	NotCounted []string `json:"not_counted,omitempty"`
}

// Summary handles GET /api/v1/me/inbox/summary
// @Summary      Inbox summary
// @Description  The signed-in person's Inbox counts in one call: assigned, team, due_soon, review, requested, expiring,
// @Description  tasks, ready_to_close and to_review. Each count is the total of the list the queue opens, for the same caller
// @Description  (tenant, data scope and pentest membership applied): the finding queues are the quick views my_queue,
// @Description  my_team, my_due_soon, my_accepted_expiring and to_review; review and requested are the queue_counts of
// @Description  GET /approvals?queue=; tasks is GET /remediation/tasks?assignee=me over the open states; ready_to_close
// @Description  is GET /findings/closure/proposals. A queue the caller has no permission or module for is absent:
// @Description  every finding queue needs findings:read, review also findings:approve, ready_to_close and to_review also
// @Description  findings:verify, tasks findings:remediation:read and the remediation module; checklists (the rows
// @Description  of GET /me/inbox/checklists) pentest:campaigns:read, pentest:findings:write and the pentest module.
// @Description  total = assigned + review + requested + expiring + tasks + ready_to_close + to_review + checklists,
// @Description  a finding in two of them once. An organization API key or a platform caller gets 400.
// @Description  Never cached (Cache-Control: no-store).
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  InboxSummaryResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error
// @Router       /me/inbox/summary [get]
func (h *InboxHandler) Summary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var memberChoice *bool
	if u := middleware.GetLocalUser(ctx); u != nil {
		memberChoice = u.Preferences().FindingsIncludeInformational
	}
	caller := inboxCallerOf(ctx)
	caller.InformationalChoice = memberChoice
	sum, err := h.service.Summary(ctx, caller)
	if err != nil {
		h.fail(w, err)
		return
	}
	q := sum.Queues
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, InboxSummaryResponse{
		Queues: InboxQueuesResponse{
			Assigned: q.Assigned, Team: q.Team, DueSoon: q.DueSoon, Review: q.Review,
			Requested: q.Requested, Expiring: q.Expiring, Tasks: q.Tasks, ReadyToClose: q.ReadyToClose, ToReview: q.ToReview,
			Checklists: q.Checklists,
		},
		Total:      sum.Total,
		NotCounted: sum.NotCounted,
	})
}

// Checklists handles GET /api/v1/me/inbox/checklists
// @Summary      Checklist items assigned to me
// @Description  One row per checklist of an open campaign (not completed, canceled or archived) where checklist items
// @Description  assigned to the signed-in person have no result, with the number left. Only for campaigns whose team
// @Description  the person is on as lead or tester, the roles that may record a result.
// @Description  Needs pentest:campaigns:read, pentest:findings:write and the pentest module; without them the list is
// @Description  empty. An organization
// @Description  API key or a platform caller gets 400. Never cached (Cache-Control: no-store).
// @Tags         Users
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  InboxChecklistsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Router       /me/inbox/checklists [get]
func (h *InboxHandler) Checklists(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, total, err := h.service.Checklists(ctx, inboxCallerOf(ctx))
	if err != nil {
		h.fail(w, err)
		return
	}
	out := InboxChecklistsResponse{Data: make([]InboxChecklistRow, 0, len(rows)), Total: total}
	for _, c := range rows {
		out.Data = append(out.Data, InboxChecklistRow{CampaignID: c.CampaignID.String(), CampaignName: c.CampaignName,
			ChecklistID: c.ChecklistID.String(), ChecklistName: c.ChecklistName, ItemsLeft: c.ItemsLeft})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// inboxCallerOf is the authenticated person of the request.
func inboxCallerOf(ctx context.Context) inboxapp.Caller {
	return inboxapp.Caller{
		TenantID: middleware.GetTenantID(ctx),
		UserID:   middleware.GetUserID(ctx),
		IsAdmin:  middleware.IsAdmin(ctx),
		APIKey:   middleware.ReadsOnOwnScope(ctx),
		Has:      func(p string) bool { return middleware.HasPermission(ctx, p) },
	}
}

func (h *InboxHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, inboxapp.ErrNoPerson):
		apierror.BadRequest("The inbox needs a signed-in person").WriteJSON(w)
	case errors.Is(err, vulnerability.ErrFindingCountTimeout):
		apierror.ServiceUnavailable("Counting findings took too long; try again shortly").WriteJSON(w)
	default:
		h.logger.Error("failed to read the inbox", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Could not read the inbox").WriteJSON(w)
	}
}
