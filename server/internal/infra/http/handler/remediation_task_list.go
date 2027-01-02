package handler

// The list's tabs, order and source filter, and one change for many tasks.

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const maxListSources = 16

// listViewParams reads view, unassigned and source, and decides what the
// caller's rights add: the source filter, place search and why_urgent read
// findings, and the tab of work waiting for a decision is for those who may
// decide it.
func listViewParams(w http.ResponseWriter, r *http.Request, f *remediation.TaskFilter) bool {
	q := r.URL.Query()
	if v := q.Get("view"); v != "" {
		f.View = remediation.TaskView(v)
		if !f.View.IsValid() {
			apierror.BadRequest("view must be decide, doing or done").WriteJSON(w)
			return false
		}
		if f.View == remediation.TaskViewDecide && !middleware.HasPermission(r.Context(), permission.RemediationWrite.String()) {
			apierror.Forbidden("you may not assign remediation tasks").WriteJSON(w)
			return false
		}
		if f.Sort == "" {
			f.Sort = remediation.TaskSortUrgency
		}
	}
	if u := q.Get("unassigned"); u != "" {
		b, err := strconv.ParseBool(u)
		if err != nil {
			apierror.BadRequest("unassigned must be true or false").WriteJSON(w)
			return false
		}
		f.Unassigned = b
	}
	reads := middleware.HasPermission(r.Context(), permission.FindingsRead.String())
	if s := q.Get("source"); s != "" {
		if !reads {
			apierror.Forbidden("you may not read findings, so you cannot filter by their source").WriteJSON(w)
			return false
		}
		parts := strings.Split(s, ",")
		if len(parts) > maxListSources {
			apierror.BadRequest("too many sources").WriteJSON(w)
			return false
		}
		for _, p := range parts {
			src, err := vulnerability.ParseFindingSource(strings.TrimSpace(p))
			if err != nil {
				apierror.BadRequest("unknown source").WriteJSON(w)
				return false
			}
			f.Sources = append(f.Sources, string(src))
		}
	}
	f.SearchPlaces = reads
	f.WhyUrgent = reads && f.Sort == remediation.TaskSortUrgency
	return true
}

// BulkRemediationTasksRequest documents the bulk change: the tasks, each at
// the version read, and at least one of the change fields; null clears
// assignee_user_id, assignee_group_id and deadline.
type BulkRemediationTasksRequest struct {
	Tasks           []BulkRemediationTaskRef `json:"tasks"`
	AssigneeUserID  *string                  `json:"assignee_user_id,omitempty"`
	AssigneeGroupID *string                  `json:"assignee_group_id,omitempty"`
	Deadline        *string                  `json:"deadline,omitempty"`
	Hold            *bool                    `json:"hold,omitempty"`
	Note            *string                  `json:"note,omitempty"`
	// ConfirmOwnerAccess accepts that a new owner who cannot see some of
	// the tasks' findings will see them (needs findings:assign).
	ConfirmOwnerAccess bool `json:"confirm_owner_access,omitempty"`
}

// BulkRemediationTaskRef is one task of a bulk change.
type BulkRemediationTaskRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

// BulkRemediationTasksResponse has one result per task, in request order.
type BulkRemediationTasksResponse struct {
	Updated int                         `json:"updated"`
	Failed  int                         `json:"failed"`
	Results []BulkRemediationTaskResult `json:"results"`
}

// BulkRemediationTaskResult is what happened to one task.
type BulkRemediationTaskResult struct {
	ID string `json:"id"`
	OK bool   `json:"ok"`
	// Code of a failure: not_found, hidden_findings, version_conflict,
	// task_closed, invalid, forbidden, conflict or failed.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Version int    `json:"version,omitempty"`
}

// bulkChangeFields are the fields a bulk change may carry besides tasks.
var bulkChangeFields = []string{fieldAssigneeUserID, fieldAssigneeGroupID, "deadline", "hold", argNote, fieldConfirmOwnerAccess}

func parseBulkTasks(raw map[string]json.RawMessage) (remediationapp.BulkUpdateTasksInput, string) {
	var in remediationapp.BulkUpdateTasksInput
	var refs []BulkRemediationTaskRef
	if v, ok := raw[fieldTasks]; !ok || json.Unmarshal(v, &refs) != nil || len(refs) == 0 {
		return in, "tasks must list at least one task with its version"
	}
	if len(refs) > remediationapp.MaxBulkTasks {
		return in, "a bulk change takes at most " + strconv.Itoa(remediationapp.MaxBulkTasks) + " tasks"
	}
	seen := make(map[shared.ID]bool, len(refs))
	for _, ref := range refs {
		id, err := shared.IDFromString(strings.TrimSpace(ref.ID))
		if err != nil || ref.Version <= 0 {
			return in, "each task needs its id and version"
		}
		if seen[id] {
			return in, "a task is listed twice"
		}
		seen[id] = true
		in.Tasks = append(in.Tasks, remediationapp.BulkTaskItem{ID: id, Version: ref.Version})
	}
	changes := false
	for k := range raw {
		if k == fieldTasks {
			continue
		}
		if !slices.Contains(bulkChangeFields, k) {
			return in, "unknown field " + k
		}
		changes = changes || (k != argNote && k != fieldConfirmOwnerAccess)
	}
	if !changes {
		return in, "nothing to change"
	}
	return in, ""
}

// BulkUpdate makes one change to many tasks.
// @Summary      Change many remediation tasks
// @Description  Assigns, dates, holds or resumes up to 200 tasks. Each task is changed on its own, at the version given, with its own result and audit entry; each new owner gets one notice. A new owner who cannot see some of the findings needs confirm_owner_access and findings:assign, otherwise 422 (OWNER_ACCESS_CONFIRMATION_REQUIRED or OWNER_NEEDS_ACCESS, details.tasks) and no task changes.
// @Tags         Remediation
// @Accept       json
// @Produce      json
// @Param        request  body  BulkRemediationTasksRequest  true  "Change"
// @Success      200  {object}  BulkRemediationTasksResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      422  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /remediation/tasks/bulk [post]
func (h *RemediationTaskHandler) BulkUpdate(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&raw); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	in, msg := parseBulkTasks(raw)
	if msg != "" {
		apierror.BadRequest(msg).WriteJSON(w)
		return
	}
	delete(raw, fieldTasks)
	change, err := parseTaskUpdate(raw)
	if err != nil {
		h.handleError(w, err)
		return
	}
	change.TenantID, change.ActorID = tid, callerID(r)
	change.CanExtendOwnerAccess = middleware.HasPermission(r.Context(), permission.FindingsAssign.String())
	change.ConfirmOwnerAccess = confirmOwnerAccess(raw)
	in.Change = change
	results, err := h.service.BulkUpdateTasks(r.Context(), in, h.auditContext(r))
	if err != nil {
		h.handleError(w, err)
		return
	}
	out := BulkRemediationTasksResponse{Results: make([]BulkRemediationTaskResult, 0, len(results))}
	for _, res := range results {
		row := BulkRemediationTaskResult{ID: res.ID.String(), OK: res.Err == nil, Version: res.Version}
		if res.Err == nil {
			out.Updated++
		} else {
			out.Failed++
			row.Code, row.Message = h.bulkFailure(res.Err)
		}
		out.Results = append(out.Results, row)
	}
	writeJSON(w, http.StatusOK, out)
}

// bulkFailure words one task's failure without internal detail: the status
// and sentence are the ones the single-task routes answer.
func (h *RemediationTaskHandler) bulkFailure(err error) (code, message string) {
	e := apierror.FromServiceError(err, "remediation task")
	if e.Status >= http.StatusInternalServerError {
		h.logger.Error("remediation bulk change failed", "error", logger.SanitizeError(err))
		return bulkOutcomeFailed, "internal error"
	}
	switch {
	case errors.Is(err, remediation.ErrTaskHiddenMembers):
		code = "hidden_findings"
	case errors.Is(err, remediation.ErrTaskVersionConflict):
		code = "version_conflict"
	case errors.Is(err, remediation.ErrTaskTerminal):
		code = "task_closed"
	default:
		code = bulkCodeByStatus[e.Status]
		if code == "" {
			code = bulkOutcomeFailed
		}
	}
	return code, e.Message
}

var bulkCodeByStatus = map[int]string{
	http.StatusNotFound:   "not_found",
	http.StatusConflict:   "conflict",
	http.StatusBadRequest: "invalid",
	http.StatusForbidden:  "forbidden",
}
