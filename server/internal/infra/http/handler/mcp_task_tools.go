package handler

// Remediation tasks and the state of what an application asked for
// (docs/specs/mcp-connected-work.md, "Tasks" and "What became of it").

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// mcpConfirmationStatus reads one confirmation of this very connection
// (*mcpoauth.Service).
type mcpConfirmationStatus interface {
	ConfirmationStatus(ctx context.Context, p *mcpoauthapp.Principal, id string) (*mcpoauthapp.ConfirmationView, error)
}

const maxTaskSearchLen = 200

// taskStateGroups are the names list_tasks takes beside the states.
const (
	taskStatesOpen = "open"
	taskStatesAll  = "all"
)

func (h *MCPHandler) buildTaskTools() []mcpTool {
	return []mcpTool{
		{
			Name: "list_tasks",
			Description: "List remediation tasks (work to fix one or more findings), soonest deadline first: the user's own and their " +
				"groups' by default, assignee=all for every task they may see. Open ones by default. Counts cover the findings " +
				"the user may see; hidden_findings says how many they may not. Paged." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"assignee":{"type":"string","enum":["me","all"],"description":"me (default: yours and your groups') or all"},` +
				`"state":{"type":"string","description":"open (default: every unfinished state), all, or a comma list of in_progress|verifying|on_hold|done|closed_unverified|canceled|archived"},` +
				`"overdue":{"type":"boolean","description":"only tasks past their deadline"},` +
				`"search":{"type":"string","description":"text in the title"},` + mcpPagingSchema + `}}`),
			RequiredPerm: string(permission.RemediationRead),
			Module:       moduledom.ModuleRemediation,
			call:         h.toolListTasks,
		},
		{
			Name: "get_task",
			Description: "Get one remediation task: state, deadline, progress, its tickets and its findings (paged), each with a link." +
				mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"task_id":{"type":"string","format":"uuid","description":"task UUID (see list_tasks or my_work)"},` + mcpPagingSchema + `},"required":["task_id"]}`),
			RequiredPerm: string(permission.RemediationRead),
			Module:       moduledom.ModuleRemediation,
			call:         h.toolGetTask,
		},
		{
			Name: "get_status",
			Description: "What became of something you asked for: kind=request with the approval_id of a proposed status (pending, " +
				"approved, rejected, canceled, expired), or kind=confirmation with a confirmation_id (pending, approved, denied, " +
				"used, expired). Wait at least poll_after_seconds before asking again.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"kind":{"type":"string","enum":["request","confirmation"]},` +
				`"id":{"type":"string","format":"uuid","description":"the approval_id or confirmation_id"}},"required":["kind","id"]}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolGetStatus,
		},
	}
}

type listTasksArgs struct {
	pageArgs
	Assignee string `json:"assignee"`
	State    string `json:"state"`
	Overdue  bool   `json:"overdue"`
	Search   string `json:"search"`
}

func (a listTasksArgs) input() (remediationapp.ListTasksInput, error) {
	in := remediationapp.ListTasksInput{Filter: remediationdom.TaskFilter{Overdue: a.Overdue, Search: strings.TrimSpace(a.Search)}}
	switch strings.ToLower(strings.TrimSpace(a.Assignee)) {
	case "", "me":
		in.Mine = true
	case taskStatesAll:
	default:
		return in, toolInputError{"assignee must be me or all"}
	}
	if utf8.RuneCountInString(in.Filter.Search) > maxTaskSearchLen {
		return in, toolInputError{fmt.Sprintf("search is at most %d characters", maxTaskSearchLen)}
	}
	switch state := strings.ToLower(strings.TrimSpace(a.State)); state {
	case "", taskStatesOpen:
		in.Filter.States = remediationdom.OpenTaskStates()
	case taskStatesAll:
	default:
		for _, s := range strings.Split(state, ",") {
			st := remediationdom.TaskState(strings.TrimSpace(s))
			if !st.IsValid() {
				return in, toolInputError{"unknown state " + strings.TrimSpace(s)}
			}
			in.Filter.States = append(in.Filter.States, st)
		}
	}
	return in, nil
}

func (h *MCPHandler) toolListTasks(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a listTasksArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	page, err := a.pagination()
	if err != nil {
		return nil, err
	}
	in, err := a.input()
	if err != nil {
		return nil, err
	}
	if in.Mine {
		if _, err := requireActingUser(ctx); err != nil {
			return nil, err
		}
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{msgInvalidTenant}
	}
	res, err := h.listTasks(ctx, tid, in, page)
	if err != nil {
		return nil, err
	}
	rows := make([]mcpTaskDTO, 0, len(res.Data))
	for _, t := range res.Data {
		rows = append(rows, h.toTaskDTO(t, tenantID))
	}
	return untrustedResult(map[string]any{fieldTasks: rows}, pageMeta(page, res.Total)), nil
}

type mcpTaskFindingDTO struct {
	ID            string     `json:"id"`
	Title         string     `json:"title"`
	Severity      string     `json:"severity"`
	Status        string     `json:"status"`
	PriorityClass string     `json:"priority_class,omitempty"`
	Asset         string     `json:"asset,omitempty"`
	SLADeadline   *time.Time `json:"sla_deadline,omitempty"`
	Verified      bool       `json:"verified"`
	ConsoleURL    string     `json:"console_url,omitempty"`
}

type getTaskArgs struct {
	pageArgs
	TaskID string `json:"task_id"`
}

func (h *MCPHandler) toolGetTask(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	id, err := uuidArg(raw, "task_id")
	if err != nil {
		return nil, err
	}
	var a getTaskArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	page, err := a.pagination()
	if err != nil {
		return nil, err
	}
	if h.work.Tasks == nil {
		return nil, toolInputError{"remediation tasks are not available on this server"}
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{msgInvalidTenant}
	}
	taskID := shared.MustIDFromString(id)
	// Scoped: a task none of whose findings the caller may see is not found.
	t, err := h.work.Tasks.GetTask(ctx, tid, taskID)
	if err != nil {
		return nil, err
	}
	data := map[string]any{findingPartTask: h.toTaskDTO(t, tenantID)}
	meta := map[string]any{fieldTaskID: id, "details_available": false, fieldLeftOut: []string{fieldDescription, fieldNotes}}
	if h.work.Tickets != nil {
		links, err := h.work.Tickets.TaskLinks(ctx, tid, taskID)
		if err != nil {
			return nil, err
		}
		data["tickets"] = partList(ticketRows(links))
	}
	// The members route also needs findings:read.
	if !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
		data["findings"] = noAccessSection(ctx, "findings", permission.FindingsRead)
		return untrustedResult(data, meta), nil
	}
	// Primary members only: a pentest finding is never one, so no campaign's
	// rule for AI applications is passed by here.
	res, err := h.work.Tasks.ListMembers(ctx, tid, taskID, remediationdom.MemberFilter{Role: remediationdom.MemberRolePrimary}, page)
	if err != nil {
		return nil, err
	}
	ids := make([]shared.ID, 0, len(res.Data))
	for _, m := range res.Data {
		ids = append(ids, m.FindingID)
	}
	known, err := h.findings.GetFindingsWithScope(ctx, tenantID, ids, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	rows := make([]mcpTaskFindingDTO, 0, len(res.Data))
	for _, m := range res.Data {
		fid := m.FindingID.String()
		title := findingdetails.SecretTitle(m.Title) // its kind is not known
		if f := known[m.FindingID]; f != nil {
			title = findingdetails.Title(f, m.Title, false)
		}
		rows = append(rows, mcpTaskFindingDTO{ID: fid, Title: title, Severity: m.Severity, Status: m.Status, PriorityClass: m.PriorityClass,
			Asset: m.AssetName, SLADeadline: m.SLADeadline, Verified: m.Verified, ConsoleURL: h.findingURL(ctx, tenantID, fid)})
	}
	data["findings"] = rows
	for k, v := range pageMeta(page, res.Total) {
		meta[k] = v
	}
	return untrustedResult(data, meta), nil
}

// How long an application waits before it asks again.
const (
	pollRequestSeconds      = 900
	pollConfirmationSeconds = 5
)

// What get_status answers about, and fields several answers share.
const (
	statusKindRequest      = "request"
	statusKindConfirmation = "confirmation"
	fieldExpiresAt         = "expires_at"
	fieldKind              = "kind"
	fieldLeftOut           = "left_out"
	fieldNotes             = "notes"
	fieldTaskID            = "task_id"
	fieldTasks             = "tasks"
)

type getStatusArgs struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (h *MCPHandler) toolGetStatus(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	id, err := uuidArg(raw, "id")
	if err != nil {
		return nil, err
	}
	var a getStatusArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	switch a.Kind {
	case statusKindRequest:
		return h.requestStatus(ctx, tenantID, id)
	case statusKindConfirmation:
		return h.confirmationStatus(ctx, id)
	}
	return nil, toolInputError{"kind must be request or confirmation"}
}

// requestStatus is a decision request of a finding the caller may read; any
// other one does not exist for them.
func (h *MCPHandler) requestStatus(ctx context.Context, tenantID, id string) (any, error) {
	if h.work.Approvals == nil {
		return nil, toolInputError{"requests are not available on this server"}
	}
	ap, f, err := h.work.Approvals.GetApprovalWithScope(ctx, tenantID, id, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	out := map[string]any{fieldKind: statusKindRequest, statusKindRequest: toFindingRequest(ap, actingUser(ctx)), aiCheckFindingID: ap.FindingID.String(),
		fieldFindingStatus: string(f.Status())}
	if u := h.findingURL(ctx, tenantID, ap.FindingID.String()); u != "" {
		out["console_url"] = u
	}
	if ap.Status == vulnerability.ApprovalStatusPending {
		out["poll_after_seconds"] = pollRequestSeconds
	}
	return out, nil
}

func (h *MCPHandler) confirmationStatus(ctx context.Context, id string) (any, error) {
	r, ok := h.confirmer.(mcpConfirmationStatus)
	p := middleware.GetMCPPrincipal(ctx)
	if !ok || p == nil {
		return nil, errMCPNotFound
	}
	c, err := r.ConfirmationStatus(ctx, p, id)
	if err != nil {
		return nil, err
	}
	status := string(c.Status)
	if c.Expired && c.Status != mcpoauth.ConfirmationUsed && c.Status != mcpoauth.ConfirmationDenied {
		status = "expired"
	}
	out := map[string]any{fieldKind: statusKindConfirmation, "id": c.ID, mcpAuditTool: c.Tool, argStatus: status, fieldExpiresAt: c.ExpiresAt}
	switch status {
	case string(mcpoauth.ConfirmationPending):
		out["poll_after_seconds"] = pollConfirmationSeconds
		out[answerNext] = "The user has not decided yet. Nothing has changed."
	case string(mcpoauth.ConfirmationApproved):
		out[answerNext] = "Call " + c.Tool + " again with the same arguments and confirmation_id. Nothing has changed yet."
	}
	return out, nil
}

// mcpTaskReader is what the tasks tools read; every method applies the caller's
// data scope.
type mcpTaskReader interface {
	ListTasks(ctx context.Context, in remediationapp.ListTasksInput, page pagination.Pagination) (pagination.Result[*remediationdom.Task], error)
	GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error)
	ListMembers(ctx context.Context, tenantID, taskID shared.ID, f remediationdom.MemberFilter, page pagination.Pagination) (pagination.Result[remediationdom.TaskMember], error)
}
