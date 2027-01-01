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
				"the user may see; hidden_findings counts the others. Paged." + mcpUntrustedHint,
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
			Description: "What became of something you asked for. kind=request: id is the approval_id of a proposed status. " +
				"kind=confirmation: id is a confirmation_id (used: it was carried out, see result). kind=retest: ids are the retest_id " +
				"of re-checks (running, fixed, still_there, could_not_check). Wait poll_after_seconds before asking again.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"kind":{"type":"string","enum":["request","confirmation","retest"]},` +
				`"id":{"type":"string","format":"uuid"},` +
				`"ids":{"type":"array","items":{"type":"string","format":"uuid"},"minItems":1,"maxItems":50}},"required":["kind"]}`),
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
	if err := h.placeTasks(ctx, tid, res.Data, rows); err != nil {
		return nil, err
	}
	return untrustedResult(map[string]any{fieldTasks: rows}, pageMeta(page, res.Total)), nil
}

// placeTasks adds where each task's work is when the connection may read
// findings; rows[i] is tasks[i].
func (h *MCPHandler) placeTasks(ctx context.Context, tenantID shared.ID, tasks []*remediationdom.Task, rows []mcpTaskDTO) error {
	if len(tasks) == 0 || !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
		return nil
	}
	ids := make([]shared.ID, len(tasks))
	for i, t := range tasks {
		ids[i] = t.ID
	}
	places, err := h.work.Tasks.Places(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for i := range rows {
		if p, ok := places[ids[i]]; ok {
			rows[i].Place = toTaskPlaceResp(p)
			// Whoever writes the scanned file controls the sample-key mark: it
			// is for people, never for an AI.
			rows[i].Place.SampleKey = false
		}
	}
	return nil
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
	one := []mcpTaskDTO{h.toTaskDTO(t, tenantID)}
	if err := h.placeTasks(ctx, tid, []*remediationdom.Task{t}, one); err != nil {
		return nil, err
	}
	data := map[string]any{findingPartTask: one[0]}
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
	statusKindRetest       = "retest"
	fieldExpiresAt         = "expires_at"
	fieldPollAfter         = "poll_after_seconds"
	fieldKind              = "kind"
	fieldLeftOut           = "left_out"
	fieldNotes             = "notes"
	fieldTaskID            = "task_id"
	fieldTasks             = "tasks"
)

type getStatusArgs struct {
	Kind string   `json:"kind"`
	ID   string   `json:"id"`
	IDs  []string `json:"ids"`
}

func (h *MCPHandler) toolGetStatus(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a getStatusArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Kind == statusKindRetest {
		if a.ID != "" {
			return nil, toolInputError{"kind retest takes ids, a list of retest_id, not id"}
		}
		return h.retestStatus(ctx, tenantID, a.IDs)
	}
	if len(a.IDs) > 0 {
		return nil, toolInputError{"ids is for kind retest; the other kinds take one id"}
	}
	id, err := uuidArg(raw, "id")
	if err != nil {
		return nil, err
	}
	switch a.Kind {
	case statusKindRequest:
		return h.requestStatus(ctx, tenantID, id)
	case statusKindConfirmation:
		return h.confirmationStatus(ctx, id)
	}
	return nil, toolInputError{"kind must be request, confirmation or retest"}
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
		out[fieldPollAfter] = pollRequestSeconds
	}
	return out, nil
}

func (h *MCPHandler) confirmationStatus(ctx context.Context, id string) (any, error) {
	p := middleware.GetMCPPrincipal(ctx)
	if h.confirmer == nil || p == nil {
		return nil, errMCPNotFound
	}
	c, err := h.confirmer.ConfirmationStatus(ctx, p, id)
	if err != nil {
		return nil, err
	}
	status := confirmationState(c)
	out := map[string]any{fieldKind: statusKindConfirmation, "id": c.ID.String(), mcpAuditTool: c.Tool, argStatus: status, fieldExpiresAt: c.ExpiresAt}
	if status == string(mcpoauth.ConfirmationUsed) {
		res, err := storedAnswer(c.Result, c.ID.String())
		if err != nil {
			return nil, err
		}
		var answer map[string]any
		if err := json.Unmarshal(res.Answer, &answer); err != nil {
			return nil, err
		}
		out["outcome"], out["result"] = res.Outcome, answer
		out[fieldState], out[fieldSay] = answer[fieldState], answer[fieldSay]
		return out, nil
	}
	confirmationAnswers[status].head(out, h.confirmer.ConfirmationPage(c.TenantID.String(), c.ID.String()))
	return out, nil
}

// mcpTaskReader is what the tasks tools read; every method applies the caller's
// data scope.
type mcpTaskReader interface {
	ListTasks(ctx context.Context, in remediationapp.ListTasksInput, page pagination.Pagination) (pagination.Result[*remediationdom.Task], error)
	GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error)
	Places(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID) (map[shared.ID]remediationdom.TaskPlace, error)
	ListMembers(ctx context.Context, tenantID, taskID shared.ID, f remediationdom.MemberFilter, page pagination.Pagination) (pagination.Result[remediationdom.TaskMember], error)
}
