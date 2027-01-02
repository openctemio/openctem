package handler

// The parts of get_finding and the console link of a finding
// (docs/specs/mcp-connected-work.md, "Reading a finding").
//
// A part is read only after the finding itself was read as the caller, and
// again asks for the permission and module of its own REST route. The parts
// hold what the platform decided or recorded: states, times, ids and links.
// Text that people or scanners wrote about the finding is not among them:
// description, place, evidence, comments and history follow the rules of
// mcp_finding_seen.go. The answer names what it leaves out,
// with the reason, and links to the page.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// MCPWorkReaders are the services behind the parts of a finding and my_work.
// Every method is tenant-scoped; ListTasks and the queues also apply the
// caller's data scope. ListFindingApprovals, List and FindingLinks do not:
// they are called only for a finding the caller already read. Neither does
// ListByIDs: what it returns is opened as the caller before it is answered.
type MCPWorkReaders struct {
	Approvals mcpApprovalReader
	Retests   mcpRetestReader
	Tickets   mcpTicketReader
	Tasks     mcpTaskReader
	Inbox     mcpInboxReader
	Changes   mcpChangeReader
	// SLAClock tells a corrected deadline; left nil the block is left out.
	SLAClock FindingSLAClockReader
}

type mcpApprovalReader interface {
	ListFindingApprovals(ctx context.Context, tenantID, findingID string) ([]*vulnerability.Approval, error)
	GetApprovalWithScope(ctx context.Context, tenantID, approvalID, actingUserID string, isAdmin bool) (*vulnerability.Approval, *vulnerability.Finding, error)
	ListApprovalQueue(ctx context.Context, in finding.ApprovalQueueInput) (vulnerability.ApprovalPage, error)
}

type mcpRetestReader interface {
	List(ctx context.Context, tenantID, findingID shared.ID, limit int) ([]*retestdom.Retest, error)
	// ListByIDs returns the retests of the tenant among ids. It applies no
	// data scope: the caller opens each finding as the person.
	ListByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*retestdom.Retest, error)
}

type mcpTicketReader interface {
	FindingLinks(ctx context.Context, tenantID, findingID shared.ID) ([]*ticketlink.Link, error)
	TaskLinks(ctx context.Context, tenantID, taskID shared.ID) ([]*ticketlink.Link, error)
}

// SetWorkReaders enables the parts of get_finding and the queues of my_work.
// webBase is the public web origin (APP_URL) links point to. A reader left
// nil makes its part answer that it is not available.
func (h *MCPHandler) SetWorkReaders(r MCPWorkReaders, webBase string) {
	h.work = r
	h.webBase = strings.TrimRight(webBase, "/")
}

// The parts of get_finding.
const (
	findingPartPriority = "priority"
	findingPartMoves    = "moves"
	findingPartRequests = "requests"
	findingPartRetests  = "retests"
	findingPartTicket   = "ticket"
	findingPartTask     = "task"

	// maxFindingPartRows bounds each list; the answer says when it cut one.
	maxFindingPartRows = 20
)

// findingParts are the parts that can be asked for, in the order the
// description names them.
var findingParts = []string{ //nolint:gochecknoglobals // fixed list
	findingPartPriority, findingPartMoves, findingPartRequests, findingPartRetests, findingPartTicket, findingPartTask,
}

const (
	fieldDescription = "description"
	msgInvalidTenant = "invalid tenant"
)

const mcpGetFindingDescription = "Get one finding by its ID: title, severity, status, priority, deadline, closing reason, scanner, when it was last seen, CWE, " +
	"CVSS and a link to its page. " +
	"target is where it can be tested (target_protocol: the scheme or the protocol the scanner named, unknown when it named " +
	"none); with target_incomplete parts of the address are left out: it is not the address to test, ask the person for it; no target when it is in code, not one place on the network, or too long to send whole: ask the person, do not " +
	"guess. include adds " +
	"parts: priority (why it has its priority), moves (the status changes the user may make), requests (decisions asked " +
	"for and their state), retests, ticket, task (the remediation task). details_available says whether it can also add " +
	"description, location, evidence, comments and history (who is a number, not a name); left_out names what did not come and why. To judge if it is real, read evidence, comments, history and requests first. A secret's evidence hides the value on purpose. console_url opens the rest."

const mcpGetFindingSchema = `{"type":"object","properties":{` +
	`"finding_id":{"type":"string","format":"uuid","description":"finding UUID"},` +
	`"include":{"type":"array","maxItems":11,"items":{"type":"string","enum":["priority","moves","requests","retests","ticket","task","description","location","evidence","comments","history"]},"description":"parts to add, only those you need; none by default"}},` +
	`"required":["finding_id"]}`

type findingRequestDTO struct {
	ID              string `json:"id"`
	Status          string `json:"status"`
	RequestedStatus string `json:"requested_status"`
	ClosureReason   string `json:"closure_reason,omitempty"`
	// AIRead: what the AI application had read of the evidence when it asked.
	AIRead        string     `json:"ai_read,omitempty"`
	RequestedByMe bool       `json:"requested_by_me"`
	RequestedAt   time.Time  `json:"requested_at"`
	DecideBy      *time.Time `json:"decide_by,omitempty"`
	DecidedAt     *time.Time `json:"decided_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

func toFindingRequest(a *vulnerability.Approval, user string) findingRequestDTO {
	d := findingRequestDTO{ID: a.ID.String(), Status: string(a.Status), RequestedStatus: a.RequestedStatus,
		ClosureReason: string(a.ClosureReason), AIRead: string(a.AIRead), RequestedByMe: user != "" && a.RequestedBy.String() == user,
		RequestedAt: a.CreatedAt, DecideBy: a.DecideBy, DecidedAt: a.ApprovedAt, ExpiresAt: a.ExpiresAt}
	if d.DecidedAt == nil {
		d.DecidedAt = a.RejectedAt
	}
	if a.Status != vulnerability.ApprovalStatusPending {
		d.DecideBy = nil
	}
	return d
}

type findingRetestDTO struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	Outcome      string     `json:"outcome,omitempty"`
	ReasonCode   string     `json:"reason_code,omitempty"`
	ResultStatus string     `json:"result_status,omitempty"`
	RequestedAt  time.Time  `json:"requested_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

type findingTicketDTO struct {
	Key       string `json:"key"`
	URL       string `json:"url,omitempty"`
	Status    string `json:"status,omitempty"`
	Role      string `json:"role,omitempty"`
	SyncError bool   `json:"sync_error,omitempty"`
}

type mcpTaskDTO struct {
	ID            string     `json:"id"`
	Title         string     `json:"title"`
	State         string     `json:"state"`
	Deadline      *time.Time `json:"deadline,omitempty"`
	Findings      int        `json:"findings"`
	OpenFindings  int        `json:"open_findings"`
	FixApplied    int        `json:"fix_applied"`
	HiddenMembers int        `json:"hidden_findings,omitempty"`
	// Place is set for a connection that may read findings.
	Place      *TaskPlaceResponse `json:"place,omitempty"`
	ConsoleURL string             `json:"console_url,omitempty"`
}

// taskTitle is the name of t. The platform names an upgrade, a control or a
// written solution without looking at a secret; every other name can hold one: a
// person took it from the title of a finding, or it names the hash of one.
func taskTitle(t *remediationdom.Task) string {
	switch t.ActionKind {
	case remediationdom.KindUpgrade, remediationdom.KindControl, remediationdom.KindSol:
		return findingdetails.InText(t.Title, false)
	}
	return findingdetails.SecretTitle(t.Title)
}

func (h *MCPHandler) toTaskDTO(t *remediationdom.Task, tenantID string) mcpTaskDTO {
	return mcpTaskDTO{ID: t.ID.String(), Title: taskTitle(t), State: string(t.State), Deadline: t.Deadline,
		Findings: t.Counts.Total, OpenFindings: t.Counts.Open, FixApplied: t.Counts.FixApplied,
		HiddenMembers: t.HiddenMembers, ConsoleURL: h.consoleURL("/remediation/tasks/"+t.ID.String(), tenantID)}
}

// mcpPartList is one list of a part: the newest rows, how many there are, and
// whether some were left out.
type mcpPartList struct {
	Items     any   `json:"items"`
	Total     int64 `json:"total"`
	Truncated bool  `json:"truncated,omitempty"`
}

func partList[T any](rows []T) mcpPartList { return partListOf(rows, maxFindingPartRows) }

func partListOf[T any](rows []T, limit int) mcpPartList {
	total := int64(len(rows))
	cut := len(rows) > limit
	if cut {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []T{}
	}
	return mcpPartList{Items: rows, Total: total, Truncated: cut}
}

// consoleURL is the console link to path for the organization, or "" when the
// server does not know its web address.
func (h *MCPHandler) consoleURL(path, tenantID string) string {
	if h.webBase == "" {
		return ""
	}
	return weblink.Console(h.webBase, path, tenantID)
}

// findingURL is the page of a finding. The assistant gets none: its answers
// carry references the console turns into links.
func (h *MCPHandler) findingURL(ctx context.Context, tenantID, findingID string) string {
	if !middleware.IsDelegatedCredential(ctx) {
		return ""
	}
	return h.consoleURL("/findings/"+findingID, tenantID)
}

// mcpFindingFacts are the facts of one finding beside those of a list row.
// They are the platform's codes, times and figures and the scanner's name;
// what is not known is absent.
type mcpFindingFacts struct {
	ClosureReason string     `json:"closure_reason,omitempty"`
	ResolvedAt    *time.Time `json:"resolved_at,omitempty"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	Scanner       string     `json:"scanner,omitempty"`
	CWE           []string   `json:"cwe,omitempty"`
	CVSSScore     *float64   `json:"cvss_score,omitempty"`
	CVSSVector    string     `json:"cvss_vector,omitempty"`
	// SLACorrection: the deadline was put back after a fault of the platform.
	SLACorrection *FindingSLACorrectionResponse `json:"sla_correction,omitempty"`
}

func toFindingFacts(f *vulnerability.Finding) mcpFindingFacts {
	d := mcpFindingFacts{ClosureReason: string(f.ClosureReason()), ResolvedAt: f.ResolvedAt(), Scanner: f.LastSeenTool(),
		CWE: f.CWEIDs(), CVSSScore: f.CVSSScore(), CVSSVector: f.CVSSVector()}
	if at := f.LastSeenAt(); !at.IsZero() {
		d.LastSeenAt = &at
	}
	return d
}

type getFindingArgs struct {
	FindingID string     `json:"finding_id"`
	ID        string     `json:"id"`
	Include   stringList `json:"include"`
}

// parts returns the parts asked for here and the names that findingsAsSeen
// answers; any other name is refused.
func (a getFindingArgs) parts() (want map[string]bool, details []string, err error) {
	want = map[string]bool{}
	for _, name := range a.Include {
		name = strings.ToLower(strings.TrimSpace(name))
		switch {
		case containsString(findingParts, name):
			want[name] = true
		case detailPart(name):
			details = append(details, name)
		default:
			return nil, nil, toolInputError{"unknown part " + name + "; one of " + strings.Join(findingParts, ", ") + ", description, location, evidence, comments, history"}
		}
	}
	return want, details, nil
}

// mcpFindingDetail is what get_finding always sends, whatever parts were asked
// for.
type mcpFindingDetail struct {
	mcpFindingDTO
	mcpFindingTarget
	mcpFindingFacts
	// NotSeenNote and HeldNote say not_seen_since and held in words.
	NotSeenNote string `json:"not_seen_note,omitempty"`
	HeldNote    string `json:"held_note,omitempty"`
}

func (h *MCPHandler) toolGetFinding(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	arg, err := uuidArg(raw, "finding_id")
	if err != nil {
		return nil, err
	}
	id, err := shared.IDFromString(arg)
	if err != nil {
		return nil, errMCPNotFound
	}
	var a getFindingArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	want, details, err := a.parts()
	if err != nil {
		return nil, err
	}
	// No part is read before the finding itself, so a hidden finding answers as
	// a missing one whatever was asked for.
	all, _, err := h.seeFindings(ctx, tenantID, []shared.ID{id}, findingAsk{Parts: details})
	if err != nil {
		return nil, err
	}
	seen, ok := all[id]
	switch {
	case !ok:
		return nil, errMCPNotFound
	case seen.refused != nil:
		return nil, seen.refused
	case seen.wait > 0:
		return nil, mcpLimitedError{seen.wait}
	}
	if len(want) > 0 {
		parts := map[string]any{}
		for _, name := range findingParts {
			if !want[name] {
				continue
			}
			v, err := h.findingPart(ctx, tenantID, seen.finding, name)
			if err != nil {
				// The rest of the finding still comes; the failure is named.
				h.logger.Warn("mcp finding part failed", "part", name, "error", logger.SanitizeError(err))
				v = mcpSectionError{Error: mcpErrUnavailable, Message: "this part could not be read; it does not mean there is nothing"}
			}
			parts[name] = v
		}
		seen.Finding["parts"] = parts
	}
	meta := seen.meta()
	if err := h.addAICheck(ctx, tenantID, seen, len(details) > 0, meta); err != nil {
		return nil, err
	}
	return untrustedResult(seen.Finding, meta), nil
}

// addAICheck puts the current AI result of the finding into meta, as codes. Its
// words (why, and who wrote them) go into the finding's untrusted part, and
// only to a caller that would get the comment they are. counted: this call
// already counted the finding as read with details.
func (h *MCPHandler) addAICheck(ctx context.Context, tenantID string, seen findingSeen, counted bool, meta map[string]any) error {
	f := seen.finding
	checks, err := h.findings.FindingAIChecks(ctx, tenantID, []*vulnerability.Finding{f})
	if err != nil {
		return err
	}
	c, ok := checks[f.ID()]
	if !ok {
		return nil
	}
	meta["ai_check"] = toMCPAICheck(c)
	if seen.refusal != "" || c.CommentID.IsZero() {
		return nil
	}
	why, author, suspicious, err := h.details.CommentText(ctx, f, c.CommentID, connectionOf(ctx))
	if err != nil {
		h.logger.Warn("mcp: words of an AI result", "error", logger.SanitizeError(err))
		return nil
	}
	if why == "" || !counted && h.countDetails(ctx, f.ID()) > 0 {
		return nil
	}
	detailsNoteFrom(ctx).addText(f.ID(), "ai_check_why", "", suspicious)
	seen.Finding["ai_check"] = map[string]any{"why": why, "by": mcpWho(author.String(), actingUser(ctx))}
	return nil
}

var errPartNotAvailable = errors.New("not available on this server")

func (h *MCPHandler) findingPart(ctx context.Context, tenantID string, f *vulnerability.Finding, name string) (any, error) {
	tid := f.TenantID()
	switch name {
	case findingPartPriority:
		exp, err := h.priority.ExplainFinding(ctx, tid, f.ID())
		if err != nil {
			return nil, err
		}
		return priorityFor(ctx, platformPriority(*exp)), nil
	case findingPartMoves:
		moves, _, err := h.findingMoves(ctx, tenantID, f.ID().String())
		return moves, err
	case findingPartRequests:
		if h.work.Approvals == nil {
			return nil, errPartNotAvailable
		}
		list, err := h.work.Approvals.ListFindingApprovals(ctx, tenantID, f.ID().String())
		if err != nil {
			return nil, err
		}
		user := actingUser(ctx)
		rows := make([]findingRequestDTO, 0, len(list))
		for _, a := range list {
			rows = append(rows, toFindingRequest(a, user))
		}
		return partList(rows), nil
	case findingPartRetests:
		if h.work.Retests == nil {
			return nil, errPartNotAvailable
		}
		list, err := h.work.Retests.List(ctx, tid, f.ID(), maxFindingPartRows+1)
		if err != nil {
			return nil, err
		}
		rows := make([]findingRetestDTO, 0, len(list))
		for _, r := range list {
			rows = append(rows, findingRetestDTO{ID: r.ID.String(), Status: string(r.Status), Outcome: string(r.Outcome),
				ReasonCode: string(r.ReasonCode), ResultStatus: string(r.ResultStatus), RequestedAt: r.CreatedAt, CompletedAt: r.CompletedAt})
		}
		return partList(rows), nil
	case findingPartTicket:
		if h.work.Tickets == nil {
			return nil, errPartNotAvailable
		}
		list, err := h.work.Tickets.FindingLinks(ctx, tid, f.ID())
		if err != nil {
			return nil, err
		}
		return partList(ticketRows(list)), nil
	case findingPartTask:
		if v := h.tasksRefusal(ctx, tenantID); v != nil {
			return *v, nil
		}
		fid := f.ID()
		res, err := h.listTasks(ctx, tid, remediationapp.ListTasksInput{Filter: remediationdom.TaskFilter{FindingID: &fid}},
			pagination.Pagination{Page: 1, PerPage: maxFindingPartRows})
		if err != nil {
			return nil, err
		}
		rows := make([]mcpTaskDTO, 0, len(res.Data))
		for _, t := range res.Data {
			rows = append(rows, h.toTaskDTO(t, tenantID))
		}
		return mcpPartList{Items: rows, Total: res.Total, Truncated: res.Total > int64(len(rows))}, nil
	}
	return nil, fmt.Errorf("unknown part %q", name)
}

// tasksRefusal is what stands in for remediation tasks the caller may not
// read: the gates of GET /remediation/tasks. nil when they may.
func (h *MCPHandler) tasksRefusal(ctx context.Context, tenantID string) *mcpSectionError {
	if !h.moduleEnabled(ctx, tenantID, moduledom.ModuleRemediation, false) {
		return &mcpSectionError{Error: mcpErrModuleDisabled, Message: mcpModuleNotEnabled}
	}
	if !middleware.HasPermission(ctx, string(permission.RemediationRead)) {
		e := noAccessSection(ctx, "remediation tasks", permission.RemediationRead)
		return &e
	}
	return nil
}

func (h *MCPHandler) listTasks(ctx context.Context, tid shared.ID, in remediationapp.ListTasksInput, page pagination.Pagination) (pagination.Result[*remediationdom.Task], error) {
	if h.work.Tasks == nil {
		return pagination.Result[*remediationdom.Task]{}, errPartNotAvailable
	}
	in.TenantID = tid
	if u, err := shared.IDFromString(actingUser(ctx)); err == nil {
		in.CallerID = &u
	}
	return h.work.Tasks.ListTasks(ctx, in, page)
}

// platformPriority is the explanation without the words of whoever set the
// class by hand: source "manual" and when stay.
func platformPriority(e finding.PriorityExplanation) finding.PriorityExplanation {
	if e.Override != nil {
		e.Reason = ""
	}
	e.StoredReason = ""
	return e
}

func ticketRows(links []*ticketlink.Link) []findingTicketDTO {
	rows := make([]findingTicketDTO, 0, len(links))
	for _, l := range links {
		rows = append(rows, findingTicketDTO{Key: l.ExternalKey, URL: l.URL, Status: l.LastStatus, Role: l.Role, SyncError: l.SyncError != ""})
	}
	return rows
}
