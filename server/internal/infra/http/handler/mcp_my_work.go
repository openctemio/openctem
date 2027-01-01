package handler

// my_work: what waits for the person the application acts for, in one answer
// (docs/specs/mcp-connected-work.md, "What is waiting for me").
//
// The counts are the Inbox's (internal/app/inbox): each one is the total of
// the list its queue opens, for this caller. Every part asks for the
// permission and module of its own route; a part the caller may not read is
// named in not_included, so it never reads as empty.

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

type mcpInboxReader interface {
	Summary(ctx context.Context, c inboxapp.Caller) (*inboxapp.Summary, error)
}

const (
	// myWorkRows bounds each short list of my_work; the counts give the rest.
	myWorkRows = 5
	// myWorkRequestScan is how many of the person's newest requests are read
	// to find the pending ones and those decided since.
	myWorkRequestScan = 50
	// myWorkSinceDefault is how far back decided requests are shown when the
	// call names no time; myWorkSinceMax is the furthest a call may name.
	myWorkSinceDefault = 7 * 24 * time.Hour
	myWorkSinceMax     = 90 * 24 * time.Hour
)

const mcpMyWorkDescription = "What is waiting for the user, in one answer: counts (findings related to them, due within three days, decisions " +
	"to make, their own requests, accepted risks that end soon, remediation tasks, fixes ready to close, and checklists: the number of " +
	"checklists of open pentest campaigns with items assigned to them that have no result, where their campaign role lets them record one (lead or tester); a count only, without the campaigns or items), " +
	"the first findings by deadline, their " +
	"requests that are open or were decided since the given time, requests they may decide, their tasks, and their active " +
	"pentest campaigns with the next action, and changes: the findings related to them on which something happened since then, " +
	"oldest first (what names the kinds, where history may be read). With changes_more call again with changes_after. Each row has a link. Send the cursor of the last answer as since to see " +
	"what was decided in between. It covers findings, finding status requests, remediation tasks and pentest campaigns; compliance " +
	"assessments, other approvals and work kept outside OpenCTEM are not in it. not_included names parts this connection may not read. page and limit apply to campaigns." + mcpUntrustedHint

const mcpMyWorkSchema = `{"type":"object","properties":{` +
	`"since":{"type":"string","description":"RFC 3339 time, e.g. the cursor of the last answer: requests decided since then (default 7 days, at most 90)"},` +
	`"changes_after":{"type":"string","description":"changes_cursor of the last answer: changes after it, none missed or repeated"},` +
	mcpPagingSchema + `}}`

func myWorkTool(h *MCPHandler) mcpTool {
	return mcpTool{
		Name:        "my_work",
		Description: mcpMyWorkDescription,
		InputSchema: json.RawMessage(mcpMyWorkSchema),
		// Whoever may read findings or campaigns has work here; each part
		// checks its own permission and module.
		RequiredPerm: string(permission.FindingsRead),
		OrPerms:      []string{string(permission.PentestCampaignsRead)},
		call:         h.toolMyWork,
	}
}

type myWorkArgs struct {
	pageArgs
	Since        string `json:"since"`
	ChangesAfter string `json:"changes_after"`
}

func (a myWorkArgs) since(now time.Time) (time.Time, error) {
	if a.Since == "" {
		return now.Add(-myWorkSinceDefault), nil
	}
	t, err := time.Parse(time.RFC3339, a.Since)
	if err != nil {
		return t, toolInputError{"since must be an RFC 3339 time, e.g. 2026-01-31T08:00:00Z"}
	}
	if oldest := now.Add(-myWorkSinceMax); t.Before(oldest) {
		t = oldest
	}
	return t, nil
}

// sinceMoved says that since is later than the time the call named: it was
// further back than a call may ask.
func (a myWorkArgs) sinceMoved(since time.Time) bool {
	asked, err := time.Parse(time.RFC3339, a.Since)
	return err == nil && asked.Before(since)
}

type myRequestDTO struct {
	findingRequestDTO
	FindingID    string `json:"finding_id"`
	DisplayTitle string `json:"display_title"`
	Severity     string `json:"severity"`
	ConsoleURL   string `json:"console_url,omitempty"`
}

// argCursor is the time the next call sends as since.
const argCursor = "cursor"

// myWorkAnswer collects the parts of one answer.
type myWorkAnswer struct {
	meta, data  map[string]any
	notIncluded []string
	// theirs are the parts of notIncluded the person may read themselves.
	theirs []string
}

// leaveOut names parts that need perm and are not in the answer.
func (o *myWorkAnswer) leaveOut(ctx context.Context, perm string, names ...string) {
	o.notIncluded = append(o.notIncluded, names...)
	switch whatIsMissing(ctx, perm) {
	case missingOnConnection, missingByPolicy, missingPageOnly:
		o.theirs = append(o.theirs, names...)
	}
}

// note says what the parts that are not in the answer mean.
func (o *myWorkAnswer) note() {
	if len(o.notIncluded) == 0 {
		return
	}
	note := "This connection may not read these, or the organization has them off. It does not mean there is nothing."
	if len(o.theirs) > 0 {
		note += " The user has this right for " + strings.Join(o.theirs, ", ") + " and sees them in " + brand.Name() + "."
	}
	o.meta["not_included"], o.meta["not_included_note"] = o.notIncluded, note
}

func (h *MCPHandler) toolMyWork(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a myWorkArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	page, err := a.pagination()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	since, err := a.since(now)
	if err != nil {
		return nil, err
	}
	after, err := a.changesAfter(since, now)
	if err != nil {
		return nil, err
	}
	user, err := requireActingUser(ctx)
	if err != nil {
		return nil, err
	}
	out := &myWorkAnswer{meta: map[string]any{argCursor: now.Format(time.RFC3339)}, data: map[string]any{}}
	if a.sinceMoved(since) {
		out.meta[fieldSay] = "since moved to " + since.Format("2 January 2006") + ": " +
			strconv.Itoa(int(myWorkSinceMax/(24*time.Hour))) + " days is the most."
	}
	if err := h.workFindings(ctx, tenantID, user, since, out); err != nil {
		return nil, err
	}
	if err := h.workChanges(ctx, tenantID, user, after, now, out); err != nil {
		return nil, err
	}
	if err := h.workTasks(ctx, tenantID, out); err != nil {
		return nil, err
	}
	if err := h.workCampaigns(ctx, tenantID, user, page, out); err != nil {
		return nil, err
	}
	out.note()
	return untrustedResult(out.data, out.meta), nil
}

// workFindings adds the Inbox counts, the first findings by deadline and the
// person's requests.
func (h *MCPHandler) workFindings(ctx context.Context, tenantID, user string, since time.Time, out *myWorkAnswer) error {
	if !middleware.HasPermission(ctx, string(permission.FindingsRead)) {
		out.leaveOut(ctx, string(permission.FindingsRead), "findings", "requests")
		return nil
	}
	if err := h.workWaiting(ctx, tenantID, user, out); err != nil {
		return err
	}
	list, err := h.listFindings(ctx, tenantID, findingListArgs{Assignee: "me", State: vulnerability.FindingLensOpen, Sort: "sla_deadline", Limit: myWorkRows})
	if err != nil {
		return err
	}
	if d, ok := list["untrusted_data"].(map[string]any); ok {
		out.data["findings"] = d["findings"]
	}
	out.meta["findings_total"] = list["total"]
	if note, ok := list["scope_notice"]; ok {
		out.meta["scope_notice"] = note
	}
	return h.workRequests(ctx, tenantID, user, since, out)
}

// workWaiting adds the Inbox counts. Counts that did not come in time are
// named, so the answer does not read as nothing waiting.
func (h *MCPHandler) workWaiting(ctx context.Context, tenantID, user string, out *myWorkAnswer) error {
	if h.work.Inbox == nil {
		return nil
	}
	sum, err := h.work.Inbox.Summary(ctx, inboxapp.Caller{TenantID: tenantID, UserID: user, IsAdmin: callerIsAdmin(ctx),
		APIKey: middleware.ReadsOnOwnScope(ctx), Has: func(p string) bool {
			return p == string(permission.FindingsApprove) && seesRequestsToDecide(ctx) || middleware.HasPermission(ctx, p)
		}})
	if err != nil {
		return err
	}
	q := sum.Queues
	out.meta["waiting"] = InboxQueuesResponse{Assigned: q.Assigned, Team: q.Team, DueSoon: q.DueSoon, Review: q.Review,
		Requested: q.Requested, Expiring: q.Expiring, Tasks: q.Tasks, ReadyToClose: q.ReadyToClose, ToReview: q.ToReview,
		Checklists: q.Checklists}
	if sum.Total != nil {
		out.meta["waiting_total"] = *sum.Total
	}
	if len(sum.NotCounted) > 0 {
		out.meta["waiting_not_counted"] = strings.Join(sum.NotCounted, ", ") +
			": not counted in time. It does not mean there is nothing; the findings listed are current."
	}
	if u := h.consoleURL("/my-work", tenantID); u != "" {
		out.meta["console_url"] = u
	}
	return nil
}

// seesRequestsToDecide: the requests waiting for the person are theirs to read
// through a connection too, as on the page. Deciding them stays on the page,
// so the connection itself never holds findings:approve.
func seesRequestsToDecide(ctx context.Context) bool {
	return middleware.HasPermission(ctx, string(permission.FindingsApprove)) || personMayApprove(ctx)
}

func (h *MCPHandler) workRequests(ctx context.Context, tenantID, user string, since time.Time, out *myWorkAnswer) error {
	if h.work.Approvals == nil {
		return nil
	}
	canApprove := seesRequestsToDecide(ctx)
	queue := func(q vulnerability.ApprovalQueue, status string, n int) ([]*vulnerability.Approval, error) {
		p, err := h.work.Approvals.ListApprovalQueue(ctx, finding.ApprovalQueueInput{TenantID: tenantID, CallerID: user,
			Queue: string(q), Status: status, Page: 1, PerPage: n, CanApprove: canApprove})
		return p.Data, err
	}
	mine, err := queue(vulnerability.ApprovalQueueRequested, "", myWorkRequestScan)
	if err != nil {
		return err
	}
	var open, decided []*vulnerability.Approval
	for _, ap := range mine {
		switch at := decidedAt(ap); {
		case ap.Status == vulnerability.ApprovalStatusPending:
			open = append(open, ap)
		case at != nil && !at.Before(since):
			decided = append(decided, ap)
		}
	}
	lists := map[string][]*vulnerability.Approval{"requests_open": open, "requests_decided": decided}
	if canApprove {
		if lists["to_decide"], err = queue(vulnerability.ApprovalQueueReview, string(vulnerability.ApprovalStatusPending), myWorkRows); err != nil {
			return err
		}
		out.meta["to_decide_note"] = "The user decides these in " + brand.Name() + ", at each row's console_url. No AI application can approve or reject."
	}
	for name, list := range lists {
		rows, err := h.requestRows(ctx, tenantID, user, list)
		if err != nil {
			return err
		}
		out.data[name] = rows
	}
	return nil
}

func decidedAt(a *vulnerability.Approval) *time.Time {
	if a.ApprovedAt != nil {
		return a.ApprovedAt
	}
	return a.RejectedAt
}

// requestRows are the first requests with the finding each is about, read as
// the caller. One whose finding they may not read, or that is kept away from
// AI applications, is left out.
func (h *MCPHandler) requestRows(ctx context.Context, tenantID, user string, list []*vulnerability.Approval) ([]myRequestDTO, error) {
	rows := make([]myRequestDTO, 0, min(len(list), myWorkRows))
	names := map[string]string{}
	for _, ap := range list {
		if len(rows) == myWorkRows {
			break
		}
		id := ap.FindingID.String()
		f, err := h.findings.GetFindingWithScope(ctx, tenantID, id, user, callerIsAdmin(ctx))
		if err == nil {
			err = h.checkFindingAI(ctx, tenantID, f)
		}
		if err != nil {
			if classifyMCPError(err).Code == mcpErrNotFound {
				continue
			}
			return nil, err
		}
		rows = append(rows, myRequestDTO{findingRequestDTO: toFindingRequest(ap, user), FindingID: id,
			DisplayTitle: shownDisplayTitle(f, h.findingAssetName(ctx, tenantID, f, names), h.wholeAddresses(ctx, f)),
			Severity:     string(f.Severity()), ConsoleURL: h.findingURL(ctx, tenantID, id)})
	}
	return rows, nil
}

func (h *MCPHandler) workTasks(ctx context.Context, tenantID string, out *myWorkAnswer) error {
	if h.tasksRefusal(ctx, tenantID) != nil {
		out.leaveOut(ctx, string(permission.RemediationRead), "tasks")
		return nil
	}
	if h.work.Tasks == nil {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return toolInputError{msgInvalidTenant}
	}
	res, err := h.listTasks(ctx, tid, remediationapp.ListTasksInput{Mine: true,
		Filter: remediationdom.TaskFilter{States: remediationdom.OpenTaskStates()}}, pagination.Pagination{Page: 1, PerPage: myWorkRows})
	if err != nil {
		return err
	}
	rows := make([]mcpTaskDTO, 0, len(res.Data))
	for _, t := range res.Data {
		rows = append(rows, h.toTaskDTO(t, tenantID))
	}
	out.data["tasks"] = rows
	out.meta["tasks_total"] = res.Total
	return nil
}

// workCampaigns adds the active campaigns where the person has something to
// do. total, page and has_more are theirs.
func (h *MCPHandler) workCampaigns(ctx context.Context, tenantID, user string, page pagination.Pagination, out *myWorkAnswer) error {
	if h.pentest == nil || !middleware.HasPermission(ctx, string(permission.PentestCampaignsRead)) ||
		!h.moduleEnabled(ctx, tenantID, moduledom.ModulePentest, false) {
		out.leaveOut(ctx, string(permission.PentestCampaignsRead), "campaigns")
		return nil
	}
	items, meta, err := h.campaignsWithWork(ctx, tenantID, user, page)
	if err != nil {
		return err
	}
	out.data["campaigns"] = items
	for k, v := range meta {
		out.meta[k] = v
	}
	return nil
}
