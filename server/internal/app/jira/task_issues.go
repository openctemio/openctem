package jira

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// Task issues (research 157 P1-1, one issue per remediation task by default;
// docs/rfcs/RFC-098-remediation-tasks.md). A person creates the issue of a
// task; the platform then keeps the issue's status in step with the task's
// derived state and comments every move with the task's progress. Moves in
// the tracker come back through the inbound webhook as status changes of the
// task's open findings (Done is a fix claim for each of them), never as a
// task state written directly.

// TaskAccess loads a task the caller may change: every member in the
// caller's data scope (implemented by remediation.TaskService). The issue
// carries the task to the tracker, so creating it is a change of the task.
type TaskAccess interface {
	TaskForChange(ctx context.Context, tenantID, taskID shared.ID) (*remediation.Task, error)
	// GetTask returns the task when the caller sees at least one member.
	GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediation.Task, error)
}

// TaskReader loads a task and its open primary members as the platform (the
// background sync and the inbound webhook have no caller scope).
type TaskReader interface {
	GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediation.Task, error)
	// OpenMemberIDs lists the task's active primary members (at most limit).
	OpenMemberIDs(ctx context.Context, tenantID, taskID shared.ID, limit int) ([]shared.ID, error)
	// EgressMemberIDs lists every current member of the task (primary and
	// related, any status) for the outbound gate; an error when they cannot
	// all be listed (the gate then fails closed).
	EgressMemberIDs(ctx context.Context, tenantID, taskID shared.ID) ([]shared.ID, error)
}

// SetTaskSources wires the task access check and the platform task reader.
func (s *SyncService) SetTaskSources(access TaskAccess, reader TaskReader) {
	s.taskAccess, s.taskReader = access, reader
}

// SetWebBaseURL sets the console's base URL for links back to OpenCTEM.
func (s *SyncService) SetWebBaseURL(u string) { s.webBase = strings.TrimRight(u, "/") }

// SetDataFlows adds the data flow of a code finding to its ticket (optional).
func (s *SyncService) SetDataFlows(d *ticketing.DataFlows) { s.dataFlows = d }

// ErrTaskHasIssue: the task already has its issue (one issue per task).
var ErrTaskHasIssue = fmt.Errorf("%w: the task already has an issue", shared.ErrConflict)

// ErrTaskClosedForIssue: a canceled or archived task gets no new issue.
var ErrTaskClosedForIssue = fmt.Errorf("%w: a canceled or archived task gets no new issue", shared.ErrValidation)

// taskCreateLock bounds how long a create of a task's issue holds the
// per-task guard (two clicks create one issue).
const taskCreateLock = 30 * time.Second

// CreateTaskIssueInput asks for a task's issue.
type CreateTaskIssueInput struct {
	TenantID shared.ID
	TaskID   shared.ID
	// IntegrationID names the Jira integration to create the issue on; the
	// zero id means the tenant's default integration.
	IntegrationID shared.ID
	ProjectKey    string // "" = the integration's default project
	By            *shared.ID
}

// CreateTaskIssue creates the task's issue in the tracker and records the
// link. The project must be one configured for ticketing.
func (s *SyncService) CreateTaskIssue(ctx context.Context, in CreateTaskIssueInput) (*ticketlink.Link, error) {
	if s.links == nil || s.taskAccess == nil {
		return nil, fmt.Errorf("%w: task issues are not configured", shared.ErrValidation)
	}
	task, err := s.taskAccess.TaskForChange(ctx, in.TenantID, in.TaskID)
	if err != nil {
		return nil, err
	}
	if task.State == remediation.TaskStateCanceled || task.State == remediation.TaskStateArchived {
		return nil, ErrTaskClosedForIssue
	}
	members, err := s.taskEgressMembers(ctx, in.TenantID, in.TaskID)
	if err != nil {
		return nil, err
	}
	if err := s.egress.Check(ctx, in.TenantID, ticketing.RouteTask, members...); err != nil {
		return nil, err
	}
	existing, err := s.links.ListForTask(ctx, in.TenantID, in.TaskID)
	if err != nil {
		return nil, err
	}
	for _, l := range existing {
		if l.State == ticketlink.StateActive && l.Role == ticketlink.RoleOwn {
			return nil, ErrTaskHasIssue
		}
	}
	client, err := s.clientFor(ctx, in.TenantID, in.IntegrationID)
	if err != nil {
		return nil, err
	}
	ii, ok := client.(IssueIdentifier)
	if !ok {
		return nil, ErrLinksUnavailable
	}
	mapping, err := s.mappingFor(ctx, in.TenantID, ii.IntegrationID())
	if err != nil {
		return nil, err
	}
	project := strings.ToUpper(strings.TrimSpace(in.ProjectKey))
	if project == "" {
		project = strings.ToUpper(mapping.DefaultProjectKey)
	}
	if project == "" {
		return nil, fmt.Errorf("%w: choose a project (the integration has no default project)", shared.ErrValidation)
	}
	allowed, err := s.allowedProjectsOf(ctx, in.TenantID, ii.IntegrationID(), mapping)
	if err != nil {
		return nil, err
	}
	if !allowed[project] {
		return nil, ErrProjectNotConfigured
	}
	if s.refusalGuard != nil {
		first, err := s.refusalGuard.FirstDelivery(ctx, "jira-task-create:"+in.TenantID.String()+":"+in.TaskID.String(), taskCreateLock)
		if err != nil {
			return nil, fmt.Errorf("guard the task issue create: %w", err)
		}
		if !first {
			return nil, ErrTaskHasIssue
		}
	}

	// A previous attempt may have created the issue and lost the response
	// or failed to record the link: adopt that issue (in a configured
	// project) instead of creating a second one.
	marker := markerFor(client, MarkerKindTask, in.TaskID)
	res, err := s.findMarked(ctx, client, marker, project, func() (map[string]bool, error) { return allowed, nil })
	if err != nil {
		return nil, err
	}
	if res == nil {
		// The integration's task type (by id in its default project); the
		// published task profile of that type fills its fields.
		issueType := mapping.IssueTypeFor(IssueKindTask, project)
		var handled bool
		res, handled, err = s.createFromProfile(ctx, client, in.TenantID, ticketmap.ObjectTask, in.TaskID, project, issueType.Lookup(), "", marker)
		if err != nil {
			return nil, err
		}
		if !handled {
			text := ticketing.OutboundTaskText(task, members)
			res, err = client.CreateIssue(ctx, CreateIssueInput{
				ProjectKey:  project,
				Summary:     taskIssueSummary(text),
				Description: s.taskIssueDescription(task, text, s.zoneOf(ctx, in.TenantID)),
				IssueType:   issueType.Name,
				IssueTypeID: issueType.ID,
				Labels:      []string{"openctem", "openctem-task"},
				Marker:      marker,
			})
			s.noteCreate(ctx, in.TenantID, ii.IntegrationID(), IssueKindTask, issueType, err)
			if err != nil {
				return nil, fmt.Errorf("create the task's issue: %w", err)
			}
		}
	}
	l, err := ticketlink.New(in.TenantID, ii.IntegrationID(), ticketlink.ForTask(in.TaskID), res.Key, res.ID,
		ii.SiteURL(), ticketlink.BrowseURL(ii.SiteURL(), res.Key), ticketlink.RoleOwn, ticketlink.SourcePerson, in.By)
	if err == nil {
		// The issue starts where the task is: nothing to push until it moves.
		l.LastPushedState = string(task.State)
		err = s.links.Create(ctx, l)
	}
	if err != nil {
		s.logger.Error("create task issue: the issue exists but its link was not recorded",
			"task_id", in.TaskID.String(), "issue_key", res.Key, "error", err)
		return nil, fmt.Errorf("issue %s was created but could not be recorded on the task; create it again to record it (the same issue is reused): %w", res.Key, err)
	}
	return l, nil
}

// TaskVisible returns the task when the caller may see it (a member in
// their data scope); not found otherwise.
func (s *SyncService) TaskVisible(ctx context.Context, tenantID, taskID shared.ID) (*remediation.Task, error) {
	if s.taskAccess == nil {
		return nil, fmt.Errorf("%w: task issues are not configured", shared.ErrValidation)
	}
	return s.taskAccess.GetTask(ctx, tenantID, taskID)
}

// TaskLinks lists a task's links.
func (s *SyncService) TaskLinks(ctx context.Context, tenantID, taskID shared.ID) ([]*ticketlink.Link, error) {
	if s.links == nil {
		return []*ticketlink.Link{}, nil
	}
	return s.links.ListForTask(ctx, tenantID, taskID)
}

// taskStatusTargets is where the built-in map moves a task's issue (a
// workflow status name). A state without a target only comments.
var taskStatusTargets = map[remediation.TaskState]string{
	remediation.TaskStateInProgress:       "In Progress",
	remediation.TaskStateDone:             "Done",
	remediation.TaskStateClosedUnverified: "Done",
}

// TaskChanged pushes a task's state to its issue now (the hook a task change
// may call; the task ticket controller catches up otherwise). Best effort.
func (s *SyncService) TaskChanged(ctx context.Context, tenantID, taskID shared.ID) {
	if err := s.SyncTaskIssue(ctx, tenantID, taskID); err != nil {
		s.logger.Warn("task issue sync failed", "task_id", taskID.String(), "error", err)
	}
}

// SyncTaskIssue moves the task's issue to the status of the task's state and
// comments the move with the task's progress, once per state change. A
// workflow that offers no such move gets the comment alone. A transient
// tracker error is returned (retried by the next pass); the state is then
// not recorded as pushed.
func (s *SyncService) SyncTaskIssue(ctx context.Context, tenantID, taskID shared.ID) error {
	if s.links == nil || s.taskReader == nil {
		return nil
	}
	links, err := s.links.ListForTask(ctx, tenantID, taskID)
	if err != nil {
		return err
	}
	var link *ticketlink.Link
	for _, l := range links {
		if l.State == ticketlink.StateActive && l.Role == ticketlink.RoleOwn {
			link = l
			break
		}
	}
	if link == nil {
		return nil
	}
	task, err := s.taskReader.GetTask(ctx, tenantID, taskID)
	if err != nil {
		return err
	}
	if string(task.State) == link.LastPushedState {
		return nil
	}
	members, err := s.taskEgressMembers(ctx, tenantID, taskID)
	if err != nil {
		return err
	}
	if ok, err := s.egressAllowed(ctx, tenantID, ticketing.RouteStatusSync, members...); !ok {
		if err != nil {
			return err
		}
		return s.links.RecordSync(ctx, tenantID, link.ID, link.LastStatus, "not sent: refused by the outbound gate", time.Now().UTC())
	}
	// The issue lives on the link's own integration.
	client, err := s.clientFor(ctx, tenantID, link.IntegrationID)
	if err != nil {
		if errors.Is(err, ErrNoTicketingIntegration) {
			return s.links.RecordSync(ctx, tenantID, link.ID, link.LastStatus, "the issue's integration is not connected", time.Now().UTC())
		}
		return err
	}

	comment := taskMoveComment(task)
	status := link.LastStatus
	if handled, moved, err := s.syncTaskFromProfile(ctx, client, tenantID, task, link.ExternalKey, comment); handled {
		if err != nil {
			_ = s.links.RecordSync(ctx, tenantID, link.ID, link.LastStatus, linkSyncText(err), time.Now().UTC())
			if isPermanent(err) {
				// A mapping problem: retrying cannot help, and the state is
				// recorded so the next pass does not try again until it moves.
				return s.links.RecordPush(ctx, tenantID, link.ID, string(task.State), status, time.Now().UTC())
			}
			return err
		}
		if moved != "" {
			status = moved
		}
		s.logger.Info("task issue synced from the mapping profile", "task_id", taskID.String(), "issue_key", logger.SanitizeValue(link.ExternalKey), "state", task.State)
		return s.links.RecordPush(ctx, tenantID, link.ID, string(task.State), status, time.Now().UTC())
	}
	if target, ok := taskStatusTargets[task.State]; ok {
		answered := s.recordOwnMove(ctx, OwnMove{TenantID: tenantID, IntegrationID: link.IntegrationID, IssueKey: link.ExternalKey,
			To: ticketmap.WorkflowStatus{Name: target}, Comment: comment})
		terr := client.TransitionToStatus(ctx, link.ExternalKey, target, comment)
		answered(terr)
		switch {
		case terr == nil:
			status = target
		case errors.Is(terr, ErrNoMatchingTransition) || isPermanent(terr):
			// The workflow has no such move: the comment still tells the
			// people on the issue.
			if cerr := s.postComment(ctx, client, tenantID, link.IntegrationID, link.ExternalKey, comment); cerr != nil && !isPermanent(cerr) {
				return cerr
			}
		default:
			_ = s.links.RecordSync(ctx, tenantID, link.ID, link.LastStatus, linkSyncText(terr), time.Now().UTC())
			return terr
		}
	} else if cerr := s.postComment(ctx, client, tenantID, link.IntegrationID, link.ExternalKey, comment); cerr != nil && !isPermanent(cerr) {
		return cerr
	}
	s.logger.Info("task issue synced", "task_id", taskID.String(), "issue_key", logger.SanitizeValue(link.ExternalKey), "state", task.State)
	return s.links.RecordPush(ctx, tenantID, link.ID, string(task.State), status, time.Now().UTC())
}

// syncTaskFromProfile moves a task's issue along the published task profile
// of the issue's project and issue type. handled is false without such a
// profile (the built-in names then apply); moved is the status the issue
// was moved to ("" when the state does not move it).
func (s *SyncService) syncTaskFromProfile(ctx context.Context, c Client, tenantID shared.ID, task *remediation.Task, issueKey, comment string) (handled bool, moved string, err error) {
	pc, ok := s.profileClient(c)
	if !ok {
		return false, "", nil
	}
	ps, err := s.profileStatusTarget(ctx, pc, tenantID, ticketmap.ObjectTask, task.ID, issueKey)
	if err != nil {
		return true, "", fmt.Errorf("mapping profile status: %w", err)
	}
	if ps == nil {
		return false, "", nil
	}
	if ps.DryRun {
		s.logger.Info("ticket mapping dry run: would move the task's issue",
			"profile_id", ps.ProfileID.String(), "issue_key", logger.SanitizeValue(issueKey), "state", ps.State)
		return true, "", nil
	}
	if ps.Target == nil {
		// The state does not move the issue: the progress comment still
		// tells the people on it, as without a profile.
		if cerr := s.postComment(ctx, c, tenantID, pc.IntegrationID(), issueKey, comment); cerr != nil && !isPermanent(cerr) {
			return true, "", cerr
		}
		return true, "", nil
	}
	final := ""
	if ps.Target.Comment {
		final = comment
	}
	if err := s.runStatusPath(ctx, pc, OwnMove{TenantID: tenantID, IntegrationID: pc.IntegrationID(), IssueKey: issueKey}, *ps.Target, ps.Workflow, final); err != nil {
		if errors.Is(err, ErrNoPath) {
			s.logger.Warn("ticket mapping: the task's issue cannot reach the mapped status",
				"profile_id", ps.ProfileID.String(), "issue_key", logger.SanitizeValue(issueKey), "state", ps.State,
				"error", logger.SanitizeValue(err.Error()))
			return true, "", &pathError{err: err}
		}
		return true, "", err
	}
	name := ps.Target.StatusID
	if st, ok := ps.Workflow.Status(ps.Target.StatusID); ok && st.Name != "" {
		name = st.Name
	}
	return true, name, nil
}

func isPermanent(err error) bool {
	var p interface{ Permanent() bool }
	return errors.As(err, &p) && p.Permanent()
}

// zoneOf is the organization's time zone, UTC when unknown.
func (s *SyncService) zoneOf(ctx context.Context, tenantID shared.ID) *time.Location {
	if s.timezone != nil {
		if loc := s.timezone(ctx, tenantID); loc != nil {
			return loc
		}
	}
	return time.UTC
}

// taskIssueSummary is the issue summary: the task title, one line, capped.
func taskIssueSummary(text ticketing.TaskText) string {
	return safetext.SingleLine(safetext.RedactSecrets(text.Title), safetext.MaxTitleRunes)
}

// taskIssueDescription is the issue description: what the task fixes, how
// many findings, the deadline and a link back. It names no finding (the data
// level is a summary): the findings are in OpenCTEM, behind its data scope.
func (s *SyncService) taskIssueDescription(t *remediation.Task, text ticketing.TaskText, loc *time.Location) string {
	inline := func(v string) string {
		return safetext.JiraWikiInline(safetext.RedactSecrets(v), safetext.MaxInlineRunes)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*Remediation task:* %s\n", inline(text.Title))
	if text.Action != "" {
		fmt.Fprintf(&b, "*Fix:* %s\n", inline(text.Action))
	}
	fmt.Fprintf(&b, "*Findings:* %d\n", t.Counts.Total)
	if t.Deadline != nil {
		fmt.Fprintf(&b, "*Due:* %s\n", t.Deadline.In(loc).Format("2006-01-02"))
	}
	if desc := strings.TrimSpace(text.Description); desc != "" {
		b.WriteString("\n")
		b.WriteString(safetext.JiraWikiBlock(safetext.RedactSecrets(desc), safetext.MaxDescriptionRunes))
		b.WriteString("\n")
	}
	if s.webBase != "" {
		fmt.Fprintf(&b, "\nOpen the task in OpenCTEM: %s\n", weblink.Console(s.webBase, "/remediation/tasks/"+t.ID.String(), t.TenantID.String()))
	}
	b.WriteString("\nMoving this issue to Done claims the fix of the task's open findings; OpenCTEM verifies each of them (a retest, a covered scan or a reviewer).")
	return b.String()
}

// taskStateLabels name a task state in an issue comment.
var taskStateLabels = map[remediation.TaskState]string{
	remediation.TaskStateOpen:             "open",
	remediation.TaskStateInProgress:       "in progress",
	remediation.TaskStateVerifying:        "verifying (every open finding has a fix claim)",
	remediation.TaskStateDone:             "done (every finding closed, fixes verified)",
	remediation.TaskStateClosedUnverified: "closed without a verified fix",
	remediation.TaskStateOnHold:           "on hold",
	remediation.TaskStateCanceled:         "canceled",
	remediation.TaskStateArchived:         "archived",
}

// taskMoveComment is the comment posted with a task's move: the new state,
// the task's progress and, for a person's hold or cancel, nothing more (the
// note stays in OpenCTEM).
func taskMoveComment(t *remediation.Task) string {
	label := taskStateLabels[t.State]
	if label == "" {
		label = string(t.State)
	}
	c := t.Counts
	return fmt.Sprintf("OpenCTEM: the remediation task is now %s.\n\nProgress: %d of %d findings closed (%d verified fixed), %d fix claimed (verifying), %d in progress, %d open.",
		label, c.Closed, c.Total, c.Verified, c.FixApplied, c.InProgress, c.Open)
}

// linkedFindingsOf lists the findings an issue's status change applies to,
// within the delivery's integration only: the findings that name the issue's
// browse URL on the integration's site, the findings linked to the issue,
// and the open primary members of the tasks whose issue it is. Links are
// matched by the issue's id, and by its key only when the link has no id or
// the same id (a key on another integration, or a key now worn by another
// issue, matches nothing). A task issue's change that is the echo of our own
// push (the status we moved it to, within the echo window) applies to none
// of the task's members.
func (s *SyncService) linkedFindingsOf(ctx context.Context, in inboundRef, payload WebhookPayload, jiraStatus string) ([]shared.ID, error) {
	tenantID := in.tenantID
	key := strings.ToUpper(strings.TrimSpace(payload.Issue.Key))
	var ids []shared.ID
	if in.mapping.SiteURL != "" && ticketlink.ValidKey(key) {
		var err error
		if ids, err = s.linkedFindings(ctx, tenantID, ticketlink.BrowseURL(in.mapping.SiteURL, key)); err != nil {
			return nil, err
		}
	}
	if s.links == nil {
		return ids, nil
	}
	links, err := s.issueLinks(ctx, in, payload.Issue.ID, key)
	if err != nil {
		return nil, err
	}
	seen := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		seen[id] = true
	}
	add := func(id shared.ID) {
		if !seen[id] && len(ids) < maxInboundFindings {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	now := time.Now()
	for _, l := range links {
		switch {
		case l.FindingID != nil:
			add(*l.FindingID)
		case l.TaskID != nil && l.Role == ticketlink.RoleOwn && s.taskReader != nil:
			// With a change store our own moves never get here (isOwnMove).
			if s.changes == nil && isTaskEcho(l, jiraStatus, now) {
				s.logger.Debug("jira webhook: echo of our own task issue move; ignored", "issue_key", logger.SanitizeValue(payload.Issue.Key))
				continue
			}
			members, err := s.taskReader.OpenMemberIDs(ctx, tenantID, *l.TaskID, maxInboundFindings)
			if err != nil {
				return nil, fmt.Errorf("list the task's findings: %w", err)
			}
			for _, id := range members {
				add(id)
			}
		}
	}
	return ids, nil
}

// issueLinks lists the active links of one issue of the delivery's
// integration: by the issue's id, then by its key for links that carry no
// id or the same id.
func (s *SyncService) issueLinks(ctx context.Context, in inboundRef, issueID, key string) ([]*ticketlink.Link, error) {
	out := make([]*ticketlink.Link, 0, 4)
	seen := map[shared.ID]bool{}
	if issueID = strings.TrimSpace(issueID); issueID != "" {
		byID, err := s.links.FindByIssueID(ctx, in.tenantID, in.integrationID, issueID)
		if err != nil {
			return nil, fmt.Errorf("lookup the issue's links by id: %w", err)
		}
		for _, l := range byID {
			seen[l.ID] = true
			out = append(out, l)
		}
	}
	if !ticketlink.ValidKey(key) {
		return out, nil
	}
	byKey, err := s.links.FindByIssue(ctx, in.tenantID, in.integrationID, key)
	if err != nil {
		return nil, fmt.Errorf("lookup the issue's links by key: %w", err)
	}
	for _, l := range byKey {
		if seen[l.ID] || (l.ExternalID != "" && issueID != "" && l.ExternalID != issueID) {
			continue
		}
		seen[l.ID] = true
		out = append(out, l)
	}
	return out, nil
}

// isTaskEcho reports whether a task issue's change is the echo of the move
// the platform made: the status we last pushed, within the echo window.
func isTaskEcho(l *ticketlink.Link, jiraStatus string, now time.Time) bool {
	if l.LastStatus == "" || l.LastSyncedAt == nil || !strings.EqualFold(l.LastStatus, jiraStatus) {
		return false
	}
	return now.Sub(*l.LastSyncedAt) <= ticketmap.EchoWindow
}

// linkSyncText is the sync note stored on a ticket link and shown to the
// organization. A failure to reach the ticketing server is told in fixed
// words (httpsec.ClassifyOutbound): its text names the address the platform
// connected to. Other failures (a workflow or mapping problem) keep their
// own sentence.
func linkSyncText(err error) string {
	if httpsec.IsConnectionFailure(err) {
		return httpsec.ClassifyOutbound(err).Message
	}
	return safetext.SingleLine(err.Error(), 200)
}
