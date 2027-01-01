package remediation

// Remediation tasks: docs/rfcs/RFC-098-remediation-tasks.md.
//
// A person creates a task (by hand, or later by accepting a suggestion),
// names its owner and may tighten its deadline. Everything else is derived
// from the member findings: the state, the deadline (the earliest open
// member's SLA deadline), the counters and the risk left.
//
// Authorization: the route gates (findings:remediation:read / :write) decide
// who may read and change tasks at all; this service adds the data scope. A
// restricted reader sees a task only through its in-scope members (counters
// over those only) and may change a task only when every member is in their
// scope. Every finding a caller names must be in their scope.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// TaskAuditLogger writes audit events (*auditapp.AuditService).
type TaskAuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// TaskAssigneeChecker validates a task owner (postgres.AccessControlRepository).
type TaskAssigneeChecker interface {
	IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	IsGroupInTenant(ctx context.Context, tenantID, groupID shared.ID) (bool, error)
}

// TaskService manages remediation tasks.
type TaskService struct {
	repo        remediationdom.TaskRepository
	dataScope   *datascope.Enforcer
	assignees   TaskAssigneeChecker
	ownerAccess remediationdom.OwnerAccessRepository
	audit       TaskAuditLogger
	claimer     TaskFixClaimer
	guard       TaskBulkGuard
	moves       TaskMoveNotifier
	exceptions  TaskExceptionRequester
	campaigns   TaskCampaignGate
	logger      *logger.Logger

	// Tasks from a query (query_tasks.go).
	queries       QueryTaskRepository
	matcher       QueryMatcher
	owners        QueryOwnerDirectory
	queryNotifier QueryTaskNotifier
	notifier      QueryTaskNotifier // owner notices (SetNotifier)
	workMail      WorkMailer
	modules       ModuleGuard
}

// TaskCampaignGate decides whether the caller may move a task out of one
// campaign and into another (nil = no campaign): both must be campaigns the
// caller may change, and the target must take tasks. The campaign service
// implements it.
type TaskCampaignGate interface {
	CheckTaskCampaignChange(ctx context.Context, tenantID shared.ID, from, to *shared.ID) error
}

// SetCampaignGate wires the campaign side of a task's campaign change.
func (s *TaskService) SetCampaignGate(g TaskCampaignGate) { s.campaigns = g }

// NewTaskService creates the service. Without SetAssigneeChecker naming an
// owner is refused (fail closed).
func NewTaskService(repo remediationdom.TaskRepository, log *logger.Logger) *TaskService {
	return &TaskService{repo: repo, logger: log}
}

// SetDataScope wires the data-scope enforcer (nil = unrestricted, tests).
func (s *TaskService) SetDataScope(e *datascope.Enforcer) { s.dataScope = e }

// SetAssigneeChecker wires the owner checks.
func (s *TaskService) SetAssigneeChecker(c TaskAssigneeChecker) { s.assignees = c }

// SetAuditLogger wires the audit log.
func (s *TaskService) SetAuditLogger(a TaskAuditLogger) { s.audit = a }

// Errors answered to callers.
var (
	// ErrInvalidTaskAssignee is the one answer for an owner who is not an
	// active member, so the endpoint is no oracle for user ids elsewhere.
	ErrInvalidTaskAssignee = fmt.Errorf("%w: the assignee must be an active member of this organization", shared.ErrValidation)
	// ErrInvalidTaskGroup is the one answer for a group of another
	// organization or none.
	ErrInvalidTaskGroup = fmt.Errorf("%w: the group must be a group of this organization", shared.ErrValidation)
	// ErrTaskFindingNotFound is the one answer for a finding of another
	// organization, of none, or outside the caller's data scope.
	ErrTaskFindingNotFound = fmt.Errorf("%w: one or more findings were not found", shared.ErrNotFound)
	// ErrTaskFindingPentest: a pentest finding is fixed through its pentest
	// campaign, so it never becomes the primary member of a task.
	ErrTaskFindingPentest = fmt.Errorf("%w: pentest findings are fixed through their pentest campaign and cannot join a remediation task", shared.ErrValidation)
	// ErrTaskFindingClosed: a closed finding never joins a task.
	ErrTaskFindingClosed = fmt.Errorf("%w: closed findings cannot join a remediation task", shared.ErrValidation)
	// ErrTaskNoFindings: a task needs at least one finding.
	ErrTaskNoFindings = fmt.Errorf("%w: a remediation task needs at least one finding", shared.ErrValidation)
	// ErrTaskTooManyFindings bounds one request.
	ErrTaskTooManyFindings = fmt.Errorf("%w: at most %d findings per request", shared.ErrValidation, remediationdom.MaxMembersPerRequest)
	// ErrTaskCampaignNotFound: the campaign is not one of this organization.
	ErrTaskCampaignNotFound = fmt.Errorf("%w: the campaign was not found", shared.ErrValidation)
	// ErrTaskVersionRequired: every change names the version it was based on.
	ErrTaskVersionRequired = fmt.Errorf("%w: version is required", shared.ErrValidation)
)

// CreateTaskInput creates a task by hand.
type CreateTaskInput struct {
	TenantID        shared.ID
	ActorID         *shared.ID
	Title           string
	Description     string
	ActionID        *shared.ID // an existing action; nil = a new manual action for this task
	FindingIDs      []shared.ID
	RelatedIDs      []shared.ID
	AssigneeUserID  *shared.ID
	AssigneeGroupID *shared.ID
	CampaignID      *shared.ID
	Deadline        *time.Time
	// Conflicts resolves findings of another active task.
	Conflicts remediationdom.ConflictResolution
	// CanExtendOwnerAccess: the caller holds findings:assign. ConfirmOwnerAccess:
	// the caller accepted that an owner without access sees the task's findings.
	CanExtendOwnerAccess bool
	ConfirmOwnerAccess   bool
}

// CreateTask creates a task with its findings as primary members.
func (s *TaskService) CreateTask(ctx context.Context, in CreateTaskInput, actx auditapp.AuditContext) (*remediationdom.Task, error) {
	title, err := remediationdom.NormalizeTaskTitle(in.Title)
	if err != nil {
		return nil, err
	}
	desc, err := normalizeDescription(in.Description)
	if err != nil {
		return nil, err
	}
	members, related := dedupeIDs(in.FindingIDs), dedupeIDs(in.RelatedIDs)
	related = withoutIDs(related, members)
	if len(members) == 0 {
		return nil, ErrTaskNoFindings
	}
	if len(members) > remediationdom.MaxMembersPerRequest || len(related) > remediationdom.MaxMembersPerRequest {
		return nil, ErrTaskTooManyFindings
	}
	if err := s.checkFindings(ctx, in.TenantID, append(append([]shared.ID{}, members...), related...), members); err != nil {
		return nil, err
	}
	if err := s.checkOwner(ctx, in.TenantID, in.AssigneeUserID, in.AssigneeGroupID); err != nil {
		return nil, err
	}
	ownerGap, err := s.checkOwnerAccess(ctx, in.TenantID, ownerAccessCheck{
		user: in.AssigneeUserID, group: in.AssigneeGroupID, canExtend: in.CanExtendOwnerAccess, confirmed: in.ConfirmOwnerAccess,
		refs: func() ([]remediationdom.OwnerFindingRef, error) {
			return s.ownerAccess.OpenFindingRefs(ctx, in.TenantID, members)
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.checkCampaignChange(ctx, in.TenantID, nil, in.CampaignID); err != nil {
		return nil, err
	}

	taskID := shared.NewID()
	rec := &remediationdom.NewTaskRecord{
		Task: remediationdom.Task{
			ID: taskID, TenantID: in.TenantID, CampaignID: in.CampaignID, Title: title, Description: desc,
			AssigneeUserID: in.AssigneeUserID, AssigneeGroupID: in.AssigneeGroupID, ManualDeadline: in.Deadline,
			CreatedBy: in.ActorID,
		},
		Members: members, Related: related, Source: remediationdom.JoinSourceManual, ActorID: in.ActorID,
		EventData: map[string]any{"title": title},
	}
	if in.ActionID != nil {
		action, aerr := s.repo.GetAction(ctx, in.TenantID, *in.ActionID)
		if aerr != nil {
			return nil, fmt.Errorf("%w: the remediation action was not found", shared.ErrValidation)
		}
		rec.Action = *action
	} else {
		rec.Action = remediationdom.Action{
			TenantID: in.TenantID, Key: remediationdom.ManualActionKey(taskID), Kind: remediationdom.ActionKindManual,
			Title: title, Origin: remediationdom.ActionOriginManual, CreatedBy: in.ActorID,
		}
	}
	if rec.Conflicts, err = s.prepareConflicts(ctx, in.TenantID, members, in.Conflicts, true, nil); err != nil {
		return nil, err
	}
	if err := s.repo.CreateTask(ctx, rec); err != nil {
		return nil, s.describeConflicts(ctx, in.TenantID, err, true)
	}
	task, err := s.repo.GetTask(ctx, in.TenantID, taskID)
	if err != nil {
		return nil, err
	}
	s.recordClaimMoves(ctx, actx, in.TenantID, rec.Claimed, in.ActorID)
	members = rec.Members
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionRemediationTaskCreated, auditdom.ResourceTypeRemediationTask, taskID.String()).
		WithResourceName(title).
		WithMessage(fmt.Sprintf("Remediation task %q created with %d finding(s)", title, len(members))).
		WithMetadata("findings", len(members)).WithMetadata("related", len(related)).
		WithMetadata("action_id", task.ActionID.String()).
		WithMetadata("skipped", len(rec.Claimed.Skipped)))
	s.auditOwnerAccess(ctx, actx, taskID, title, ownerGap, in.AssigneeUserID, in.AssigneeGroupID)
	s.notifyNewOwner(ctx, task, in.AssigneeUserID, in.AssigneeGroupID, in.ActorID)
	return task, nil
}

// checkFindings refuses findings of another tenant or outside the caller's
// scope or campaigns (one not-found answer for all), and closed findings as primary
// members.
func (s *TaskService) checkFindings(ctx context.Context, tenantID shared.ID, all, primary []shared.ID) error {
	statuses, err := s.repo.FindingStatuses(ctx, tenantID, all)
	if err != nil {
		return err
	}
	if len(statuses) != len(all) {
		return ErrTaskFindingNotFound
	}
	scope, err := s.resolveScope(ctx, tenantID)
	if err != nil {
		return err
	}
	if scope != nil {
		in, ferr := s.dataScope.FilterFindings(ctx, scope, all)
		if ferr != nil {
			return ferr
		}
		for _, id := range all {
			if !in(id) {
				return ErrTaskFindingNotFound
			}
		}
	}
	pentest, err := s.repo.PentestFindingIDs(ctx, tenantID, all)
	if err != nil {
		return err
	}
	if err := s.checkCampaigns(ctx, tenantID, pentest); err != nil {
		return err
	}
	for _, id := range primary {
		if vulnerability.FindingStatus(statuses[id]).IsClosed() {
			return ErrTaskFindingClosed
		}
	}
	for _, id := range primary {
		if slices.Contains(pentest, id) {
			return ErrTaskFindingPentest
		}
	}
	return nil
}

// checkCampaigns refuses pentest findings of a campaign the caller is not in,
// as findings that do not exist. Work of the system itself is not narrowed.
func (s *TaskService) checkCampaigns(ctx context.Context, tenantID shared.ID, pentest []shared.ID) error {
	if len(pentest) == 0 || !s.dataScope.HasActor(ctx) {
		return nil
	}
	opens, err := s.dataScope.FilterFindingCampaigns(ctx, tenantID, pentest)
	if err != nil {
		return err
	}
	for _, id := range pentest {
		if !opens(id) {
			return ErrTaskFindingNotFound
		}
	}
	return nil
}

func (s *TaskService) resolveScope(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error) {
	if s.dataScope == nil {
		return nil, nil
	}
	scope, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	return scope, nil
}

func (s *TaskService) checkOwner(ctx context.Context, tenantID shared.ID, user, group *shared.ID) error {
	if user != nil {
		if s.assignees == nil {
			return ErrInvalidTaskAssignee
		}
		ok, err := s.assignees.IsActiveTenantMember(ctx, tenantID, *user)
		if err != nil {
			return fmt.Errorf("check task assignee: %w", err)
		}
		if !ok {
			return ErrInvalidTaskAssignee
		}
	}
	if group != nil {
		if s.assignees == nil {
			return ErrInvalidTaskGroup
		}
		ok, err := s.assignees.IsGroupInTenant(ctx, tenantID, *group)
		if err != nil {
			return fmt.Errorf("check task group: %w", err)
		}
		if !ok {
			return ErrInvalidTaskGroup
		}
	}
	return nil
}

// checkCampaign checks the campaign a new task joins: through the campaign
// gate when wired (a draft or active campaign the caller may change), so
// every create path (create, accept, from a query) gets the same check;
// else that it is a campaign of the tenant.
func (s *TaskService) checkCampaign(ctx context.Context, tenantID shared.ID, campaignID *shared.ID) error {
	if campaignID == nil {
		return nil
	}
	if s.campaigns != nil {
		return s.campaigns.CheckTaskCampaignChange(ctx, tenantID, nil, campaignID)
	}
	ok, err := s.repo.CampaignInTenant(ctx, tenantID, *campaignID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrTaskCampaignNotFound
	}
	return nil
}

// checkCampaignChange checks a task's move between campaigns: through the
// campaign gate when wired (the caller must be able to change both campaigns),
// else that the target is a campaign of the tenant.
func (s *TaskService) checkCampaignChange(ctx context.Context, tenantID shared.ID, from, to *shared.ID) error {
	if s.campaigns != nil {
		return s.campaigns.CheckTaskCampaignChange(ctx, tenantID, from, to)
	}
	return s.checkCampaign(ctx, tenantID, to)
}

// GetTask returns a task as the caller may see it: a restricted caller sees
// it only when at least one member is in their scope (for a canceled task: a
// finding it held when it was canceled), with the counters over those
// members.
func (s *TaskService) GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error) {
	t, err := s.repo.GetTask(ctx, tenantID, taskID)
	if err != nil {
		return nil, err
	}
	scope, err := s.resolveScope(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ctx, narrowed := s.viewerCtx(ctx)
	if scope == nil && !narrowed {
		return t, nil
	}
	if err := s.applyScope(ctx, tenantID, []*remediationdom.Task{t}, scope); err != nil {
		return nil, err
	}
	if !t.Counts.Seen() {
		return nil, remediationdom.ErrTaskNotFound
	}
	return t, nil
}

// viewerCtx records the person reading, so the repository applies the
// findings list's pentest member rule on top of the asset scope (a pentest
// finding only for the members of its campaign, no draft one for the client
// role). narrowed reports whether that can hide anything: it cannot for an
// administrator, and it does not apply to a call that is not on behalf of a
// user (the background reconcile). Use the returned context for reads only:
// the stored counters are always over every member.
func (s *TaskService) viewerCtx(ctx context.Context) (context.Context, bool) {
	if s.dataScope == nil {
		return ctx, false
	}
	if c := s.dataScope.CallerOf(ctx); c.UserID == "" && !c.APIKey {
		return ctx, false
	}
	vctx := s.dataScope.WithFindingViewer(ctx)
	v, _ := shared.FindingViewerOf(vctx)
	return vctx, !v.Admin
}

// applyScope replaces the counters of each task, in memory, with the ones
// over the members the caller may see (asset scope and pentest rule), and
// sets HiddenMembers.
func (s *TaskService) applyScope(ctx context.Context, tenantID shared.ID, tasks []*remediationdom.Task, scope *shared.DataScope) error {
	if len(tasks) == 0 {
		return nil
	}
	ids := make([]shared.ID, len(tasks))
	for i, t := range tasks {
		ids[i] = t.ID
	}
	counts, err := s.repo.ScopedCounts(ctx, tenantID, ids, scope)
	if err != nil {
		return err
	}
	for _, t := range tasks {
		visible := counts[t.ID]
		hidden := t.Counts.Total - visible.Total
		if hidden < 0 {
			hidden = 0
		}
		t.HiddenMembers = hidden
		t.HiddenRelated = max(t.Counts.Related-visible.Related, 0)
		t.Counts = visible
		if hidden > 0 {
			// The deadline and risk of hidden members are not the caller's
			// to see: show the ones over the visible members.
			dl, src := remediationdom.EffectiveDeadline(visible.MemberDeadline, t.ManualDeadline, nil)
			if t.DeadlineSource != nil && *t.DeadlineSource == remediationdom.DeadlineSourceCampaign {
				dl, src = t.Deadline, t.DeadlineSource
			}
			t.Deadline, t.DeadlineSource = dl, src
		}
	}
	return nil
}

// Places says where the work of each of these tasks is, over the findings the
// caller may see. The caller of Places must hold findings:read.
func (s *TaskService) Places(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID) (map[shared.ID]remediationdom.TaskPlace, error) {
	scope, err := s.resolveScope(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ctx, _ = s.viewerCtx(ctx)
	// A delegated connection that does not follow its person reads only what is
	// given to the person directly: holding a task opens no place for it.
	held := true
	if s.dataScope != nil {
		c := s.dataScope.CallerOf(ctx)
		held = !c.APIKey || c.FollowsPerson
	}
	places, err := s.repo.TaskPlaces(ctx, tenantID, taskIDs, scope, held)
	if err != nil {
		return nil, err
	}
	for id, p := range places {
		p.AssetName, p.FilePath = findingdetails.RowName(p.AssetName), findingdetails.RowPlace(p.FilePath)
		places[id] = p
	}
	return places, nil
}

// ListTasksInput lists tasks.
type ListTasksInput struct {
	TenantID shared.ID
	CallerID *shared.ID
	Filter   remediationdom.TaskFilter
	// Mine lists the caller's tasks: assigned to them or to one of their
	// groups.
	Mine bool
}

// ListTasks lists the tasks the caller may see.
func (s *TaskService) ListTasks(ctx context.Context, in ListTasksInput, page pagination.Pagination) (pagination.Result[*remediationdom.Task], error) {
	f := in.Filter
	if in.Mine {
		if in.CallerID == nil {
			return pagination.NewResult([]*remediationdom.Task{}, 0, page), nil
		}
		f.AssigneeID, f.Mine = in.CallerID, true
	}
	scope, err := s.resolveScope(ctx, in.TenantID)
	if err != nil {
		return pagination.Result[*remediationdom.Task]{}, err
	}
	f.Scope = scope
	ctx, narrowed := s.viewerCtx(ctx)
	res, err := s.repo.ListTasks(ctx, in.TenantID, f, page)
	if err != nil {
		return res, err
	}
	if scope != nil || narrowed {
		if err := s.applyScope(ctx, in.TenantID, res.Data, scope); err != nil {
			return res, err
		}
	}
	return res, nil
}

// taskCounter counts a task list without reading a page
// (*postgres.RemediationTaskRepository).
type taskCounter interface {
	CountTasks(ctx context.Context, tenantID shared.ID, f remediationdom.TaskFilter) (int64, error)
}

// CountTasks counts the tasks ListTasks would list for the same input (its
// total): the same filter, data scope and pentest visibility, one statement.
func (s *TaskService) CountTasks(ctx context.Context, in ListTasksInput) (int64, error) {
	r, ok := s.repo.(taskCounter)
	if !ok {
		return 0, errors.New("remediation task count not configured")
	}
	f := in.Filter
	if in.Mine {
		if in.CallerID == nil {
			return 0, nil
		}
		f.AssigneeID, f.Mine = in.CallerID, true
	}
	scope, err := s.resolveScope(ctx, in.TenantID)
	if err != nil {
		return 0, err
	}
	f.Scope = scope
	ctx, _ = s.viewerCtx(ctx)
	return r.CountTasks(ctx, in.TenantID, f)
}

// writableTask loads a task for a change: visible to the caller and with no
// member outside their scope.
func (s *TaskService) writableTask(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error) {
	t, err := s.GetTask(ctx, tenantID, taskID)
	if err != nil {
		return nil, err
	}
	if t.HasHidden() {
		return nil, remediationdom.ErrTaskHiddenMembers
	}
	return t, nil
}

// TaskForChange returns a task the caller may change (visible, with no
// member outside their scope): what an action that carries the task
// elsewhere, such as creating its tracker issue, checks first.
func (s *TaskService) TaskForChange(ctx context.Context, tenantID, taskID shared.ID) (*remediationdom.Task, error) {
	return s.writableTask(ctx, tenantID, taskID)
}

// AddMembersInput adds findings to a task.
type AddMembersInput struct {
	TenantID   shared.ID
	TaskID     shared.ID
	ActorID    *shared.ID
	Version    int
	FindingIDs []shared.ID
	Role       remediationdom.MemberRole
	// Conflicts resolves primary findings of another active task.
	Conflicts remediationdom.ConflictResolution
	// CanExtendOwnerAccess and ConfirmOwnerAccess: see CreateTaskInput.
	CanExtendOwnerAccess bool
	ConfirmOwnerAccess   bool
}

// AddMembers adds findings to a task, as primary or related members.
func (s *TaskService) AddMembers(ctx context.Context, in AddMembersInput, actx auditapp.AuditContext) (*remediationdom.Task, error) {
	if in.Version <= 0 {
		return nil, ErrTaskVersionRequired
	}
	role := in.Role
	if role == "" {
		role = remediationdom.MemberRolePrimary
	}
	if role != remediationdom.MemberRolePrimary && role != remediationdom.MemberRoleRelated {
		return nil, fmt.Errorf("%w: role must be primary or related", shared.ErrValidation)
	}
	ids := dedupeIDs(in.FindingIDs)
	if len(ids) == 0 {
		return nil, ErrTaskNoFindings
	}
	if len(ids) > remediationdom.MaxMembersPerRequest {
		return nil, ErrTaskTooManyFindings
	}
	cur, err := s.writableTask(ctx, in.TenantID, in.TaskID)
	if err != nil {
		return nil, err
	}
	var primary []shared.ID
	if role == remediationdom.MemberRolePrimary {
		primary = ids
	}
	if err := s.checkFindings(ctx, in.TenantID, ids, primary); err != nil {
		return nil, err
	}
	var ownerGap OwnerGap
	if role == remediationdom.MemberRolePrimary {
		if ownerGap, err = s.checkOwnerAccess(ctx, in.TenantID, ownerAccessCheck{
			user: cur.AssigneeUserID, group: cur.AssigneeGroupID, canExtend: in.CanExtendOwnerAccess, confirmed: in.ConfirmOwnerAccess,
			refs: func() ([]remediationdom.OwnerFindingRef, error) {
				return s.ownerAccess.OpenFindingRefs(ctx, in.TenantID, ids)
			},
		}); err != nil {
			return nil, err
		}
	}
	req := remediationdom.AddMembersRequest{TenantID: in.TenantID, TaskID: in.TaskID, ExpectedVersion: in.Version, FindingIDs: ids,
		Role: role, Source: remediationdom.JoinSourceManual, ActorID: in.ActorID}
	if role == remediationdom.MemberRolePrimary {
		var err error
		if req.Conflicts, err = s.prepareConflicts(ctx, in.TenantID, ids, in.Conflicts, true, &in.TaskID); err != nil {
			return nil, err
		}
	}
	t, rep, err := s.repo.AddMembers(ctx, req)
	if err != nil {
		return nil, s.describeConflicts(ctx, in.TenantID, err, true)
	}
	s.recordClaimMoves(ctx, actx, in.TenantID, *rep, in.ActorID)
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionRemediationTaskMembersAdded, auditdom.ResourceTypeRemediationTask, t.ID.String()).
		WithResourceName(t.Title).
		WithMessage(fmt.Sprintf("%d finding(s) added to remediation task %q as %s", len(ids), t.Title, role)).
		WithMetadata("findings", len(ids)).WithMetadata("role", string(role)))
	s.auditOwnerAccess(ctx, actx, t.ID, t.Title, ownerGap, t.AssigneeUserID, t.AssigneeGroupID)
	return t, nil
}

// UpdateTaskInput changes a task; nil fields are left as they are.
type UpdateTaskInput struct {
	TenantID    shared.ID
	TaskID      shared.ID
	ActorID     *shared.ID
	Version     int
	Title       *string
	Description *string
	// AssigneeUserID / AssigneeGroupID / Deadline / CampaignID: a pointer
	// to nil clears the value.
	AssigneeUserID  **shared.ID
	AssigneeGroupID **shared.ID
	Deadline        **time.Time
	CampaignID      **shared.ID
	// Hold puts the task on hold (true) or resumes it (false); Cancel
	// cancels it (terminal). StateNote is the reason.
	Hold      *bool
	Cancel    bool
	StateNote string
	// CanExtendOwnerAccess and ConfirmOwnerAccess: see CreateTaskInput.
	CanExtendOwnerAccess bool
	ConfirmOwnerAccess   bool
	// quietOwner leaves telling the new owner to the caller (a bulk change
	// sends each person one notice for all its tasks).
	quietOwner bool
}

// UpdateTask changes a task's title, description, owner, deadline, campaign
// or manual state, at the caller's version.
func (s *TaskService) UpdateTask(ctx context.Context, in UpdateTaskInput, actx auditapp.AuditContext) (*remediationdom.Task, error) {
	if in.Version <= 0 {
		return nil, ErrTaskVersionRequired
	}
	before, err := s.writableTask(ctx, in.TenantID, in.TaskID)
	if err != nil {
		return nil, err
	}
	ch := remediationdom.TaskChanges{}
	changes := auditdom.NewChanges()
	data := map[string]any{}
	var ownerGap OwnerGap
	if in.Title != nil {
		title, terr := remediationdom.NormalizeTaskTitle(*in.Title)
		if terr != nil {
			return nil, terr
		}
		if title != before.Title {
			ch.Title = &title
			changes.Set("title", before.Title, title)
			data["title"] = title
		}
	}
	if in.Description != nil {
		desc, derr := normalizeDescription(*in.Description)
		if derr != nil {
			return nil, derr
		}
		if desc != before.Description {
			ch.Description = &desc
			changes.Set("description", "", "changed")
			data["description"] = true
		}
	}
	var ownerUser, ownerGroup *shared.ID // set when the owner changed to a user / team
	if in.AssigneeUserID != nil || in.AssigneeGroupID != nil {
		var u, g *shared.ID
		if in.AssigneeUserID != nil {
			u = *in.AssigneeUserID
		}
		if in.AssigneeGroupID != nil {
			g = *in.AssigneeGroupID
		}
		if err := s.checkOwner(ctx, in.TenantID, u, g); err != nil {
			return nil, err
		}
		// Only a changed owner is checked: an unchanged one is not re-judged.
		cu, cg := u, g
		if in.AssigneeUserID == nil || idStr(u) == idStr(before.AssigneeUserID) {
			cu = nil
		}
		if in.AssigneeGroupID == nil || idStr(g) == idStr(before.AssigneeGroupID) {
			cg = nil
		}
		if ownerGap, err = s.checkOwnerAccess(ctx, in.TenantID, ownerAccessCheck{
			user: cu, group: cg, canExtend: in.CanExtendOwnerAccess, confirmed: in.ConfirmOwnerAccess,
			refs: func() ([]remediationdom.OwnerFindingRef, error) {
				return s.ownerAccess.TaskOpenPrimaryRefs(ctx, in.TenantID, in.TaskID)
			},
		}); err != nil {
			return nil, err
		}
		if in.AssigneeUserID != nil && idStr(u) != idStr(before.AssigneeUserID) {
			ch.AssigneeUserID = in.AssigneeUserID
			changes.Set("assignee_user_id", idStr(before.AssigneeUserID), idStr(u))
			data["assignee_user_id"] = idStr(u)
			ownerUser = u
		}
		if in.AssigneeGroupID != nil && idStr(g) != idStr(before.AssigneeGroupID) {
			ch.AssigneeGroupID = in.AssigneeGroupID
			changes.Set("assignee_group_id", idStr(before.AssigneeGroupID), idStr(g))
			data["assignee_group_id"] = idStr(g)
			ownerGroup = g
		}
	}
	if in.Deadline != nil {
		ch.ManualDeadline = in.Deadline
		changes.Set("manual_deadline", timeStr(before.ManualDeadline), timeStr(*in.Deadline))
		data["manual_deadline"] = timeStr(*in.Deadline)
	}
	if in.CampaignID != nil && idStr(*in.CampaignID) != idStr(before.CampaignID) {
		if err := s.checkCampaignChange(ctx, in.TenantID, before.CampaignID, *in.CampaignID); err != nil {
			return nil, err
		}
		ch.CampaignID = in.CampaignID
		changes.Set("campaign_id", idStr(before.CampaignID), idStr(*in.CampaignID))
		data["campaign_id"] = idStr(*in.CampaignID)
	}
	kind, action := remediationdom.TaskEventUpdated, auditdom.ActionRemediationTaskUpdated
	if in.Cancel || in.Hold != nil {
		note := strings.TrimSpace(in.StateNote)
		if len(note) > remediationdom.MaxStateNote {
			return nil, fmt.Errorf("%w: the note is longer than %d characters", shared.ErrValidation, remediationdom.MaxStateNote)
		}
		var ms *remediationdom.ManualState
		switch {
		case in.Cancel:
			if note == "" {
				return nil, fmt.Errorf("%w: a reason is required to cancel a task", shared.ErrValidation)
			}
			v := remediationdom.ManualStateCanceled
			ms = &v
		case *in.Hold:
			v := remediationdom.ManualStateOnHold
			ms = &v
		}
		ch.ManualState = &ms
		ch.ManualStateNote = &note
		kind, action = remediationdom.TaskEventStateChanged, auditdom.ActionRemediationTaskStateChanged
		to := "resumed"
		if ms != nil {
			to = string(*ms)
		}
		changes.Set("manual_state", manualStr(before.ManualState), to)
		data["manual_state"], data["note"] = to, note
	}
	if len(data) == 0 {
		return before, nil
	}
	t, err := s.repo.UpdateTask(ctx, in.TenantID, in.TaskID, in.Version, ch, in.ActorID, kind, data)
	if err != nil {
		return nil, err
	}
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(action, auditdom.ResourceTypeRemediationTask, t.ID.String()).
		WithResourceName(t.Title).WithChanges(changes).
		WithMessage(fmt.Sprintf("Remediation task %q updated", t.Title)))
	s.auditOwnerAccess(ctx, actx, t.ID, t.Title, ownerGap, t.AssigneeUserID, t.AssigneeGroupID)
	if !in.quietOwner {
		s.notifyNewOwner(ctx, t, ownerUser, ownerGroup, in.ActorID)
	}
	return t, nil
}

// ListMembers lists a task's members the caller may see.
func (s *TaskService) ListMembers(ctx context.Context, tenantID, taskID shared.ID, f remediationdom.MemberFilter, page pagination.Pagination) (pagination.Result[remediationdom.TaskMember], error) {
	if _, err := s.GetTask(ctx, tenantID, taskID); err != nil {
		return pagination.Result[remediationdom.TaskMember]{}, err
	}
	scope, err := s.resolveScope(ctx, tenantID)
	if err != nil {
		return pagination.Result[remediationdom.TaskMember]{}, err
	}
	f.Scope = scope
	ctx, _ = s.viewerCtx(ctx)
	return s.repo.ListMembers(ctx, tenantID, taskID, f, page)
}

// ListEvents lists a task's timeline (the caller must see the task). What an
// entry says about another task the caller cannot open is redacted.
func (s *TaskService) ListEvents(ctx context.Context, tenantID, taskID shared.ID, page pagination.Pagination) (pagination.Result[remediationdom.TaskEvent], error) {
	if _, err := s.GetTask(ctx, tenantID, taskID); err != nil {
		return pagination.Result[remediationdom.TaskEvent]{}, err
	}
	return s.listEventsScoped(ctx, tenantID, taskID, page)
}

// ReconcileBatch is how many stale tasks one reconcile pass recomputes.
const ReconcileBatch = 500

// Reconcile recomputes tasks whose member findings changed since their last
// recompute (a scan closed one, a person claimed a fix, an SLA moved). It
// runs in the background, as the platform.
func (s *TaskService) Reconcile(ctx context.Context) (int, error) {
	// A tenant with the remediation module off keeps its tasks as they are.
	// CollectEnabled leaves such tenants out of the query, so their stale
	// rows (always the oldest) cannot fill the batch and starve the others.
	refs, err := moduledom.CollectEnabled(ctx, ReconcileBatch,
		func(skip []shared.ID) ([]remediationdom.StaleTaskRef, error) {
			return s.repo.StaleTasksForPlatform(ctx, ReconcileBatch, skip)
		},
		func(r remediationdom.StaleTaskRef) shared.ID { return r.TenantID },
		s.moduleOff)
	if err != nil {
		return 0, err
	}
	byTenant := map[shared.ID][]shared.ID{}
	for _, r := range refs {
		byTenant[r.TenantID] = append(byTenant[r.TenantID], r.TaskID)
	}
	n := 0
	for tenantID, ids := range byTenant {
		rep, err := s.repo.ReconcileTasks(ctx, tenantID, ids)
		if err != nil {
			s.logger.Warn("remediation task reconcile failed", "tenant", tenantID.String(), "error", logger.SanitizeError(err))
			continue
		}
		s.auditReconcile(ctx, tenantID, rep)
		s.tellReopened(ctx, tenantID, rep)
		n += len(ids)
	}
	return n, nil
}

func (s *TaskService) logAudit(ctx context.Context, actx auditapp.AuditContext, ev auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, ev); err != nil {
		s.logger.Warn("remediation task audit failed", "error", logger.SanitizeError(err))
	}
}

func normalizeDescription(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > remediationdom.MaxTaskDescription {
		return "", fmt.Errorf("%w: description is longer than %d characters", shared.ErrValidation, remediationdom.MaxTaskDescription)
	}
	return s, nil
}

func dedupeIDs(ids []shared.ID) []shared.ID {
	seen := make(map[shared.ID]bool, len(ids))
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if id.IsZero() || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func withoutIDs(ids, remove []shared.ID) []shared.ID {
	drop := make(map[shared.ID]bool, len(remove))
	for _, id := range remove {
		drop[id] = true
	}
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if !drop[id] {
			out = append(out, id)
		}
	}
	return out
}

func idStr(id *shared.ID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func timeStr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func manualStr(m *remediationdom.ManualState) string {
	if m == nil {
		return ""
	}
	return string(*m)
}

// moduleOff reports whether the remediation module is off for the tenant (a
// nil guard: on).
func (s *TaskService) moduleOff(ctx context.Context, tenantID shared.ID) bool {
	return s.modules != nil && s.modules.TenantDisabledModules(ctx, tenantID.String())[moduledom.ModuleRemediation]
}
