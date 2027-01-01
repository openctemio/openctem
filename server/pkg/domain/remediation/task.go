package remediation

// Remediation actions and tasks: docs/rfcs/RFC-098-remediation-tasks.md.
//
// An Action is what fixes a set of findings; a Task is who does that fix and
// by when. A task's state, deadline and counters are derived from its member
// findings; a person sets only the owner, a tighter deadline, the title and
// the two manual states (on hold, canceled).

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// TaskState is the state of a remediation task.
type TaskState string

const (
	// TaskStateOpen: no member is being worked on yet.
	TaskStateOpen TaskState = "open"
	// TaskStateInProgress: some members are in progress or claimed fixed.
	TaskStateInProgress TaskState = "in_progress"
	// TaskStateVerifying: every open member is claimed fixed and awaits its
	// own verification.
	TaskStateVerifying TaskState = "verifying"
	// TaskStateDone: every member is closed and at least one was verified
	// fixed.
	TaskStateDone TaskState = "done"
	// TaskStateClosedUnverified: every member is closed but none was
	// verified fixed (all accepted, false positive or duplicate, or resolved
	// without proof). Not done: nothing was shown to be fixed.
	TaskStateClosedUnverified TaskState = "closed_unverified"
	// TaskStateOnHold and TaskStateCanceled are set by a person.
	TaskStateOnHold   TaskState = "on_hold"
	TaskStateCanceled TaskState = "canceled"
	// TaskStateArchived: the task lost its last member to a move.
	TaskStateArchived TaskState = "archived"
)

// AllTaskStates lists every task state.
func AllTaskStates() []TaskState {
	return []TaskState{
		TaskStateOpen, TaskStateInProgress, TaskStateVerifying, TaskStateDone,
		TaskStateClosedUnverified, TaskStateOnHold, TaskStateCanceled, TaskStateArchived,
	}
}

// OpenTaskStates lists the states of a task that still needs work (not
// terminal): the states of the Inbox's My tasks queue.
func OpenTaskStates() []TaskState {
	return []TaskState{TaskStateOpen, TaskStateInProgress, TaskStateVerifying, TaskStateOnHold}
}

// IsValid reports whether s is a known task state.
func (s TaskState) IsValid() bool {
	for _, v := range AllTaskStates() {
		if s == v {
			return true
		}
	}
	return false
}

// IsTerminal reports whether a task in this state takes no new members and
// no edits: canceled, archived, done or closed without verification. A
// regression of a done task opens a new task instead of reopening it.
func (s TaskState) IsTerminal() bool {
	switch s {
	case TaskStateCanceled, TaskStateArchived, TaskStateDone, TaskStateClosedUnverified:
		return true
	}
	return false
}

// ManualState is a state a person sets on a task.
type ManualState string

const (
	ManualStateOnHold   ManualState = "on_hold"
	ManualStateCanceled ManualState = "canceled"
)

// DeadlineSource names what set a task's effective deadline.
type DeadlineSource string

const (
	DeadlineSourceMember   DeadlineSource = "member"
	DeadlineSourceManual   DeadlineSource = "manual"
	DeadlineSourceCampaign DeadlineSource = "campaign"
)

// MemberRole is how a finding belongs to a task.
type MemberRole string

const (
	// MemberRolePrimary: the task that fixes the finding. A finding is the
	// primary member of at most one active task.
	MemberRolePrimary MemberRole = "primary"
	// MemberRoleRelated: "also fixed by" — no state, no deadline, no ticket
	// effect.
	MemberRoleRelated MemberRole = "related"
)

// JoinSource is how a member joined a task.
type JoinSource string

const (
	JoinSourceManual     JoinSource = "manual"
	JoinSourceSuggestion JoinSource = "suggestion"
	JoinSourceAutoJoin   JoinSource = "auto_join"
	JoinSourceMove       JoinSource = "move"
	JoinSourceSplit      JoinSource = "split"
	JoinSourceMerge      JoinSource = "merge"
	JoinSourceRegression JoinSource = "regression"
	// JoinSourceQuery: the finding matched the task's query (at creation,
	// on a confirmed re-run or by auto include).
	JoinSourceQuery JoinSource = "query"
)

// LeftReason is why a member left a task.
type LeftReason string

const (
	LeftReasonRemoved   LeftReason = "removed"
	LeftReasonMoved     LeftReason = "moved"
	LeftReasonSplit     LeftReason = "split"
	LeftReasonMerged    LeftReason = "merged"
	LeftReasonRegressed LeftReason = "regressed"
	LeftReasonDetached  LeftReason = "detached"
	// LeftReasonCanceled: the task was canceled; its findings are free to
	// join another task.
	LeftReasonCanceled LeftReason = "canceled"
)

// ActionKindManual is the kind of an action a person named by hand.
const ActionKindManual = "manual"

// ActionKindStorable reports whether an action of this kind can be stored: the
// kinds the remediation_actions table accepts. A suggestion of another kind
// is refused with a reason when accepted, instead of failing in the database.
func ActionKindStorable(kind string) bool {
	switch kind {
	case KindUpgrade, KindRotate, KindSol, KindControl, ActionKindManual:
		return true
	default:
		return false
	}
}

// ActionOrigin is how an action came to exist: always by a person, either by
// hand or by accepting a suggestion.
type ActionOrigin string

const (
	ActionOriginManual     ActionOrigin = "manual"
	ActionOriginSuggestion ActionOrigin = "suggestion"
	// ActionOriginSystem: the platform created the action itself (the
	// rotation task of a secret a CI run found on a branch).
	ActionOriginSystem ActionOrigin = "system"
)

// Limits.
const (
	MaxTaskTitle       = 300
	MaxTaskDescription = 10000
	MaxStateNote       = 500
	// MaxMembersPerRequest bounds one add/create request.
	MaxMembersPerRequest = 500
)

// Action is what fixes a set of findings.
type Action struct {
	ID        shared.ID
	TenantID  shared.ID
	Key       string
	Kind      string
	Title     string
	FixSpec   map[string]any
	Origin    ActionOrigin
	AutoJoin  bool
	CreatedBy *shared.ID
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ManualActionKey is the key of an action a person named by hand for one
// task: unique, so two hand-made tasks never share an action by accident.
func ManualActionKey(taskID shared.ID) string {
	return ActionKindManual + ":" + taskID.String()
}

// TaskCounts are the member counters a task's state is derived from. Every
// counter is over active primary members, except Related.
type TaskCounts struct {
	// Rank, Exploited and PublicRepo are the urgency signals of the open
	// members counted (TaskSignals).
	Rank       int
	Exploited  bool
	PublicRepo bool
	Total      int
	Open       int // new, confirmed, not observed, draft, in review
	InProgress int // in_progress
	FixApplied int // fix_applied: claimed fixed, awaiting verification
	Closed     int // resolved, false_positive, accepted, duplicate
	Verified   int // resolved with proof (a covered scan, a retest or a reviewer)
	Related    int
	RiskPoints int
	// MemberDeadline is the earliest SLA deadline of an open member.
	MemberDeadline *time.Time
	// Held counts, for a canceled task, the findings it held when it was
	// canceled (they left it, so no other counter includes them). A reader
	// sees a canceled task through them. Never stored on the task.
	Held int
}

// Seen reports whether the counted members make the task visible to the
// reader they were counted for: an active member, or a finding the task held
// when it was canceled.
func (c TaskCounts) Seen() bool { return c.Total > 0 || c.Related > 0 || c.Held > 0 }

// DeriveState computes a task's state from the manual state, the archive
// mark and the member counters. The rules, first match wins:
//
//	archived → canceled → on hold (manual)
//	no member → open
//	every member closed → done when at least one is verified fixed,
//	                      else closed_unverified
//	every open member claimed fixed → verifying
//	any member in progress or claimed fixed → in_progress
//	otherwise → open
func DeriveState(manual *ManualState, archived bool, c TaskCounts) TaskState {
	switch {
	case archived:
		return TaskStateArchived
	case manual != nil && *manual == ManualStateCanceled:
		return TaskStateCanceled
	case manual != nil && *manual == ManualStateOnHold:
		return TaskStateOnHold
	case c.Total == 0:
		return TaskStateOpen
	case c.Closed >= c.Total:
		if c.Verified > 0 {
			return TaskStateDone
		}
		return TaskStateClosedUnverified
	case c.FixApplied > 0 && c.FixApplied >= c.Total-c.Closed:
		return TaskStateVerifying
	case c.InProgress+c.FixApplied > 0:
		return TaskStateInProgress
	}
	return TaskStateOpen
}

// EffectiveDeadline is the earliest of the open members' SLA deadline, a
// person's deadline and the campaign's deadline. Taking the minimum is what
// makes a manual or campaign deadline tighten only: neither can move a
// member's own deadline later.
func EffectiveDeadline(member, manual, campaign *time.Time) (*time.Time, *DeadlineSource) {
	var (
		best *time.Time
		src  DeadlineSource
	)
	consider := func(t *time.Time, s DeadlineSource) {
		if t == nil {
			return
		}
		if best == nil || t.Before(*best) {
			v := *t
			best, src = &v, s
		}
	}
	consider(member, DeadlineSourceMember)
	consider(manual, DeadlineSourceManual)
	consider(campaign, DeadlineSourceCampaign)
	if best == nil {
		return nil, nil
	}
	return best, &src
}

// Task is who fixes an action and by when.
type Task struct {
	// WhyUrgent is why this row of an urgency-ordered list stands above the
	// next one; nil when nothing does.
	WhyUrgent       *Urgency
	ID              shared.ID
	TenantID        shared.ID
	ActionID        shared.ID
	ActionKey       string
	ActionKind      string
	ActionTitle     string
	CampaignID      *shared.ID
	Title           string
	Description     string
	AssigneeUserID  *shared.ID
	AssigneeGroupID *shared.ID
	ManualState     *ManualState
	ManualStateNote string
	State           TaskState
	Deadline        *time.Time
	DeadlineSource  *DeadlineSource
	ManualDeadline  *time.Time
	Counts          TaskCounts
	RegressionOf    *shared.ID
	ArchivedAt      *time.Time
	ArchivedNote    string
	ClosedAt        *time.Time
	Version         int
	CreatedBy       *shared.ID
	CreatedAt       time.Time
	UpdatedAt       time.Time

	// HiddenMembers is the number of active primary members outside the
	// caller's data scope (set per request, never stored). The counters
	// above are then over the visible members only.
	HiddenMembers int
	// HiddenRelated is the same for related members. It is not shown, but a
	// restricted caller may not change a task that has any (HasHidden).
	HiddenRelated int
}

// TaskPlace says where a task's work is, over the active primary members the
// reader may see (set per request, never stored).
type TaskPlace struct {
	// AssetName, FilePath and Line are those of the first of those findings,
	// in the order the task lists them.
	AssetName string
	FilePath  string
	Line      int
	// Assets and Files count the assets and the files of those findings.
	Assets int
	Files  int
	// SampleKey: every one of those findings is marked as looking like a
	// sample key. Shown to people only: whoever writes the scanned file
	// controls the mark (vulnerability.SecretFacts). MCP answers leave it out.
	SampleKey bool
}

// HasHidden reports whether the task has an active member, primary or
// related, outside the caller's data scope. Such a task is read-only for the
// caller.
func (t *Task) HasHidden() bool { return t.HiddenMembers > 0 || t.HiddenRelated > 0 }

// TaskMember is one finding of a task, with what a member table shows.
type TaskMember struct {
	FindingID     shared.ID
	Role          MemberRole
	JoinSource    JoinSource
	JoinedAt      time.Time
	JoinedBy      *shared.ID
	Title         string
	Severity      string
	Status        string
	PriorityClass string
	AssetID       *shared.ID
	AssetName     string
	// AssetFindings is how many findings of the read are on the same asset,
	// on every page.
	AssetFindings int
	SLADeadline   *time.Time
	Verified      bool
}

// TaskEvent is one entry of a task's timeline.
type TaskEvent struct {
	ID        shared.ID
	TaskID    shared.ID
	Kind      string
	ActorID   *shared.ID
	ActorType string
	Data      map[string]any
	CreatedAt time.Time
}

// Task event kinds.
const (
	TaskEventCreated        = "created"
	TaskEventMembersAdded   = "members_added"
	TaskEventMembersRemoved = "members_removed"
	TaskEventUpdated        = "updated"
	TaskEventStateChanged   = "state_changed"
	// TaskEventFixClaimed: a person marked the task fixed (each open
	// finding claimed fixed, each verified on its own).
	TaskEventFixClaimed = "fix_claimed"
	// TaskEventRegressed: findings of a done task reopened and moved to a
	// new linked task.
	TaskEventRegressed = "regressed"
)

// Errors.
var (
	ErrTaskNotFound = fmt.Errorf("%w: remediation task not found", shared.ErrNotFound)
	// ErrTaskVersionConflict: the task changed since the caller read it.
	ErrTaskVersionConflict = fmt.Errorf("%w: the task was changed by someone else; reload it and try again", shared.ErrConflict)
	// ErrTaskTerminal: a canceled, archived or closed task takes no edits
	// and no new members.
	ErrTaskTerminal = fmt.Errorf("%w: the task is closed, canceled or archived", shared.ErrValidation)
	// ErrTaskHiddenMembers: a restricted caller may not change a task that
	// has members outside their data scope.
	ErrTaskHiddenMembers = fmt.Errorf("%w: the task has findings outside your access; ask someone who can see all of them", shared.ErrForbidden)
)

// ErrActiveTaskExists is returned by task creation when the action already has
// an active task: the caller joins that task instead of opening a second one.
var ErrActiveTaskExists = fmt.Errorf("the action already has an active task: %w", shared.ErrConflict)

// ErrFindingsInOtherTask: some findings are already the primary member of
// another active task (a finding has one primary task). The error that
// carries the list is a *FindingsInOtherTaskError (claim.go).
var ErrFindingsInOtherTask = fmt.Errorf("%w: findings already belong to another remediation task", shared.ErrConflict)

// FindingsInOtherTaskError lists findings that are already the primary
// member of another active task, one FindingConflict each.
type FindingsInOtherTaskError struct {
	FindingIDs []shared.ID
	Conflicts  []FindingConflict
}

func (e *FindingsInOtherTaskError) Error() string {
	n := len(e.Conflicts)
	if n == 0 {
		n = len(e.FindingIDs)
	}
	return fmt.Sprintf("%d finding(s) already belong to another remediation task; skip them or move them", n)
}

// Unwrap makes the error ErrFindingsInOtherTask (a conflict).
func (e *FindingsInOtherTaskError) Unwrap() error { return ErrFindingsInOtherTask }

// AsFindingsInOtherTask unwraps a FindingsInOtherTaskError.
func AsFindingsInOtherTask(err error) (*FindingsInOtherTaskError, bool) {
	var e *FindingsInOtherTaskError
	ok := errors.As(err, &e)
	return e, ok
}

// NormalizeTaskTitle trims a title and checks its length.
func NormalizeTaskTitle(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("%w: title is required", shared.ErrValidation)
	}
	if len(s) > MaxTaskTitle {
		return "", fmt.Errorf("%w: title is longer than %d characters", shared.ErrValidation, MaxTaskTitle)
	}
	return s, nil
}

// TaskSort orders a task list.
type TaskSort string

const (
	TaskSortDeadline TaskSort = "deadline" // earliest first, no deadline last
	TaskSortRisk     TaskSort = "risk"     // most risk left first
	TaskSortUpdated  TaskSort = "updated"  // most recently changed first
	TaskSortCreated  TaskSort = "created"  // newest first
	TaskSortUrgency  TaskSort = "urgency"  // most urgent first (WhyUrgent says why)
)

// IsValid reports whether s is a known sort.
func (s TaskSort) IsValid() bool {
	switch s {
	case TaskSortDeadline, TaskSortRisk, TaskSortUpdated, TaskSortCreated, TaskSortUrgency:
		return true
	}
	return false
}

// TaskFilter narrows a task list. Every field is optional.
type TaskFilter struct {
	States     []TaskState
	AssigneeID *shared.ID // the user, or any of their groups when Mine
	Mine       bool       // assigned to AssigneeID or to one of their groups
	GroupID    *shared.ID
	ActionID   *shared.ID
	ActionKind string
	CampaignID *shared.ID
	NoCampaign bool       // tasks in no campaign
	FindingID  *shared.ID // tasks the finding is an active member of
	// Overdue keeps tasks whose deadline has passed. Combine it with States
	// to count the open ones; a task without a deadline is never overdue.
	Overdue bool
	Search  string
	// Via is a parsed via filter (vialabel.ParseFilter): the tasks an AI agent
	// or an API key made or worked on.
	Via  string
	Sort TaskSort
	// View is one tab of the list; it narrows States.
	View TaskView
	// Unassigned keeps tasks with no person and no group.
	Unassigned bool
	// Sources keeps tasks with a member finding from one of these sources
	// (sast, sca, secret ...).
	Sources []string
	// SearchPlaces extends Search to the members' asset names, files and CVE
	// ids. Set only for a caller who may read findings.
	SearchPlaces bool
	// WhyUrgent asks for the reason each row stands above the next one.
	// Set only for a caller who may read findings.
	WhyUrgent bool
	// Scope limits the list to tasks with at least one active primary
	// member in the caller's data scope (nil = unrestricted).
	Scope *shared.DataScope
}
