package threatalert

// Responses to an alert (docs/architecture/emerging-threat-alerts.md,
// "Start response"): "Start response" turns the alert's open findings into
// remediation work, split by owner. Two or more owners, or any P0 finding,
// make a remediation campaign with one task per owner; one owner makes a
// single task. A campaign holds tasks, never findings, and a finding stays
// in at most one task: findings already in another task are left out and
// shown. An alert has at most one response, so a second click shows it.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ResponseMode is the shape of a response.
type ResponseMode string

const (
	// ResponseModeCampaign: a remediation campaign with one task per owner.
	ResponseModeCampaign ResponseMode = "campaign"
	// ResponseModeTask: one task, no campaign.
	ResponseModeTask ResponseMode = "task"
)

// Response states.
const (
	ResponseStarting = "starting"
	ResponseDone     = "done"
)

// ResponseClaimTTL is how long a claim of a starting response holds: an
// older starting row belongs to a request that died and may be claimed
// again.
const ResponseClaimTTL = 5 * time.Minute

// MaxResponseFindings bounds the findings one response plans (the task
// service takes at most this many per task request too).
const MaxResponseFindings = 1000

// Response is the one response of an alert.
type Response struct {
	TenantID    shared.ID
	AlertID     shared.ID
	State       string
	Mode        ResponseMode
	CampaignID  *shared.ID
	ActionID    *shared.ID
	FirstTaskID *shared.ID
	DueAt       *time.Time
	AutoJoin    bool
	CreatedBy   *shared.ID
	CreatedAt   time.Time
}

// Live reports whether the response's work still exists: a campaign
// response whose campaign was deleted, or a task response whose task was,
// no longer stops a new start.
func (r *Response) Live() bool {
	if r == nil || r.State != ResponseDone {
		return false
	}
	switch r.Mode {
	case ResponseModeCampaign:
		return r.CampaignID != nil
	case ResponseModeTask:
		return r.FirstTaskID != nil
	}
	return false
}

// ResponseFinding is what a response plans with about one finding: its
// state, priority and deadline, and the primary owner of its asset (the
// first primary group, and the first primary user who is a member).
type ResponseFinding struct {
	FindingID      shared.ID
	AssetID        *shared.ID
	AssetName      string
	Status         string
	PriorityClass  string
	SLADeadline    *time.Time
	Pentest        bool
	OwnerGroupID   *shared.ID
	OwnerGroupName string
	OwnerUserID    *shared.ID
	OwnerUserName  string
}

// ResponseTask is a live task of a response (one that may still take
// findings: open or in progress).
type ResponseTask struct {
	ID              shared.ID
	AssigneeUserID  *shared.ID
	AssigneeGroupID *shared.ID
	CampaignID      *shared.ID
}

// ResponseStore keeps responses and reads what planning needs. Every
// method takes the organization.
type ResponseStore interface {
	// GetResponse returns the alert's response (ErrResponseNotFound when
	// none).
	GetResponse(ctx context.Context, tenantID, alertID shared.ID) (*Response, error)
	// ClaimResponse claims the alert for a start: true when there was no
	// response, a starting one older than staleBefore, or one whose work
	// is gone (Live false). False when another start holds it or the
	// response is live.
	ClaimResponse(ctx context.Context, tenantID, alertID shared.ID, actor *shared.ID, staleBefore time.Time) (bool, error)
	// CompleteResponse records the work a claimed start made.
	CompleteResponse(ctx context.Context, r Response) error
	// ReleaseResponse drops a claim that made nothing.
	ReleaseResponse(ctx context.Context, tenantID, alertID shared.ID) error
	// ResponseFindings reads the findings (of this organization only) the
	// caller may see: scope nil is system work (auto-join).
	ResponseFindings(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, findingIDs []shared.ID) ([]ResponseFinding, error)
	// DueAutoJoins lists done responses with auto-join on, the longest
	// unvisited first, across organizations.
	DueAutoJoins(ctx context.Context, limit int) ([]Response, error)
	// MarkJoined records an auto-join pass over a response.
	MarkJoined(ctx context.Context, tenantID, alertID shared.ID, at time.Time) error
	// UnclaimedAlertFindings lists the alert's open, non-pentest findings
	// that count (not branch-only) and are in no active task. A closed alert (resolved, not affected)
	// has none: it keeps its hosts, but nothing more joins its response.
	UnclaimedAlertFindings(ctx context.Context, tenantID, alertID shared.ID, limit int) ([]shared.ID, error)
	// LiveResponseTasks lists the open and in-progress tasks of an action.
	LiveResponseTasks(ctx context.Context, tenantID, actionID shared.ID) ([]ResponseTask, error)
}

// Errors of responses.
var (
	ErrResponseNotFound = fmt.Errorf("%w: no response for this alert", shared.ErrNotFound)
	// ErrResponseStarting: another request is starting the response.
	ErrResponseStarting = fmt.Errorf("%w: a response for this alert is being started; try again in a moment", shared.ErrConflict)
	// ErrResponseNothingToPlan: no open finding of the alert is free.
	ErrResponseNothingToPlan = fmt.Errorf("%w: every open finding of this alert is already in a remediation task", shared.ErrValidation)
	// ErrResponseDueInPast refuses a due date before today.
	ErrResponseDueInPast = fmt.Errorf("%w: the due date cannot be in the past", shared.ErrValidation)
)
