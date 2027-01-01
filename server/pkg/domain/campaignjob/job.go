// Package campaignjob is the work of a campaign that is not a fix task: a job
// of exactly one campaign, with its state, result, history and the findings it
// led to (docs/architecture/campaigns.md, "Jobs").
package campaignjob

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/domain/campaign"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Limits of one job and of one campaign.
const (
	MaxTitle    = 200
	MaxText     = 10000
	MaxPerBatch = 200
	MaxPerOne   = 10000
	MaxFindings = 200
	PageSize    = 50
)

// State of a job.
type State string

const (
	StateOpen       State = "open"
	StateInProgress State = "in_progress"
	StateDone       State = "done"
	StateCanceled   State = "canceled"
)

// IsValid reports a known state.
func (s State) IsValid() bool {
	switch s {
	case StateOpen, StateInProgress, StateDone, StateCanceled:
		return true
	}
	return false
}

// IsOpen reports work that is still waiting.
func (s State) IsOpen() bool { return s == StateOpen || s == StateInProgress }

var moves = map[State][]State{
	StateOpen:       {StateInProgress, StateDone, StateCanceled},
	StateInProgress: {StateOpen, StateDone, StateCanceled},
	StateDone:       {StateInProgress},
	StateCanceled:   {StateOpen},
}

// CanMove reports whether a job may go from one state to another.
func CanMove(from, to State) bool {
	for _, t := range moves[from] {
		if t == to {
			return true
		}
	}
	return false
}

// Result of finished work.
type Result string

const (
	ResultFull        Result = "full"
	ResultPartial     Result = "partial"
	ResultNotPossible Result = "not_possible"
)

// Errors. A job the caller may not read and one that does not exist are the
// same error.
var (
	ErrNotFound        = fmt.Errorf("%w: job not found", shared.ErrNotFound)
	ErrFindingNotFound = fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	ErrVersion         = fmt.Errorf("%w: the job was changed by someone else; reload it and try again", shared.ErrConflict)
	ErrCampaignHasJobs = fmt.Errorf("%w: the campaign has jobs; cancel the campaign instead of deleting it", shared.ErrConflict)
)

// Job is one job of a campaign. Exactly one of the assignee fields is set, or
// none.
type Job struct {
	ID              shared.ID
	TenantID        shared.ID
	Seq             int64
	Kind            campaign.Kind
	CampaignID      shared.ID
	Title           string
	Description     string
	AssigneeUserID  *shared.ID
	AssigneeGroupID *shared.ID
	AssigneeName    string // read only
	DueDate         *time.Time
	State           State
	StateNote       string
	Result          Result // "" while not done, or done with no record of it
	Conclusion      string
	DoneBy          *shared.ID
	DoneAt          *time.Time
	DoneVia         string
	Version         int
	CreatedBy       *shared.ID
	CreatedAt       time.Time
	UpdatedAt       time.Time
	// FindingIDs are the linked findings the reader may see; HiddenFindings
	// counts the others.
	FindingIDs     []shared.ID
	HiddenFindings int
}

// CheckText validates the title and the description.
func CheckText(title, description string) (string, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return "", fmt.Errorf("%w: title is required", shared.ErrValidation)
	}
	if utf8.RuneCountInString(title) > MaxTitle {
		return "", fmt.Errorf("%w: title must be at most %d characters", shared.ErrValidation, MaxTitle)
	}
	if utf8.RuneCountInString(description) > MaxText {
		return "", fmt.Errorf("%w: description must be at most %d characters", shared.ErrValidation, MaxText)
	}
	return title, nil
}

// Event is one line of a job's history.
type Event struct {
	Kind      string
	ActorID   *shared.ID
	ActorType string
	// Via is where the request came from: "mcp" marks an AI application.
	Via  string
	Data map[string]any
}

// ListFilter narrows a campaign's job list.
type ListFilter struct {
	State      State
	AssigneeID *shared.ID // the user, or a group they are in
	Overdue    bool
	AfterSeq   int64
	Limit      int
	// OwnOf narrows the list to the jobs assigned to this user or to a group
	// they are in: a reader who may see only their own jobs.
	OwnOf *shared.ID
}

// Summary counts a campaign's jobs, as one reader sees them.
type Summary struct {
	Total      int
	Open       int
	InProgress int
	Done       int
	Canceled   int
	Overdue    int
}

// Ref addresses a campaign.
type Ref struct {
	TenantID   shared.ID
	Kind       campaign.Kind
	CampaignID shared.ID
}

// Repository stores jobs. Every method is limited to the tenant and campaign
// of the ref.
type Repository interface {
	// Create inserts the jobs with their "created" history, refusing when the
	// campaign would hold more than MaxPerOne.
	Create(ctx context.Context, ref Ref, jobs []*Job, actor Event) error
	Get(ctx context.Context, ref Ref, id shared.ID) (*Job, error)
	List(ctx context.Context, ref Ref, f ListFilter) ([]*Job, error)
	Summary(ctx context.Context, ref Ref, ownOf *shared.ID) (Summary, error)
	// Update writes the job if it still has the version j.Version, adding one,
	// with the history line. It returns ErrVersion otherwise.
	Update(ctx context.Context, ref Ref, j *Job, ev Event) error
	IsGroupMember(ctx context.Context, tenantID, groupID, userID shared.ID) (bool, error)

	// Findings returns, of each job, the linked findings the viewer may see
	// and how many they may not.
	Findings(ctx context.Context, ref Ref, jobIDs []shared.ID, scope *shared.DataScope) (map[shared.ID][]shared.ID, map[shared.ID]int, error)
	// Link links findings the viewer may see; a finding of another test
	// campaign, or one they may not see, is ErrFindingNotFound and nothing is
	// linked.
	Link(ctx context.Context, ref Ref, jobID shared.ID, findingIDs []shared.ID, scope *shared.DataScope, ev Event) error
	Unlink(ctx context.Context, ref Ref, jobID, findingID shared.ID, scope *shared.DataScope, ev Event) error

	// Assignee checks, about the person or group being named.
	UserHoldsPermission(ctx context.Context, tenantID, userID shared.ID, permission string) (bool, error)
	GroupHasCampaignRole(ctx context.Context, ref Ref, groupID shared.ID, roles []string) (bool, error)
	GroupInTenant(ctx context.Context, tenantID, groupID shared.ID) (bool, error)
}
