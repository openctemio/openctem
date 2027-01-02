// Package inbox counts the signed-in person's Inbox queues in one call
// (docs/architecture/my-work.md, "Inbox summary").
//
// It computes no predicate of its own: every queue is counted by the service
// behind the list it opens, with that list's own filter, so a count is the
// total of that list for the same caller (tenant, data scope, pentest
// visibility). A queue the caller has no permission or module for is left
// out, never reported as 0.
package inbox

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/finding"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/pentest/checklist"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ErrNoPerson is returned for a caller with no user (an organization API key,
// a platform caller): the Inbox is a person's own.
var ErrNoPerson = fmt.Errorf("%w: the inbox needs a signed-in person", shared.ErrValidation)

// FindingCounter counts the finding, approval and closure queues
// (*finding.VulnerabilityService).
type FindingCounter interface {
	IncludeInformational(ctx context.Context, tenantID string, memberChoice *bool) bool
	CountQuickViewsOf(ctx context.Context, c finding.FilterCaller, includeInformational bool, keys []string) ([]finding.QuickViewCount, error)
	CountApprovalQueues(ctx context.Context, in finding.ApprovalQueueInput) (map[vulnerability.ApprovalQueue]int64, error)
	CountClosureProposals(ctx context.Context, tenantID string) (int, error)
}

// TaskCounter counts the remediation task list (*remediation.TaskService).
type TaskCounter interface {
	CountTasks(ctx context.Context, in remediationapp.ListTasksInput) (int64, error)
}

// ChecklistReader lists the campaigns where checklist items assigned to a
// person are left (*compliance.PentestChecklistService).
type ChecklistReader interface {
	AssignedOpen(ctx context.Context, tenantID, userID shared.ID, limit int) ([]checklist.AssignedChecklist, int64, error)
}

// ChecklistRows bounds the checklist rows of one answer.
const ChecklistRows = 100

// ModuleReader says whether a module's data may be read for a tenant
// (*middleware.ModuleGate).
type ModuleReader interface {
	IsReadable(ctx context.Context, tenantID, moduleID string) bool
}

// Caller is the authenticated person the summary is for. Every field comes
// from the request's authenticated context, never from its query or body.
type Caller struct {
	TenantID string
	UserID   string
	IsAdmin  bool
	// APIKey: a delegated credential, read on its holder's own scope rows.
	APIKey bool
	// Has reports whether the caller holds a permission (administrators
	// hold every one).
	Has func(permission string) bool
	// InformationalChoice is the person's own findings work-view choice
	// (nil: the organization's default).
	InformationalChoice *bool
}

// Queues holds one count per queue; nil means the queue is not the caller's
// (no permission or module) and is left out of the response.
type Queues struct {
	Assigned     *int64
	Team         *int64
	DueSoon      *int64
	Review       *int64
	Requested    *int64
	Expiring     *int64
	Tasks        *int64
	ReadyToClose *int64
	ToReview     *int64
	// assignedToReview is what Assigned and ToReview have in common.
	assignedToReview int64
	// Checklists: checklists with items left for the caller.
	Checklists *int64
}

// Summary is the caller's Inbox: the queues and the Inbox total.
type Summary struct {
	Queues Queues
	// Total is assigned + review + requested + expiring + tasks +
	// ready_to_close + to_review + checklists, over the queues present, less the
	// findings that are both assigned to me and wait for my check: each counts
	// once. My team and Due soon are not
	// in it: My team is other people's work and Due soon is a part of
	// Assigned to me.
	// It is nil when a queue in it was not counted: a sum with parts missing
	// would be too small.
	Total *int64
	// NotCounted names the queues whose count did not come in time (their
	// JSON names). Their figure is absent, never zero.
	NotCounted []string
}

// Service builds the summary.
type Service struct {
	findings   FindingCounter
	tasks      TaskCounter
	modules    ModuleReader
	checklists ChecklistReader
}

// NewService builds the service. tasks and modules may be nil: without a
// task counter the tasks queue is left out; without a module reader every
// module counts as on (the module gate is a product switch, not the
// authorization boundary).
func NewService(findings FindingCounter, tasks TaskCounter, modules ModuleReader) *Service {
	return &Service{findings: findings, tasks: tasks, modules: modules}
}

// WithChecklists adds the checklist queue; without a reader it is left out.
func (s *Service) WithChecklists(r ChecklistReader) *Service {
	s.checklists = r
	return s
}

// The quick views behind the finding queues.
var findingQueueViews = []string{ //nolint:gochecknoglobals // fixed table
	vulnerability.QuickViewMyQueue, vulnerability.QuickViewMyTeam,
	vulnerability.QuickViewMyDueSoon, vulnerability.QuickViewMyAcceptedExpiring,
}

// Summary counts the caller's queues. Each queue needs what its list route
// needs, plus the permission to act on it where the queue is a decision:
//
//   - assigned, team, due_soon, expiring, requested: findings:read;
//   - review: findings:read and findings:approve;
//   - ready_to_close, to_review: findings:read and findings:verify;
//   - tasks: findings:remediation:read and the remediation module;
//   - checklists: pentest:campaigns:read and the pentest module.
func (s *Service) Summary(ctx context.Context, c Caller) (*Summary, error) {
	if c.UserID == "" {
		return nil, ErrNoPerson
	}
	if _, err := shared.IDFromString(c.UserID); err != nil {
		return nil, ErrNoPerson
	}
	if _, err := shared.IDFromString(c.TenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	has := c.Has
	if has == nil {
		has = func(string) bool { return false }
	}
	var q Queues
	var notCounted []string
	if has(permission.FindingsRead.String()) {
		var err error
		if notCounted, err = s.countFindingQueues(ctx, c, has, &q); err != nil {
			return nil, err
		}
	}
	if s.tasks != nil && has(permission.RemediationRead.String()) && s.moduleOn(ctx, c.TenantID, moduledom.ModuleRemediation) {
		tid, _ := shared.IDFromString(c.TenantID)
		uid, _ := shared.IDFromString(c.UserID)
		n, err := s.tasks.CountTasks(ctx, remediationapp.ListTasksInput{
			TenantID: tid, CallerID: &uid, Mine: true,
			Filter: remediationdom.TaskFilter{States: remediationdom.OpenTaskStates()},
		})
		if err != nil {
			return nil, fmt.Errorf("count tasks: %w", err)
		}
		q.Tasks = &n
	}
	if s.readsChecklists(ctx, c) {
		_, n, err := s.assignedChecklists(ctx, c, 1)
		if err != nil {
			return nil, err
		}
		q.Checklists = &n
	}
	sum := &Summary{Queues: q, NotCounted: notCounted}
	// Assigned and expiring are parts of the total, so without them there is
	// none.
	if len(notCounted) > 0 {
		return sum, nil
	}
	var total int64
	for _, n := range []*int64{q.Assigned, q.Review, q.Requested, q.Expiring, q.Tasks, q.ReadyToClose, q.ToReview, q.Checklists} {
		if n != nil {
			total += *n
		}
	}
	total -= q.assignedToReview
	sum.Total = &total
	return sum, nil
}

// Checklists lists the checklists where items assigned to the caller have no
// result yet, and how many such checklists there are. A caller who may not
// read campaigns and record results gets an empty list.
func (s *Service) Checklists(ctx context.Context, c Caller) ([]checklist.AssignedChecklist, int64, error) {
	if c.UserID == "" {
		return nil, 0, ErrNoPerson
	}
	if _, err := shared.IDFromString(c.UserID); err != nil {
		return nil, 0, ErrNoPerson
	}
	if _, err := shared.IDFromString(c.TenantID); err != nil {
		return nil, 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if !s.readsChecklists(ctx, c) {
		return nil, 0, nil
	}
	return s.assignedChecklists(ctx, c, ChecklistRows)
}

// readsChecklists applies the permissions of the two checklist routes a row
// leads to: reading it and recording a result. The role in each campaign is
// the list's own condition.
func (s *Service) readsChecklists(ctx context.Context, c Caller) bool {
	return s.checklists != nil && c.Has != nil && c.Has(permission.PentestCampaignsRead.String()) &&
		c.Has(permission.PentestFindingsWrite.String()) &&
		s.moduleOn(ctx, c.TenantID, moduledom.ModulePentest)
}

func (s *Service) assignedChecklists(ctx context.Context, c Caller, limit int) ([]checklist.AssignedChecklist, int64, error) {
	tid, _ := shared.IDFromString(c.TenantID)
	uid, _ := shared.IDFromString(c.UserID)
	rows, total, err := s.checklists.AssignedOpen(ctx, tid, uid, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list assigned checklists: %w", err)
	}
	return rows, total, nil
}

// countFindingQueues fills the finding queues and returns the names of those
// whose count did not come in time.
func (s *Service) countFindingQueues(ctx context.Context, c Caller, has func(string) bool, q *Queues) ([]string, error) {
	if s.findings == nil {
		return nil, errors.New("inbox finding counter not configured")
	}
	canVerify, keys := has(permission.FindingsVerify.String()), findingQueueViews
	if canVerify {
		keys = append(slices.Clone(keys), vulnerability.QuickViewToReview, vulnerability.QuickViewMyQueueToReview)
	}
	var notCounted []string
	include := s.findings.IncludeInformational(ctx, c.TenantID, c.InformationalChoice)
	views, err := s.findings.CountQuickViewsOf(ctx, finding.FilterCaller{
		TenantID: c.TenantID, UserID: c.UserID, IsAdmin: c.IsAdmin, APIKey: c.APIKey, Has: has,
	}, include, keys)
	switch {
	case errors.Is(err, vulnerability.ErrFindingCountTimeout):
		// The other queues are counted on their own; the lists still open.
		notCounted = []string{"assigned", "team", "due_soon", "expiring"}
		if canVerify {
			notCounted = append(notCounted, "to_review")
		}
		// Anything returned beside the error holds no counts.
		views = nil
	case err != nil:
		return nil, fmt.Errorf("count finding queues: %w", err)
	}
	for _, v := range views {
		n := v.Count
		switch v.Key {
		case vulnerability.QuickViewMyQueue:
			q.Assigned = &n
		case vulnerability.QuickViewMyTeam:
			q.Team = &n
		case vulnerability.QuickViewMyDueSoon:
			q.DueSoon = &n
		case vulnerability.QuickViewMyAcceptedExpiring:
			q.Expiring = &n
		case vulnerability.QuickViewToReview:
			q.ToReview = &n
		case vulnerability.QuickViewMyQueueToReview:
			q.assignedToReview = n
		}
	}

	canApprove := has(permission.FindingsApprove.String())
	queues, err := s.findings.CountApprovalQueues(ctx, finding.ApprovalQueueInput{
		TenantID: c.TenantID, CallerID: c.UserID, CanApprove: canApprove,
	})
	if err != nil {
		return nil, fmt.Errorf("count approval queues: %w", err)
	}
	requested := queues[vulnerability.ApprovalQueueRequested]
	q.Requested = &requested
	if canApprove {
		review := queues[vulnerability.ApprovalQueueReview]
		q.Review = &review
	}

	if canVerify {
		n, err := s.findings.CountClosureProposals(ctx, c.TenantID)
		if err != nil {
			return nil, fmt.Errorf("count closure proposals: %w", err)
		}
		ready := int64(n)
		q.ReadyToClose = &ready
	}
	return notCounted, nil
}

func (s *Service) moduleOn(ctx context.Context, tenantID, moduleID string) bool {
	if s.modules == nil {
		return true
	}
	return s.modules.IsReadable(ctx, tenantID, moduleID)
}
