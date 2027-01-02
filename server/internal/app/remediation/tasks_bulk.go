package remediation

// One change for many tasks (docs/specs/remediation-list.md). Every task goes
// through UpdateTask: its own version, rules, result and audit entry. Who may
// see the findings of all of them is settled before any task changes.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxBulkTasks is how many tasks one bulk change takes.
const MaxBulkTasks = 200

// BulkTaskItem names one task at the version the caller read.
type BulkTaskItem struct {
	ID      shared.ID
	Version int
}

// BulkUpdateTasksInput is one change and the tasks it is for. Change holds
// the assignee, deadline, hold and note fields of UpdateTaskInput with the
// tenant, actor and owner access flags; its task and version are ignored.
type BulkUpdateTasksInput struct {
	Change UpdateTaskInput
	Tasks  []BulkTaskItem
}

// BulkTaskResult is what happened to one task: its new version, or why it did
// not change.
type BulkTaskResult struct {
	ID      shared.ID
	Version int
	Err     error
}

// BulkOwnerAccessError says the new owner cannot see findings of some of the
// tasks, so no task was changed.
type BulkOwnerAccessError struct {
	OwnerAccessError
	Tasks int
}

// As lets generic owner access handling see the error.
func (e *BulkOwnerAccessError) As(target any) bool {
	if t, ok := target.(**OwnerAccessError); ok {
		*t = &e.OwnerAccessError
		return true
	}
	return false
}

func (e *BulkOwnerAccessError) Error() string {
	return fmt.Sprintf("%s (%d tasks, none changed)", e.OwnerAccessError.Error(), e.Tasks)
}

// Unwrap keeps it a validation error.
func (e *BulkOwnerAccessError) Unwrap() error { return shared.ErrValidation }

// BulkUpdateTasks makes one change to each task, in the order given, and
// returns each one's result. A new owner who cannot see some of the findings,
// without the confirmation and permission that gives them access, refuses the
// whole request.
func (s *TaskService) BulkUpdateTasks(ctx context.Context, in BulkUpdateTasksInput, actx auditapp.AuditContext) ([]BulkTaskResult, error) {
	ch := in.Change
	var user, group *shared.ID
	if ch.AssigneeUserID != nil {
		user = *ch.AssigneeUserID
	}
	if ch.AssigneeGroupID != nil {
		group = *ch.AssigneeGroupID
	}
	if user != nil || group != nil {
		if err := s.checkOwner(ctx, ch.TenantID, user, group); err != nil {
			return nil, err
		}
		if err := s.checkBulkOwnerAccess(ctx, in, user, group); err != nil {
			return nil, err
		}
	}
	ch.quietOwner = true
	out := make([]BulkTaskResult, 0, len(in.Tasks))
	var handedOver []shared.ID
	for _, item := range in.Tasks {
		res := BulkTaskResult{ID: item.ID}
		before, err := s.writableTask(ctx, ch.TenantID, item.ID)
		if err == nil {
			one := ch
			one.TaskID, one.Version = item.ID, item.Version
			var after *remediationdom.Task
			if after, err = s.UpdateTask(ctx, one, actx); err == nil {
				res.Version = after.Version
				if newOwner(before, user, group) {
					handedOver = append(handedOver, item.ID)
				}
			}
		}
		res.Err = err
		out = append(out, res)
	}
	slices.SortFunc(handedOver, func(a, b shared.ID) int { return strings.Compare(a.String(), b.String()) })
	// A task is handed over even when the request was cut off later, so its
	// new owner is still told.
	s.tellOwners(context.WithoutCancel(ctx), ch.TenantID, handedOver, ch.ActorID, assignedNews)
	return out, nil
}

// newOwner reports whether giving the task to user or group changes who it
// is with.
func newOwner(t *remediationdom.Task, user, group *shared.ID) bool {
	return (user != nil && idStr(user) != idStr(t.AssigneeUserID)) ||
		(group != nil && idStr(group) != idStr(t.AssigneeGroupID))
}

// checkBulkOwnerAccess applies the owner access rule to every task that would
// change hands, before any of them does. A task that will be refused anyway
// (not visible, changed since, closed) is left to its own result.
func (s *TaskService) checkBulkOwnerAccess(ctx context.Context, in BulkUpdateTasksInput, user, group *shared.ID) error {
	var refused BulkOwnerAccessError
	for _, item := range in.Tasks {
		t, err := s.writableTask(ctx, in.Change.TenantID, item.ID)
		if err != nil || t.Version != item.Version || t.State.IsTerminal() || !newOwner(t, user, group) {
			continue
		}
		cu, cg := user, group
		if idStr(user) == idStr(t.AssigneeUserID) {
			cu = nil
		}
		if idStr(group) == idStr(t.AssigneeGroupID) {
			cg = nil
		}
		_, err = s.checkOwnerAccess(ctx, in.Change.TenantID, ownerAccessCheck{
			user: cu, group: cg, canExtend: in.Change.CanExtendOwnerAccess, confirmed: in.Change.ConfirmOwnerAccess,
			refs: func() ([]remediationdom.OwnerFindingRef, error) {
				return s.ownerAccess.TaskOpenPrimaryRefs(ctx, in.Change.TenantID, item.ID)
			},
		})
		if err == nil {
			continue
		}
		gap, ok := AsOwnerAccessError(err)
		if !ok {
			return err
		}
		refused.Tasks++
		refused.MissingFindings += gap.MissingFindings
		refused.MissingAssets += gap.MissingAssets
		refused.NeedsPermission = refused.NeedsPermission || gap.NeedsPermission
	}
	if refused.Tasks > 0 {
		return &refused
	}
	return nil
}
