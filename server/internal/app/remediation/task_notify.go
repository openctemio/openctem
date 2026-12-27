package remediation

// In-app notices to the people who own a task. A notice names the task and
// counts only (never a finding title): the inbox and the live push show it
// only to members who can read at least one finding of the task
// (postgres.notificationScopeCond / ListRecipients), so the title of a task
// reaches nobody outside its scope.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// SetNotifier wires the in-app notices to task owners (*notification service).
func (s *TaskService) SetNotifier(n QueryTaskNotifier) { s.notifier = n }

// WorkMailer queues e-mails about people's own work (*workmail.Service).
type WorkMailer interface {
	Tell(ctx context.Context, ev workmail.Event)
}

// SetWorkMail wires the e-mail to a task's new owner (nil: none).
func (s *TaskService) SetWorkMail(m WorkMailer) { s.workMail = m }

// notifyOwners sends one notice to the owner user and one to the owner team
// of t, none to the actor themself. Best effort: a failure is logged.
func (s *TaskService) notifyOwners(ctx context.Context, tenantID shared.ID, taskID shared.ID, user, group, actor *shared.ID, title, body string, msg *notificationdom.Message) {
	if s.notifier == nil {
		return
	}
	send := func(audience string, id shared.ID) {
		tid, aid := taskID, id
		if err := s.notifier.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: audience, AudienceID: &aid,
			NotificationType: notificationdom.TypeRemediationTask, Title: title, Body: body, Message: msg,
			Severity: "info", ResourceType: string(auditdom.ResourceTypeRemediationTask), ResourceID: &tid,
			URL: "/remediation/tasks/" + taskID.String(), ActorID: actor,
		}); err != nil {
			s.logger.Warn("notify task owner failed", "task_id", taskID.String(), "error", logger.SanitizeError(err))
		}
	}
	if user != nil && (actor == nil || *actor != *user) {
		send(notificationdom.AudienceUser, *user)
	}
	if group != nil {
		send(notificationdom.AudienceGroup, *group)
	}
}

// notifyNewOwner tells the person (or the team) a task was given to.
func (s *TaskService) notifyNewOwner(ctx context.Context, t *remediationdom.Task, user, group, actor *shared.ID) {
	if s.workMail != nil {
		ev := workmail.Event{TenantID: t.TenantID, Kind: workmail.KindAssigned, Item: participation.ItemTask, ItemIDs: []shared.ID{t.ID},
			GroupID: group, ActorID: actor, Type: notificationdom.TypeRemediationTask, Severity: notificationdom.SeverityInfo}
		if user != nil {
			ev.UserIDs = []shared.ID{*user}
		}
		s.workMail.Tell(ctx, ev)
	}
	s.notifyOwners(ctx, t.TenantID, t.ID, user, group, actor,
		"A remediation task was assigned to you", t.Title,
		notificationdom.Msg("remediation.task_assigned", "task", t.Title))
}

// notifyMoveOwners tells the owners of the task findings left and of the task
// they joined (a finding belongs to one active task, so a move changes both).
func (s *TaskService) notifyMoveOwners(ctx context.Context, ev remediationdom.TaskMoveEvent) {
	if s.notifier == nil || ev.Findings <= 0 {
		return
	}
	if src, err := s.repo.GetTask(ctx, ev.TenantID, ev.FromTaskID); err == nil {
		body := leftTaskBody(ev.Findings, src.Title, "", false)
		leftMsg := notificationdom.Msg("remediation.findings_taken_out", "count", ev.Findings, "task", src.Title)
		if ev.ToTaskID != nil {
			body = leftTaskBody(ev.Findings, src.Title, ev.ToTitle, true)
			leftMsg = notificationdom.Msg("remediation.findings_moved", "count", ev.Findings, "task", src.Title, "to_task", ev.ToTitle)
		}
		s.notifyOwners(ctx, ev.TenantID, src.ID, src.AssigneeUserID, src.AssigneeGroupID, ev.ActorID,
			"Findings left your remediation task", body, leftMsg)
	}
	if ev.ToTaskID == nil {
		return
	}
	if dst, err := s.repo.GetTask(ctx, ev.TenantID, *ev.ToTaskID); err == nil {
		s.notifyOwners(ctx, ev.TenantID, dst.ID, dst.AssigneeUserID, dst.AssigneeGroupID, ev.ActorID,
			"Findings joined your remediation task", joinedTaskBody(ev.Findings, dst.Title, ev.FromTitle),
			notificationdom.Msg("remediation.findings_joined", "count", ev.Findings, "task", dst.Title, "from_task", ev.FromTitle))
	}
}

// leftTaskBody words the notice to the owners of the task findings left.
func leftTaskBody(count int, src, to string, moved bool) string {
	n := notifymsg.Counted(count, "finding", "findings")
	if moved {
		return fmt.Sprintf("%s moved from task %q to %q.", n, src, to)
	}
	return fmt.Sprintf("%s taken out of task %q.", n, src)
}

// joinedTaskBody words the notice to the owners of the task findings joined.
func joinedTaskBody(count int, dst, from string) string {
	return fmt.Sprintf("%s joined task %q from %q.", notifymsg.Counted(count, "finding", "findings"), dst, from)
}
