package automation

import (
	"context"
	"fmt"

	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AdminDirectory lists the active owners and administrators of a tenant
// (postgres.MemberLifecycleRepository).
type AdminDirectory interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InAppNotifier sends one in-app notification.
type InAppNotifier interface {
	Notify(ctx context.Context, p notificationdom.NotificationParams) error
}

// SetAdminNotice wires the notices to the administrators: a step refused because of
// the automation's owner, and an automation paused because its runs keep failing.
func (e *WorkflowExecutor) SetAdminNotice(d AdminDirectory, n InAppNotifier) {
	e.noticeAdmins, e.notifier = d, n
}

// tellPaused tells every administrator once that wf was paused.
func (e *WorkflowExecutor) tellPaused(ctx context.Context, wf *automationdom.Workflow) {
	e.tellAdmins(ctx, wf, notificationdom.NotificationParams{
		Title: "Automation paused",
		Body: fmt.Sprintf("The last %d runs of the automation '%s' failed, so it was paused. Its owner may have left or lost a permission. Open a run to see why.",
			maxConsecutiveFailures, wf.Name),
		Message:  notificationdom.Msg("automation.paused_failing", "automation", wf.Name, "runs", maxConsecutiveFailures),
		Severity: "high",
	})
}

// tellAdmins sends p about wf to every active administrator of its tenant.
func (e *WorkflowExecutor) tellAdmins(ctx context.Context, wf *automationdom.Workflow, p notificationdom.NotificationParams) {
	if e.noticeAdmins == nil || e.notifier == nil {
		return
	}
	ids, err := e.noticeAdmins.ActiveAdminIDs(ctx, wf.TenantID)
	if err != nil {
		e.logger.Warn("list administrators for an automation notice", "workflow_id", wf.ID, "error", err)
		return
	}
	p.TenantID, p.Audience, p.NotificationType = wf.TenantID, notificationdom.AudienceUser, notificationdom.TypeSystemAlert
	p.ResourceType, p.ResourceID, p.URL = "automation", &wf.ID, "/automations"
	for _, id := range ids {
		p.AudienceID = &id
		if err := e.notifier.Notify(ctx, p); err != nil {
			e.logger.Warn("tell an administrator about an automation", "workflow_id", wf.ID, "error", err)
		}
	}
}
