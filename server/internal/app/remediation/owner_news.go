package remediation

// News for the owners of tasks nobody handed over one by one: tasks an
// accepted suggestion created, and the tasks of findings that came back after
// a close. One notice per person for one change, none to the person who made
// it, and only about tasks that person can read.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ownerNews words one kind of news: about one task (its title is the body)
// and about several (a count). mail also sends the e-mail about own work.
type ownerNews struct {
	oneTitle, oneCode   string
	manyTitle, manyCode string
	mail                bool
}

// manyBody is the text of a notice about several tasks.
const manyBody = "Open your tasks to see them."

var (
	assignedNews = ownerNews{
		oneTitle: "A remediation task was assigned to you", oneCode: "remediation.task_assigned",
		manyTitle: "You have %d new remediation tasks", manyCode: "remediation.tasks_assigned", mail: true,
	}
	reopenedNews = ownerNews{
		oneTitle: "A fixed finding came back", oneCode: "remediation.task_reopened",
		manyTitle: "Fixed findings came back in %d tasks", manyCode: "remediation.tasks_reopened",
	}
)

// tellReopened tells the owners of the tasks a recompute opened for findings
// that came back (they are the owners of the closed tasks).
func (s *TaskService) tellReopened(ctx context.Context, tenantID shared.ID, rep *remediationdom.RecomputeReport) {
	if rep == nil {
		return
	}
	ids := make([]shared.ID, 0, len(rep.Regressions))
	for _, r := range rep.Regressions {
		ids = append(ids, r.TaskID)
	}
	s.tellOwners(ctx, tenantID, ids, nil, reopenedNews)
}

// tellOwners sends each owner of the tasks one notice. Best effort: a failure
// is logged.
func (s *TaskService) tellOwners(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID, actor *shared.ID, news ownerNews) {
	if len(taskIDs) == 0 || (s.notifier == nil && s.workMail == nil) {
		return
	}
	readers, err := s.repo.OwnerReaders(ctx, tenantID, taskIDs)
	if err != nil {
		s.logger.Warn("read task owners failed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return
	}
	users := make([]shared.ID, 0, len(readers))
	for u := range readers {
		if actor == nil || *actor != u {
			users = append(users, u)
		}
	}
	slices.SortFunc(users, func(a, b shared.ID) int { return strings.Compare(a.String(), b.String()) })
	for _, user := range users {
		ids := readers[user]
		if news.mail && s.workMail != nil {
			s.workMail.Tell(ctx, workmail.Event{TenantID: tenantID, Kind: workmail.KindAssigned, Item: participation.ItemTask,
				ItemIDs: ids, UserIDs: []shared.ID{user}, ActorID: actor,
				Type: notificationdom.TypeRemediationTask, Severity: notificationdom.SeverityInfo})
		}
		if s.notifier != nil {
			s.tellOwner(ctx, tenantID, user, ids, actor, news)
		}
	}
}

// tellOwner sends one person the notice about their tasks ids.
func (s *TaskService) tellOwner(ctx context.Context, tenantID, user shared.ID, ids []shared.ID, actor *shared.ID, news ownerNews) {
	first := ids[0]
	p := notificationdom.NotificationParams{
		TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &user,
		NotificationType: notificationdom.TypeRemediationTask, Severity: notificationdom.SeverityInfo,
		ResourceType: string(auditdom.ResourceTypeRemediationTask), ResourceID: &first, ActorID: actor,
	}
	if len(ids) == 1 {
		t, err := s.repo.GetTask(ctx, tenantID, first)
		if err != nil {
			s.logger.Warn("read task for its owner notice failed", "task_id", first.String(), "error", logger.SanitizeError(err))
			return
		}
		p.Title, p.Body, p.URL = news.oneTitle, t.Title, "/remediation/tasks/"+first.String()
		p.Message = notificationdom.Msg(news.oneCode, "task", t.Title)
	} else {
		p.Title, p.Body, p.URL = fmt.Sprintf(news.manyTitle, len(ids)), manyBody, "/remediation/tasks?view=mine"
		p.Message = notificationdom.Msg(news.manyCode, "count", len(ids))
	}
	if err := s.notifier.Notify(ctx, p); err != nil {
		s.logger.Warn("notify task owner failed", "task_id", first.String(), "error", logger.SanitizeError(err))
	}
}
