package jira

// Tracker comments on task moves (docs/architecture/remediation-tasks.md,
// "Tracker comments"): after a move, split, merge or detach is stored, each
// task it touched that has an issue gets one comment with counts and task
// titles only.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// taskMoveCommentTimeout bounds the comments of one move.
const taskMoveCommentTimeout = 30 * time.Second

// TaskMoveCommenter implements remediation.TaskMoveNotifier over the task
// issues of a SyncService. It never blocks the request: the comments are
// posted in the background under safego.Go; a failure or a panic is logged.
type TaskMoveCommenter struct {
	sync *SyncService
	// run starts the background work (a goroutine; tests run it inline).
	run func(func())
}

// NewTaskMoveCommenter builds the notifier.
func NewTaskMoveCommenter(sync *SyncService) *TaskMoveCommenter {
	var log *logger.Logger
	if sync != nil {
		log = sync.logger
	}
	// One-shot work per move, bounded by taskMoveCommentTimeout: a panic in
	// it is recovered and logged, never the end of the process.
	return &TaskMoveCommenter{sync: sync, run: func(f func()) { safego.Go(log, "jira:task-move-comments", f) }}
}

// TaskMembersMoved posts ev's comments on the issues of the tasks it touched.
func (c *TaskMoveCommenter) TaskMembersMoved(ctx context.Context, ev remediation.TaskMoveEvent) {
	comments := ev.Comments()
	if c == nil || c.sync == nil || c.sync.links == nil || len(comments) == 0 {
		return
	}
	bg := context.WithoutCancel(ctx)
	c.run(func() {
		ctx, cancel := context.WithTimeout(bg, taskMoveCommentTimeout)
		defer cancel()
		if err := c.sync.commentTaskMove(ctx, ev, comments); err != nil {
			c.sync.logger.Warn("task move comment failed", "tenant_id", ev.TenantID.String(),
				"task_id", ev.FromTaskID.String(), "error", logger.SanitizeError(err))
		}
	})
}

// commentTaskMove posts the comments of one move on the tasks' own active
// issues. Each comment names the other task, and a task's title is often a
// finding's title, so the outbound gate runs once over the findings of both
// tasks and those taken out: refused, or not fully readable, nothing is
// posted on either issue.
func (s *SyncService) commentTaskMove(ctx context.Context, ev remediation.TaskMoveEvent, comments []remediation.TaskComment) error {
	type post struct {
		link *ticketlink.Link
		task shared.ID
	}
	var posts []post
	for _, tc := range comments {
		link, err := s.ownTaskLink(ctx, ev.TenantID, tc.TaskID)
		if err != nil {
			return err
		}
		if link != nil {
			posts = append(posts, post{link: link, task: tc.TaskID})
		}
	}
	if len(posts) == 0 {
		return nil
	}
	findings, err := s.moveEgressFindings(ctx, ev)
	if err != nil {
		return err
	}
	if ok, err := s.egressAllowed(ctx, ev.TenantID, ticketing.RouteStatusSync, findings...); !ok {
		return err
	}
	// The titles in the comments follow the text rule of those findings.
	ev.FromTitle = ticketing.OutboundTaskTitle(ev.FromTitle, findings)
	ev.ToTitle = ticketing.OutboundTaskTitle(ev.ToTitle, findings)
	bodies := map[shared.ID]string{}
	for _, tc := range ev.Comments() {
		bodies[tc.TaskID] = tc.Body
	}
	var errs []error
	for _, p := range posts {
		client, err := s.clientFor(ctx, ev.TenantID, p.link.IntegrationID)
		if errors.Is(err, ErrNoTicketingIntegration) {
			continue
		}
		if err == nil {
			err = s.postComment(ctx, client, ev.TenantID, p.link.IntegrationID, p.link.ExternalKey, jiraCommentBody(bodies[p.task]))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ownTaskLink is the task's own active issue in the tenant, nil when it has
// none.
func (s *SyncService) ownTaskLink(ctx context.Context, tenantID, taskID shared.ID) (*ticketlink.Link, error) {
	links, err := s.links.ListForTask(ctx, tenantID, taskID)
	if err != nil {
		return nil, fmt.Errorf("list the task's issues: %w", err)
	}
	for _, l := range links {
		if l.TenantID == tenantID && l.State == ticketlink.StateActive && l.Role == ticketlink.RoleOwn {
			return l, nil
		}
	}
	return nil, nil //nolint:nilnil // no issue is a normal answer
}

// moveEgressFindings loads every finding the gate of a move must check: the
// current members of both tasks and the findings taken out of the source (a
// detached one is in neither). It fails closed: an empty set, a detach that
// does not name its findings, or a finding that cannot be loaded is an error.
func (s *SyncService) moveEgressFindings(ctx context.Context, ev remediation.TaskMoveEvent) ([]*vulnerability.Finding, error) {
	if s.taskReader == nil {
		return nil, errMoveNotChecked
	}
	if ev.ToTaskID == nil && len(ev.LeftIDs) == 0 {
		return nil, errMoveNotChecked
	}
	// The member read narrows pentest findings to the viewer on ctx; the gate
	// needs all of them, whoever made the move.
	ctx = shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	seen := map[shared.ID]bool{}
	var ids []shared.ID
	add := func(list []shared.ID) {
		for _, id := range list {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	add(ev.LeftIDs)
	tasks := []shared.ID{ev.FromTaskID}
	if ev.ToTaskID != nil {
		tasks = append(tasks, *ev.ToTaskID)
	}
	for _, id := range tasks {
		members, err := s.taskReader.EgressMemberIDs(ctx, ev.TenantID, id)
		if err != nil {
			return nil, fmt.Errorf("list the task's findings: %w", err)
		}
		add(members)
	}
	out := make([]*vulnerability.Finding, 0, len(ids))
	for start := 0; start < len(ids); start += egressBatch {
		fs, err := s.findingRepo.GetByIDs(ctx, ev.TenantID, ids[start:min(start+egressBatch, len(ids))])
		if err != nil {
			return nil, fmt.Errorf("load the task's findings: %w", err)
		}
		out = append(out, fs...)
	}
	if len(out) == 0 || len(out) != len(ids) {
		return nil, errMoveNotChecked
	}
	return out, nil
}

// errMoveNotChecked: the findings behind a move could not all be checked.
var errMoveNotChecked = errors.New("the findings of the moved tasks could not all be checked; no comment is sent")
