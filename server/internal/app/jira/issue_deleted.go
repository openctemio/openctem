package jira

// Deleted tracker issues (docs/architecture/ticketing-integration.md, "Deleted issues").
// An issue deleted in Jira is found by its signed issue_deleted webhook or by
// the daily check. Its links move to state deleted (the row stays: history),
// its URL leaves the finding's ticket list, the finding's timeline and its
// people get a notice, and the finding itself is never touched: it stays open
// with its status, and a new issue is created only when a person asks.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// WebhookIssueDeleted is the webhook event of a deleted Jira issue.
const WebhookIssueDeleted = "jira:issue_deleted"

// IssueDeletedRecorder records a deleted issue on the finding's timeline
// (*activity.FindingActivityService).
type IssueDeletedRecorder interface {
	RecordTicketIssueDeleted(ctx context.Context, tenantID, findingID shared.ID, integration, ref, how string) error
}

// IssueDeletedNotifier raises the in-app notice (*integration.NotificationService).
type IssueDeletedNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// SetIssueDeletedNotices wires the timeline entry and the in-app notice of a
// deleted issue. Without them the links are still moved to deleted.
func (s *SyncService) SetIssueDeletedNotices(r IssueDeletedRecorder, n IssueDeletedNotifier) {
	s.deletedRecorder, s.deletedNotifier = r, n
}

// How a deleted issue was found.
const (
	DeletedByWebhook = "webhook"
	DeletedByCheck   = "daily_check"
)

// handleIssueDeleted moves the links of a deleted issue of one integration to
// deleted. The delivery is signed with the integration's own secret; when the
// tracker can be asked and still shows the issue, nothing changes (a forged
// or misrouted event cannot unlink a live issue).
func (s *SyncService) handleIssueDeleted(ctx context.Context, tenantID, integrationID shared.ID, issue WebhookIssue) error {
	if s.links == nil {
		return nil
	}
	issueID := strings.TrimSpace(issue.ID)
	if len(issueID) > 64 {
		return nil
	}
	key := strings.ToUpper(strings.TrimSpace(issue.Key))
	if !ticketlink.ValidKey(key) {
		key = ""
	}
	links, err := s.issueLinks(ctx, inboundRef{tenantID: tenantID, integrationID: integrationID}, issueID, key)
	if err != nil || len(links) == 0 {
		return err
	}
	if client, cerr := s.clientFor(ctx, tenantID, integrationID); cerr == nil {
		if ii, ok := client.(IssueIdentifier); ok {
			ref := issueID
			if ref == "" {
				ref = key
			}
			if _, _, ierr := ii.IssueIdentity(ctx, ref); ierr == nil {
				s.logger.Warn("jira webhook: issue_deleted for an issue the tracker still shows; ignored",
					"issue_key", logger.SanitizeValue(key))
				return nil
			}
		}
	}
	s.markIssueDeleted(ctx, tenantID, links, DeletedByWebhook)
	return nil
}

// markIssueDeleted moves each link to deleted and tells the finding's people.
// It returns how many links it moved. The findings keep their status.
func (s *SyncService) markIssueDeleted(ctx context.Context, tenantID shared.ID, links []*ticketlink.Link, how string) int {
	n := 0
	for _, l := range links {
		if l.TenantID != tenantID {
			continue // never another tenant's link
		}
		if err := s.links.SetState(ctx, tenantID, l.ID, ticketlink.StateDeleted); err != nil {
			if !errors.Is(err, ticketlink.ErrNotFound) {
				s.logger.Error("deleted issue: could not update the link", "link_id", l.ID.String(), "error", err)
			}
			continue
		}
		n++
		s.logger.Info("tracker issue deleted: link kept as deleted", "issue_key", logger.SanitizeValue(l.ExternalKey),
			"link_id", l.ID.String(), "found_by", how)
		if l.FindingID != nil {
			s.findingIssueGone(ctx, tenantID, *l.FindingID, l, how)
		}
	}
	return n
}

// findingIssueGone drops the issue's URL from the finding's ticket list,
// records it on the timeline and notifies the assignee (else the person who
// made the link). The finding's status is not changed.
func (s *SyncService) findingIssueGone(ctx context.Context, tenantID, findingID shared.ID, l *ticketlink.Link, how string) {
	finding, err := s.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return
	}
	kept := make([]string, 0, len(finding.WorkItemURIs()))
	for _, u := range finding.WorkItemURIs() {
		if !strings.EqualFold(u, l.URL) {
			kept = append(kept, u)
		}
	}
	if len(kept) != len(finding.WorkItemURIs()) {
		if err := s.findingRepo.UpdateWorkItemURIs(ctx, tenantID, findingID, kept); err != nil {
			s.logger.Error("deleted issue: could not update the finding's ticket list", "error", err)
		}
	}
	if s.deletedRecorder != nil {
		if err := s.deletedRecorder.RecordTicketIssueDeleted(ctx, tenantID, findingID, "jira", l.ExternalKey, how); err != nil {
			s.logger.Warn("deleted issue: could not record the timeline entry", "error", err)
		}
	}
	if s.deletedNotifier == nil {
		return
	}
	to := finding.AssignedTo()
	if to == nil {
		to = l.CreatedBy
	}
	if to == nil {
		return // the timeline entry and the link state still show it
	}
	fid := findingID
	err = s.deletedNotifier.Notify(ctx, notificationdom.NotificationParams{
		TenantID:         tenantID,
		Audience:         notificationdom.AudienceUser,
		AudienceID:       to,
		NotificationType: notificationdom.TypeSystemAlert,
		Title:            "A Jira issue was deleted",
		Body: fmt.Sprintf("Jira issue %s was deleted. The finding stays open and has no ticket now: create a new one if it is still needed.",
			l.ExternalKey),
		Message:      notificationdom.Msg("ticket.issue_deleted", "key", l.ExternalKey),
		Severity:     notificationdom.SeverityMedium,
		ResourceType: "finding",
		ResourceID:   &fid,
		URL:          "/findings/" + findingID.String(),
	})
	if err != nil {
		s.logger.Warn("deleted issue: could not notify", "error", err)
	}
}

// DriftLinks are what the daily check reads and records.
type DriftLinks interface {
	MarkDriftChecked(ctx context.Context, tenantID shared.ID, ids []shared.ID, at time.Time) error
}

// maxDeletedShare: when more than this share of one integration's checked
// links (and at least minSuspectDeleted) look deleted in one pass, the pass
// deletes none of them: a mass "not found" is far more likely lost access
// than mass deletion, and a person should look first.
const (
	maxDeletedShare   = 0.5
	minSuspectDeleted = 5
)

// ErrDriftSuspect: the check saw too many missing issues at once and changed
// nothing.
var ErrDriftSuspect = errors.New("too many linked issues look deleted at once; nothing was changed")

// CheckLinkedIssues is the daily check of one integration's active links: an
// issue the tracker no longer has, in a project the integration still sees,
// is a deleted issue. An issue in a project the integration cannot see any
// more gets a sync error instead (access lost, not deleted). It never changes
// a finding's status. It returns how many links it moved to deleted.
func (s *SyncService) CheckLinkedIssues(ctx context.Context, tenantID, integrationID shared.ID, links []*ticketlink.Link, rec DriftLinks) (int, error) {
	if s.links == nil || len(links) == 0 {
		return 0, nil
	}
	now := time.Now()
	ours := make([]*ticketlink.Link, 0, len(links))
	ids := make([]shared.ID, 0, len(links))
	for _, l := range links {
		if l.TenantID == tenantID && l.IntegrationID == integrationID {
			ours = append(ours, l)
			ids = append(ids, l.ID)
		}
	}
	// Every link of the group counts as checked, whatever the outcome: a
	// failing integration is tried again tomorrow and never fills every pass.
	defer func() {
		if err := rec.MarkDriftChecked(context.WithoutCancel(ctx), tenantID, ids, now); err != nil {
			s.logger.Warn("issue check: could not record the check", "error", err)
		}
	}()
	client, err := s.clientFor(ctx, tenantID, integrationID)
	if err != nil {
		if errors.Is(err, ErrNoTicketingIntegration) {
			return 0, nil // the integration is gone
		}
		return 0, err
	}
	ii, ok := client.(IssueIdentifier)
	if !ok {
		return 0, nil
	}
	visible, err := visibleProjects(ctx, client)
	if err != nil {
		return 0, fmt.Errorf("list the integration's projects: %w", err)
	}
	var gone []*ticketlink.Link
	seen := 0
	for _, l := range ours {
		if ctx.Err() != nil {
			break
		}
		ref := l.ExternalID
		if ref == "" {
			ref = l.ExternalKey
		}
		_, _, ierr := ii.IssueIdentity(ctx, ref)
		switch {
		case ierr == nil:
			seen++
		case errors.Is(ierr, ErrIssueNotVisible) && visible[ticketlink.ProjectOf(l.ExternalKey)]:
			gone = append(gone, l)
			seen++
		case errors.Is(ierr, ErrIssueNotVisible):
			seen++
			msg := "the integration cannot see project " + ticketlink.ProjectOf(l.ExternalKey) + " any more"
			if err := s.links.RecordSync(ctx, tenantID, l.ID, l.LastStatus, msg, now); err != nil {
				s.logger.Warn("issue check: could not record the sync error", "error", err)
			}
		default:
			// A rate limit or an outage: stop here and try the rest later.
			return 0, fmt.Errorf("read issue %s: %w", logger.SanitizeValue(l.ExternalKey), ierr)
		}
	}
	if len(gone) >= minSuspectDeleted && float64(len(gone)) > maxDeletedShare*float64(seen) {
		s.logger.Warn("issue check: too many linked issues look deleted; nothing changed",
			"integration_id", integrationID.String(), "missing", len(gone), "checked", seen)
		return 0, ErrDriftSuspect
	}
	return s.markIssueDeleted(ctx, tenantID, gone, DeletedByCheck), nil
}

// visibleProjects is the set of project keys the integration's account sees.
func visibleProjects(ctx context.Context, client Client) (map[string]bool, error) {
	projects, err := client.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(projects))
	for _, p := range projects {
		out[strings.ToUpper(p.Key)] = true
	}
	return out, nil
}
