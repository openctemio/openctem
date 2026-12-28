package jira

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketlink"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// heldCommentWindow is how long the note about one change of a finding is not
// repeated on its issue.
const heldCommentWindow = 30 * 24 * time.Hour

// sharedTicket reads what the other findings on a finding's issue say, before
// the end of this finding's work moves the issue (docs/specs/shared-ticket.md).
// A finding that still asks for work, or has no issue, is judged alone.
func (s *SyncService) sharedTicket(ctx context.Context, tenantID, findingID shared.ID, mapping MappingConfig) (ticketing.SharedTicket, error) {
	f, err := s.findingRepo.GetByID(ctx, tenantID, findingID)
	if err != nil {
		return ticketing.SharedTicket{}, fmt.Errorf("get finding: %w", err)
	}
	alone := ticketing.SharedTicket{Lead: f}
	if !ticketing.EndsWork(f.Status()) {
		return alone, nil
	}
	integrationID, issueKey, err := s.findingIssue(ctx, tenantID, f)
	if err != nil {
		return ticketing.SharedTicket{}, err
	}
	if issueKey == "" {
		return alone, nil
	}
	ids, all, err := s.findingsOnIssue(ctx, tenantID, integrationID, issueKey, f, mapping)
	if err != nil {
		return ticketing.SharedTicket{}, fmt.Errorf("find the issue's other findings: %w", err)
	}
	if !all {
		return ticketing.SharedTicket{Held: true, Lead: f}, nil
	}
	out, err := ticketing.JudgeTicket(ctx, s.findingRepo, tenantID, f, ids)
	if err != nil || out.Held || out.Lead == f {
		return out, err
	}
	// The state of another finding is written to the issue only when that
	// finding may leave the platform.
	ok, err := s.egressAllowed(ctx, tenantID, ticketing.RouteStatusSync, out.Lead)
	if err != nil {
		return ticketing.SharedTicket{}, err
	}
	if !ok {
		out.Lead = f
	}
	return out, nil
}

// findingsOnIssue lists the findings on an issue: by its address, by link
// record, and the open members of the task the issue belongs to. all is false
// when the list of links was cut: findings may be missing.
func (s *SyncService) findingsOnIssue(ctx context.Context, tenantID, integrationID shared.ID, issueKey string, f *vulnerability.Finding, mapping MappingConfig) (ids []shared.ID, all bool, err error) {
	urls := map[string]bool{}
	if mapping.SiteURL != "" {
		urls[ticketlink.BrowseURL(mapping.SiteURL, issueKey)] = true
	}
	for _, u := range f.WorkItemURIs() {
		if m := jiraBrowseKeyRe.FindStringSubmatch(u); len(m) > 1 && strings.EqualFold(m[1], issueKey) {
			urls[u] = true
		}
	}
	lister, ok := s.workItems.(ticketing.TicketFindingLister)
	if !ok {
		if lister, ok = s.findingRepo.(ticketing.TicketFindingLister); !ok {
			return nil, false, fmt.Errorf("the lookup of a ticket's findings is not wired")
		}
	}
	for u := range urls {
		on, err := lister.ListIDsByWorkItemURI(ctx, tenantID, u, ticketing.MaxTicketFindings)
		if err != nil {
			return nil, false, fmt.Errorf("list the ticket's findings: %w", err)
		}
		ids = append(ids, on...)
	}
	if s.links == nil {
		return ids, true, nil
	}
	if integrationID.IsZero() { // linked by address only: the default connection
		client, err := s.clientFor(ctx, tenantID, integrationID)
		if err != nil {
			return nil, false, err
		}
		ii, ok := client.(IssueIdentifier)
		if !ok {
			return ids, true, nil
		}
		integrationID = ii.IntegrationID()
	}
	links, err := s.links.FindByIssue(ctx, tenantID, integrationID, issueKey)
	if err != nil {
		return nil, false, fmt.Errorf("list the issue's links: %w", err)
	}
	if len(links) >= ticketlink.MaxLinksPerIssue {
		return ids, false, nil
	}
	for _, l := range links {
		switch {
		case l.FindingID != nil:
			ids = append(ids, *l.FindingID)
		case l.TaskID != nil && l.Role == ticketlink.RoleOwn && s.taskReader != nil:
			members, err := s.taskReader.OpenMemberIDs(ctx, tenantID, *l.TaskID, ticketing.MaxTicketFindings)
			if err != nil {
				return nil, false, fmt.Errorf("list the task's findings: %w", err)
			}
			ids = append(ids, members...)
		}
	}
	return ids, true, nil
}

// heldComment is the note on an issue that others still need. Its readers may
// not see the other findings: it does not name them or say how many they are.
func heldComment(f *vulnerability.Finding) string {
	title := strings.TrimSpace(ticketing.OutboundTitle(f))
	if title == "" {
		title = "a finding"
	} else {
		title = fmt.Sprintf("%q", title)
	}
	state := strings.ReplaceAll(string(f.Status()), "_", " ")
	if f.ClosureReason() == vulnerability.ClosureReasonOutOfScope {
		state = "out of scope"
	}
	return fmt.Sprintf("%s: %s is now %s. This issue was not moved, because other work on it is still open.", brand.Name(), title, state)
}

// commentHeld leaves the note once for each change of the finding, when the
// connection posts comments.
func (s *SyncService) commentHeld(ctx context.Context, tenantID shared.ID, client Client, issueKey string, f *vulnerability.Finding, mapping MappingConfig) error {
	if !mapping.Switches.CheckResultComments {
		return nil
	}
	key := "jira-held:" + tenantID.String() + ":" + issueKey + ":" + f.ID().String() + ":" + string(f.Status())
	if at := f.ResolvedAt(); at != nil {
		key += ":" + at.UTC().Format(time.RFC3339)
	}
	if s.refusalGuard != nil {
		first, err := s.refusalGuard.FirstDelivery(ctx, key, heldCommentWindow)
		if err != nil {
			return fmt.Errorf("check for an earlier comment: %w", err)
		}
		if !first {
			return nil
		}
	}
	if err := s.postComment(ctx, client, tenantID, shared.ID{}, issueKey, jiraCommentBody(heldComment(f))); err != nil {
		if r, ok := s.refusalGuard.(interface {
			ReleaseDelivery(ctx context.Context, key string) error
		}); ok {
			_ = r.ReleaseDelivery(ctx, key) // the job tries again
		}
		return fmt.Errorf("comment on jira issue: %w", err)
	}
	return nil
}
