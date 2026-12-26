package jira

// Changes of linked tickets, by webhook or by asking Jira
// (docs/specs/jira-changes-without-webhook.md; how it works:
// docs/architecture/ticketing-integration.md, "Changes from Jira").
//
// Both ways end in applyChange, the one place where the inbound rules run. A
// ticket's changes are handled one at a time (LockIssue), each Jira history
// entry once (Handled, MarkHandled), and never an older one after a newer one.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketmap"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// ChangeKind says what a handled record is about.
type ChangeKind string

// Kinds of handled records (jira_change_entries.kind).
const (
	// ChangeMove is a history entry with a status move; a newer one makes an
	// older one obsolete.
	ChangeMove ChangeKind = "move"
	// ChangeField is a history entry of other fields only.
	ChangeField ChangeKind = "field"
	// ChangeComment is a comment in one version (id and update time).
	ChangeComment ChangeKind = "comment"
	// ChangeCommentsRead says the comments were read as of an update time.
	ChangeCommentsRead ChangeKind = "comments_read"
)

// HandledChange is one change already handled.
type HandledChange struct {
	Kind ChangeKind
	ID   string
	At   time.Time
}

// OwnMove is a ticket move the platform is about to make.
type OwnMove struct {
	TenantID, IntegrationID shared.ID
	IssueKey                string
	From, To                ticketmap.WorkflowStatus
	// Comment is posted with the move, "" for none.
	Comment string
}

// LinkedIssue is a changed ticket that is linked by the connection.
type LinkedIssue struct {
	ID, Key string
	// LinkedAt is when the oldest link was made (our clock).
	LinkedAt time.Time
	// ByPlatform: the platform created the ticket, so its whole history is
	// newer than the link's reason to exist.
	ByPlatform bool
}

// ChangeStore keeps what the two ways share. Every method is limited to one
// connection of one tenant, except ClaimDue and Purge (background work of
// the platform; each claimed read names its own tenant).
type ChangeStore interface {
	// FollowsTicket is the switch "Ticket moves, finding follows".
	FollowsTicket(ctx context.Context, tenantID, integrationID shared.ID) (bool, error)
	// RecordMessage remembers when a signed message arrived: applied, or
	// ignored because the switch is off.
	RecordMessage(ctx context.Context, tenantID, integrationID shared.ID, applied bool) error

	// LockIssue makes one ticket's changes be handled one at a time over all
	// replicas; the returned func releases it.
	LockIssue(ctx context.Context, tenantID, integrationID shared.ID, issueID string) (func(), error)
	Handled(ctx context.Context, tenantID, integrationID shared.ID, issueID string) ([]HandledChange, error)
	MarkHandled(ctx context.Context, tenantID, integrationID shared.ID, issueID string, changes ...HandledChange) error

	// RecordMove stores a move before it is sent. ConfirmMove completes it,
	// DropMove removes it after a clear refusal.
	RecordMove(ctx context.Context, m OwnMove) (shared.ID, error)
	ConfirmMove(ctx context.Context, tenantID, moveID shared.ID) error
	DropMove(ctx context.Context, tenantID, moveID shared.ID) error
	// MatchMove uses up the oldest recorded move that fits the history
	// entry, and reports whether there was one. The same entry matches the
	// same record again.
	MatchMove(ctx context.Context, m OwnMove, entryID string) (bool, error)

	// WasOwnMove reports whether a history entry matched a recorded move.
	WasOwnMove(ctx context.Context, tenantID, integrationID shared.ID, entryID string) (bool, error)

	// RecordComment stores a comment before it is sent. ConfirmComment
	// completes it with the tracker's id, DropComment removes it after a
	// clear refusal.
	RecordComment(ctx context.Context, c OwnComment) (shared.ID, error)
	ConfirmComment(ctx context.Context, tenantID, recordID shared.ID, commentID string) error
	DropComment(ctx context.Context, tenantID, recordID shared.ID) error
	// MatchComment finds a comment that came in among ours: by its id, or
	// (byText) it uses up the oldest record of that text on that ticket that
	// has no id yet.
	MatchComment(ctx context.Context, c OwnComment, commentID string, byText bool) (CommentMatch, error)

	// OwnAccount is the tracker account of the connection ("" when unknown).
	OwnAccount(ctx context.Context, tenantID, integrationID shared.ID) (string, error)
	// LinkedIssues returns those of the changed tickets that the connection
	// links to a finding, a task or a campaign.
	LinkedIssues(ctx context.Context, tenantID, integrationID shared.ID, site string, issues []ChangedIssue) ([]LinkedIssue, error)
	// State is the connection's reading state for the console.
	State(ctx context.Context, tenantID, integrationID shared.ID) (*ReadState, error)

	// ClaimDue leases up to limit reads that are due, to this replica only.
	ClaimDue(ctx context.Context, limit int, lease time.Duration) ([]ChangeRead, error)
	// FinishRead stores a round's result. It changes nothing when the lease
	// was lost or the switch was turned on again meanwhile.
	FinishRead(ctx context.Context, r ChangeRead, res ReadResult) error
	// Purge deletes records older than ChangeRetention.
	Purge(ctx context.Context) (int64, error)
}

// ChangeOutcome says why a status move was recorded and not applied. The
// timeline shows it, so nobody wonders where the move went.
type ChangeOutcome struct {
	// Own: the platform made the move itself.
	Own bool
	// Later is the move that came after this one and counts instead.
	Later *LaterMove
}

// LaterMove is a newer move of the same ticket. To and By are empty when
// only its time is known.
type LaterMove struct {
	To, By string
	At     time.Time
	// Own: the platform made it.
	Own bool
}

// SetChangeStore wires the store of ticket changes. Without it a delivery is
// applied as it comes and nothing is read (tests).
func (s *SyncService) SetChangeStore(st ChangeStore) { s.changes = st }

// ChangeRetention is how long handled changes are kept.
const ChangeRetention = 30 * 24 * time.Hour

// HandleDelivery handles one verified webhook message of a connection. With
// the switch off only its time is remembered.
func (s *SyncService) HandleDelivery(ctx context.Context, tenantID, integrationID shared.ID, p WebhookPayload) error {
	if s.changes == nil {
		return s.applyChange(ctx, tenantID, integrationID, p)
	}
	on, err := s.changes.FollowsTicket(ctx, tenantID, integrationID)
	if err != nil {
		return fmt.Errorf("read the connection's switch: %w", err)
	}
	if err := s.changes.RecordMessage(ctx, tenantID, integrationID, on); err != nil {
		return fmt.Errorf("remember the message: %w", err)
	}
	if !on {
		return nil
	}
	issueID := strings.TrimSpace(p.Issue.ID)
	if p.Changelog == nil || p.Changelog.ID == "" || issueID == "" || len(issueID) > 64 || !hasReadField(p.Changelog.Items) {
		return s.applyChange(ctx, tenantID, integrationID, p)
	}

	// Nothing is kept of a ticket this connection does not link.
	mapping, err := s.mappingFor(ctx, tenantID, integrationID)
	if err != nil && !errors.Is(err, ErrNoTicketingIntegration) {
		return fmt.Errorf("load the connection's mapping: %w", err)
	}
	linked, err := s.changes.LinkedIssues(ctx, tenantID, integrationID, mapping.SiteURL,
		[]ChangedIssue{{ID: issueID, Key: strings.ToUpper(strings.TrimSpace(p.Issue.Key))}})
	if err != nil {
		return fmt.Errorf("find the linked ticket: %w", err)
	}
	if len(linked) == 0 {
		return s.applyChange(ctx, tenantID, integrationID, p)
	}
	return s.handleLinkedEntry(ctx, tenantID, integrationID, issueID, p)
}

// handleLinkedEntry applies a message about a linked ticket's history entry
// once, and not when a newer move already counts.
func (s *SyncService) handleLinkedEntry(ctx context.Context, tenantID, integrationID shared.ID, issueID string, p WebhookPayload) error {
	unlock, err := s.changes.LockIssue(ctx, tenantID, integrationID, issueID)
	if err != nil {
		return err
	}
	defer unlock()
	handled, err := s.changes.Handled(ctx, tenantID, integrationID, issueID)
	if err != nil {
		return fmt.Errorf("read the handled changes: %w", err)
	}
	at := time.UnixMilli(p.Timestamp).UTC()
	entry := handledEntry(safetext.SingleLine(p.Changelog.ID, 64), at, p.Changelog.Items)
	var newer *HandledChange // the latest move handled after this one
	newerEntry := false
	for _, h := range handled {
		if !h.isEntry() {
			continue
		}
		if h.ID == entry.ID {
			return nil
		}
		if h.At.After(at) {
			newerEntry = true
			if h.Kind == ChangeMove && (newer == nil || h.At.After(newer.At)) {
				newer = &h
			}
		}
	}
	ours, err := s.isOwnMove(ctx, tenantID, integrationID, p)
	if err != nil {
		return err
	}
	switch {
	case ours:
		p.Outcome = &ChangeOutcome{Own: true}
	case newer != nil && entry.Kind == ChangeMove:
		own, err := s.changes.WasOwnMove(ctx, tenantID, integrationID, newer.ID)
		if err != nil {
			return err
		}
		p.Outcome = &ChangeOutcome{Later: &LaterMove{At: newer.At, Own: own}}
	}
	if err := s.applyChange(ctx, tenantID, integrationID, p); err != nil {
		return err
	}
	if newerEntry && hasField(p.Changelog.Items, issueFieldAssignee) {
		// The links ignore an assignee older than their last change. Reading
		// finds this entry again and stores the latest assignee.
		return nil
	}
	if err := s.changes.MarkHandled(ctx, tenantID, integrationID, issueID, entry); err != nil {
		return fmt.Errorf("store the handled change: %w", err)
	}
	return nil
}

// Issue fields as Jira names them in a history entry.
const (
	issueFieldStatus     = "status"
	issueFieldResolution = "resolution"
	issueFieldAssignee   = "assignee"
	issueFieldType       = "issuetype"
	// issueNameKey is the name inside a status or a resolution.
	issueNameKey = "name"
)

// readFields are the history fields that reading asks for; a webhook message
// about any other field has no entry to compare with.
var readFields = []string{issueFieldStatus, issueFieldResolution, issueFieldAssignee} //nolint:gochecknoglobals // constant

// handledEntry is the record of a history entry.
func handledEntry(id string, at time.Time, items []ChangeItem) HandledChange {
	kind := ChangeField
	if hasField(items, issueFieldStatus) {
		kind = ChangeMove
	}
	return HandledChange{Kind: kind, ID: id, At: at}
}

func (h HandledChange) isEntry() bool { return h.Kind == ChangeMove || h.Kind == ChangeField }

func hasField(items []ChangeItem, field string) bool {
	return slices.ContainsFunc(items, func(it ChangeItem) bool { return strings.EqualFold(it.Field, field) })
}

func hasReadField(items []ChangeItem) bool {
	return slices.ContainsFunc(readFields, func(f string) bool { return hasField(items, f) })
}

// applyChange records a change on the ticket's links and timelines and runs
// the inbound rules on it, unless its outcome says that it does not count.
func (s *SyncService) applyChange(ctx context.Context, tenantID, integrationID shared.ID, p WebhookPayload) error {
	if err := s.RecordExternalChange(ctx, tenantID, integrationID, p); err != nil {
		return err
	}
	// Comments (when the project's profile imports them) and status changes
	// go into the timelines of the ticket's findings, once each.
	if _, err := s.RecordTrackerHistory(ctx, tenantID, integrationID, p); err != nil {
		return err
	}
	if p.Outcome != nil {
		return nil
	}
	return s.HandleJiraWebhook(ctx, tenantID, integrationID, p)
}

// isOwnMove reports whether the change is a status move the platform made
// itself: made by the connection's account (when that is known) and matching
// a recorded move that is not used up. Anything else is a person's move, also
// with the same account.
func (s *SyncService) isOwnMove(ctx context.Context, tenantID, integrationID shared.ID, p WebhookPayload) (bool, error) {
	if p.Changelog == nil {
		return false, nil
	}
	i := slices.IndexFunc(p.Changelog.Items, func(it ChangeItem) bool { return strings.EqualFold(it.Field, issueFieldStatus) })
	if i < 0 {
		return false, nil
	}
	account, err := s.changes.OwnAccount(ctx, tenantID, integrationID)
	if err != nil {
		return false, fmt.Errorf("read the connection's account: %w", err)
	}
	if account != "" && account != p.User.ID() {
		return false, nil
	}
	it := p.Changelog.Items[i]
	ours, err := s.changes.MatchMove(ctx, OwnMove{
		TenantID: tenantID, IntegrationID: integrationID, IssueKey: strings.ToUpper(strings.TrimSpace(p.Issue.Key)),
		From: ticketmap.WorkflowStatus{ID: it.From, Name: it.FromString}, To: ticketmap.WorkflowStatus{ID: it.To, Name: it.ToString},
	}, safetext.SingleLine(p.Changelog.ID, 64))
	if err != nil {
		return false, fmt.Errorf("compare with our own moves: %w", err)
	}
	return ours, nil
}

// recordOwnMove stores a move before it is sent. The returned func takes the
// answer: success completes the record, a clear refusal removes it, anything
// else (a lost answer) leaves it open so the entry is still recognized.
// Failing to store never stops the move: its entry is then applied like a
// person's, which finds the finding already there.
func (s *SyncService) recordOwnMove(ctx context.Context, m OwnMove) func(error) {
	nothing := func(error) {}
	if s.changes == nil || m.IntegrationID.IsZero() {
		return nothing
	}
	m.IssueKey = strings.ToUpper(strings.TrimSpace(m.IssueKey))
	// The tracker does not name the comment of a move: it stays without an id.
	said := s.recordOwnComment(ctx, m.TenantID, m.IntegrationID, m.IssueKey, m.Comment)
	id, err := s.changes.RecordMove(ctx, m)
	if err != nil {
		s.logger.Warn("jira: our own move was not recorded", "issue_key", logger.SanitizeValue(m.IssueKey), "error", err)
		return func(answer error) { said("", answer) }
	}
	return func(answer error) {
		said("", answer)
		// Not the job's context: it may have ended with the answer.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var derr error
		switch {
		case answer == nil:
			derr = s.changes.ConfirmMove(dctx, m.TenantID, id)
		case errors.Is(answer, ErrNoMatchingTransition) || isPermanent(answer) || clearlyRefused(answer):
			derr = s.changes.DropMove(dctx, m.TenantID, id)
		}
		if derr != nil {
			s.logger.Warn("jira: our own move was not completed", "issue_key", logger.SanitizeValue(m.IssueKey), "error", derr)
		}
	}
}

// clearlyRefused reports a 4xx answer: the tracker did nothing.
func clearlyRefused(err error) bool {
	st := trackerStatus(err)
	return st >= 400 && st < 500
}

// How long a recorded move of ours can still be matched: an open one (the
// answer was lost) for OwnMoveOpenFor, a completed one for OwnMoveKeptFor.
const (
	OwnMoveOpenFor = time.Hour
	OwnMoveKeptFor = 24 * time.Hour
)
