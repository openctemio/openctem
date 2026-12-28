package jira

// Comments the platform posts on a ticket. They come back like any comment,
// by webhook or by reading, and must not be copied into the finding's
// timeline as somebody's words "From Jira": the timeline already has what
// they report (docs/architecture/ticketing-integration.md, "Our own
// comments").

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// OwnComment is a comment the platform is about to post on a ticket.
type OwnComment struct {
	TenantID, IntegrationID shared.ID
	IssueKey                string
	// TextHash is commentHash of the text.
	TextHash string
}

// CommentMatch says whether a comment that came in is one of ours.
type CommentMatch struct {
	Own bool
	// SameText: it still says what was sent. False after an edit in the
	// tracker, which is news.
	SameText bool
}

// commentHash identifies a text by its letters and digits: a tracker changes
// line breaks and leaves out the escapes of its markup, never the words.
func commentHash(text string) string {
	sum := sha256.Sum256([]byte(strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, text)))
	return hex.EncodeToString(sum[:])
}

// postComment posts a comment and remembers it as ours by the id the tracker
// gives it. integrationID is the connection when the client does not name one.
func (s *SyncService) postComment(ctx context.Context, client Client, tenantID, integrationID shared.ID, issueKey, body string) error {
	if ii, ok := client.(IssueIdentifier); ok {
		integrationID = ii.IntegrationID()
	}
	answered := s.recordOwnComment(ctx, tenantID, integrationID, issueKey, body)
	id, err := client.AddComment(ctx, issueKey, body)
	answered(id, err)
	return err
}

// recordOwnComment stores a comment before it is sent, so that it is known
// even when the tracker's message overtakes its answer. The returned func
// takes the answer: the id completes the record, a clear refusal removes it,
// and without an id (a lost answer, a comment sent with a move) it stays
// open. Failing to store never stops the comment.
func (s *SyncService) recordOwnComment(ctx context.Context, tenantID, integrationID shared.ID, issueKey, body string) func(string, error) {
	nothing := func(string, error) {}
	if s.changes == nil || integrationID.IsZero() || strings.TrimSpace(body) == "" {
		return nothing
	}
	key := strings.ToUpper(strings.TrimSpace(issueKey))
	id, err := s.changes.RecordComment(ctx, OwnComment{TenantID: tenantID, IntegrationID: integrationID, IssueKey: key, TextHash: commentHash(body)})
	if err != nil {
		s.logger.Warn("jira: our own comment was not recorded", "issue_key", logger.SanitizeValue(key), "error", err)
		return nothing
	}
	return func(commentID string, answer error) {
		// Not the job's context: it may have ended with the answer.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var derr error
		switch {
		case answer == nil && commentID != "":
			derr = s.changes.ConfirmComment(dctx, tenantID, id, safetext.SingleLine(commentID, 64))
		case errors.Is(answer, ErrNoMatchingTransition) || isPermanent(answer) || clearlyRefused(answer):
			derr = s.changes.DropComment(dctx, tenantID, id)
		}
		if derr != nil {
			s.logger.Warn("jira: our own comment was not completed", "issue_key", logger.SanitizeValue(key), "error", derr)
		}
	}
}

// ownComment reports whether a comment that came in is one the platform
// posted: by the tracker's id, else (the id is not known yet) by the text of
// a comment sent to this ticket that no other comment has been matched to.
// The second way also needs the connection's account, when that is known.
func (s *SyncService) ownComment(ctx context.Context, in inboundRef, key string, c WebhookComment) (CommentMatch, error) {
	if s.changes == nil {
		return CommentMatch{}, nil
	}
	account, err := s.changes.OwnAccount(ctx, in.tenantID, in.integrationID)
	if err != nil {
		return CommentMatch{}, err
	}
	return s.changes.MatchComment(ctx, OwnComment{TenantID: in.tenantID, IntegrationID: in.integrationID, IssueKey: key,
		TextHash: commentHash(commentText(c.Body))}, safetext.SingleLine(c.ID, 64), account == "" || account == c.Author.ID())
}
