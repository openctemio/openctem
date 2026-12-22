// Package assistant is the in-product assistant: each person's private
// conversations and, later, the answers. Design and the permission rule:
// docs/architecture/ai-assistant.md.
//
// Security model for conversations:
//   - A conversation belongs to the person who started it in one tenant.
//     The tenant and the person always come from the authenticated session,
//     never from the request; the repository filters every statement on
//     both, so an administrator cannot read or delete another person's
//     conversations either. Another person's id answers not found.
//   - Deleting is the person's own act, audited (low) without content.
//   - Conversations expire after the organization's retention; the sweep
//     deletes them in batches.
package assistant

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SweepBatch is how many expired conversations one sweep deletes at most
// per round.
const SweepBatch = 1000

// sweepRounds bounds one sweep run (rounds × SweepBatch rows).
const sweepRounds = 20

// ConversationService lists and deletes a person's conversations.
type ConversationService struct {
	repo  assistantdom.Repository
	audit *auditapp.AuditService
	log   *logger.Logger
	now   func() time.Time
}

// NewConversationService creates the service.
func NewConversationService(repo assistantdom.Repository, auditSvc *auditapp.AuditService, log *logger.Logger) *ConversationService {
	if log == nil {
		log = logger.NewNop()
	}
	return &ConversationService{repo: repo, audit: auditSvc, log: log, now: time.Now}
}

// Caller is the person the service acts for, from the session.
type Caller struct {
	TenantID string
	UserID   string
}

func (c Caller) ids() (shared.ID, shared.ID, error) {
	tid, err := shared.IDFromString(c.TenantID)
	if err != nil {
		return shared.ID{}, shared.ID{}, fmt.Errorf("%w: invalid tenant", shared.ErrValidation)
	}
	uid, err := shared.IDFromString(c.UserID)
	if err != nil {
		return shared.ID{}, shared.ID{}, fmt.Errorf("%w: a signed-in person is required", shared.ErrValidation)
	}
	return tid, uid, nil
}

// List pages the caller's conversations, newest first.
func (s *ConversationService) List(ctx context.Context, c Caller, cursor string, limit int) (assistantdom.Page, error) {
	tid, uid, err := c.ids()
	if err != nil {
		return assistantdom.Page{}, err
	}
	return s.repo.ListConversations(ctx, tid, uid, cursor, limit)
}

// Delete deletes one of the caller's conversations.
func (s *ConversationService) Delete(ctx context.Context, c Caller, id string, actx auditapp.AuditContext) error {
	tid, uid, err := c.ids()
	if err != nil {
		return err
	}
	cid, err := shared.IDFromString(id)
	if err != nil {
		return assistantdom.ErrNotFound
	}
	if err := s.repo.DeleteConversation(ctx, tid, uid, cid); err != nil {
		return err
	}
	s.record(ctx, c, actx, 1, "Assistant conversation deleted")
	return nil
}

// DeleteAll deletes every conversation of the caller in the tenant.
func (s *ConversationService) DeleteAll(ctx context.Context, c Caller, actx auditapp.AuditContext) (int64, error) {
	tid, uid, err := c.ids()
	if err != nil {
		return 0, err
	}
	n, err := s.repo.DeleteAllConversations(ctx, tid, uid)
	if err != nil {
		return 0, err
	}
	s.record(ctx, c, actx, n, "All assistant conversations deleted")
	return n, nil
}

func (s *ConversationService) record(ctx context.Context, c Caller, actx auditapp.AuditContext, n int64, msg string) {
	if s.audit == nil {
		return
	}
	actx.TenantID = c.TenantID
	auditapp.RecordOrWarn(ctx, s.log, s.audit, actx,
		auditapp.NewSuccessEvent(audit.ActionAssistantConversationsDeleted, audit.ResourceTypeUser, c.UserID).
			WithMetadata("count", n).
			WithMessage(msg).
			WithSeverity(audit.SeverityLow))
}

// Purge deletes expired conversations of every tenant, in batches, and
// returns how many.
func (s *ConversationService) Purge(ctx context.Context) (int64, error) {
	var total int64
	for range sweepRounds {
		n, err := s.repo.DeleteExpired(ctx, s.now(), SweepBatch)
		total += n
		if err != nil {
			return total, err
		}
		if n < SweepBatch {
			break
		}
	}
	return total, nil
}
