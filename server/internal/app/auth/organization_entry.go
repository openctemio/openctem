package auth

import (
	"context"
	"errors"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// outcomeEntered is what EntryMarks keeps for a session that was let in; a
// refusal is kept under its code.
const outcomeEntered = "entered"

// entryRecordTimeout bounds the writes behind one entry. They run after the
// answer is decided and never change it.
const entryRecordTimeout = 5 * time.Second

// EntryMarks remembers what a session already did at an organization's door,
// so the organization's audit log has it once and not at every refresh.
type EntryMarks interface {
	// Mark keeps the outcome and reports whether it is new.
	Mark(ctx context.Context, sessionID, tenantID shared.ID, outcome string) (bool, error)
	// Unmark drops it again, when its audit entry could not be written.
	Unmark(ctx context.Context, sessionID, tenantID shared.ID, outcome string) error
}

// SetEntryMarks wires the memory behind organization.entered and
// organization.entry_refused; without it neither is written.
func (s *AuthService) SetEntryMarks(m EntryMarks) { s.entryMarks = m }

// recordEntered writes that the session entered the organization, the first
// time it does.
func (s *AuthService) recordEntered(ctx context.Context, sess *sessiondom.Session, u *userdom.User, tenantID string) {
	s.recordEntry(ctx, sess, u, tenantID, outcomeEntered,
		auditapp.NewSuccessEvent(auditdom.ActionOrganizationEntered, auditdom.ResourceTypeUser, u.ID().String()).
			WithMessage("Entered the organization"))
}

// recordEntryRefused writes that a sign-in rule of the organization refused
// one of its members: once for a session and a reason. An error that is not
// such a rule (a suspended organization, a failure to decide) writes nothing.
// The caller has checked the membership: what somebody else tries is not told
// to the organization.
func (s *AuthService) recordEntryRefused(ctx context.Context, sess *sessiondom.Session, u *userdom.User, tenantID string, err error) {
	var refusal *EntryRefusal
	if !errors.As(EntryRefusalFor(err), &refusal) {
		return
	}
	s.recordEntry(ctx, sess, u, tenantID, string(refusal.Code),
		auditapp.NewDeniedEvent(auditdom.ActionOrganizationEntryRefused, auditdom.ResourceTypeUser, u.ID().String(), string(refusal.Code)).
			WithSeverity(auditdom.SeverityMedium).
			WithMessage("A sign-in rule of the organization refused a member"))
}

func (s *AuthService) recordEntry(ctx context.Context, sess *sessiondom.Session, u *userdom.User, tenantID, outcome string, ev auditapp.AuditEvent) {
	if s.entryMarks == nil || s.auditService == nil {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	// The browser may leave as soon as it has its answer.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), entryRecordTimeout)
	defer cancel()
	first, err := s.entryMarks.Mark(ctx, sess.ID(), tid, outcome)
	if err != nil {
		s.logger.Error("organization entry was not recorded", "tenant_id", tid.String(), "error", logger.SanitizeError(err))
		return
	}
	if !first {
		return
	}
	ci := clientInfoFrom(ctx)
	if ci.UserAgent == "" {
		ci.UserAgent = sess.UserAgent()
	}
	err = s.auditService.LogEvent(ctx, auditapp.AuditContext{
		TenantID: tid.String(), ActorID: u.ID().String(), ActorEmail: u.Email(),
		ActorIP: ci.IP, UserAgent: ci.UserAgent, SessionID: sess.ID().String(),
	}, ev.WithResourceName(u.Email()).
		WithMetadata("method", s.entryMethod(ctx, sess, u.ID(), tid.String())))
	if err == nil {
		return
	}
	s.logger.Error("organization entry was not recorded", "tenant_id", tid.String(), "error", logger.SanitizeError(err))
	if err := s.entryMarks.Unmark(ctx, sess.ID(), tid, outcome); err != nil {
		s.logger.Error("organization entry will not be tried again", "tenant_id", tid.String(), "error", logger.SanitizeError(err))
	}
}

// entryMethodElsewhere is a sign-in through a provider that is not the
// organization's own. Its log does not say whose it is.
const entryMethodElsewhere = "other"

// entryMethod is how the person signed in, as this organization may know it.
// The rules count a sign-in made elsewhere as a password; the log does not
// claim that one was typed.
func (s *AuthService) entryMethod(ctx context.Context, sess *sessiondom.Session, userID shared.ID, tenantID string) string {
	m := s.authMethodAt(ctx, sess, userID, tenantID)
	if !m.IsFederated() && sess.AuthMethod().IsFederated() {
		return entryMethodElsewhere
	}
	return m.String()
}
