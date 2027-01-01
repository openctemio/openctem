// Package aiaccess answers who can use AI in an organization and changes it
// (docs/specs/ai-access-list.md).
package aiaccess

import (
	"context"
	"errors"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrRequired refuses somebody who is not on the list of who can use AI.
var ErrRequired = fmt.Errorf("%w: you are not on the list of people who can use AI in this organization", shared.ErrForbidden)

// ErrOwnerRequired is ErrRequired for a service account: the person accountable
// for it is not on the list, or not a member any more.
var ErrOwnerRequired = fmt.Errorf("%w: a service account counts by the person responsible for it", ErrRequired)

var errNotWired = errors.New("the list of who can use AI is not available")

// MovedError refuses a change of everything a search finds when that is no
// longer the number the person confirmed.
type MovedError struct{ Now int }

func (e *MovedError) Error() string {
	return fmt.Sprintf("the search finds %d now", e.Now)
}

// Unwrap makes it a conflict.
func (e *MovedError) Unwrap() error { return shared.ErrConflict }

// Auditor records what was done.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Work is what the AI still has to do for people.
type Work interface {
	// WithdrawAll takes back what the person asked for and has not started.
	WithdrawAll(ctx context.Context, tenant, person shared.ID) (int, error)
	// WakeHeld lets work start that waits because nobody could use AI.
	WakeHeld(ctx context.Context, tenant shared.ID, reason string) error
}

// Service is the list of who can use AI.
type Service struct {
	repo   aiaccess.Repository
	work   Work
	audit  Auditor
	logger *logger.Logger
}

// NewService creates the service.
func NewService(repo aiaccess.Repository, auditor Auditor, log *logger.Logger) *Service {
	return &Service{repo: repo, audit: auditor, logger: log.With("service", "ai-access")}
}

// SetWork wires the waiting work of the AI. Without it, work of somebody taken
// off the list waits until its turn and is then refused.
func (s *Service) SetWork(w Work) { s.work = w }

// Require refuses the person (ErrRequired) unless the list gives them at least
// this level now.
//
// SECURITY: it reads the list, never the permission check, which owners and
// administrators pass. A list that cannot be read refuses.
func (s *Service) Require(ctx context.Context, tenant, person shared.ID, need aiaccess.Level) error {
	h, err := s.held(ctx, tenant, person)
	switch {
	case err != nil:
		return err
	case h.Level.Covers(need):
		return nil
	case h.ByOwner:
		return ErrOwnerRequired
	}
	return ErrRequired
}

// LevelOf is how far the person may use AI now; for a service account, how far
// the person accountable for it may.
func (s *Service) LevelOf(ctx context.Context, tenant, person shared.ID) (aiaccess.Level, error) {
	h, err := s.held(ctx, tenant, person)
	return h.Level, err
}

func (s *Service) held(ctx context.Context, tenant, person shared.ID) (aiaccess.Held, error) {
	if s == nil || s.repo == nil {
		return aiaccess.Held{}, errNotWired
	}
	if person.IsZero() {
		return aiaccess.Held{}, nil
	}
	return s.repo.LevelOf(ctx, tenant, person)
}

// Givers names up to three people who can give AI.
func (s *Service) Givers(ctx context.Context, tenant shared.ID) ([]string, error) {
	return s.repo.Givers(ctx, tenant)
}

// List is one page of the list.
func (s *Service) List(ctx context.Context, tenant shared.ID, f aiaccess.Filter) (aiaccess.Page, error) {
	return s.repo.List(ctx, tenant, f)
}

// Candidates are the people and groups an administrator can choose from, on the
// list or not.
func (s *Service) Candidates(ctx context.Context, tenant shared.ID, search string) ([]aiaccess.Entry, int, error) {
	return s.repo.Candidates(ctx, tenant, search, candidatesAtOnce)
}

// candidatesAtOnce bounds one answer of the picker: a longer one is searched, not
// scrolled.
const candidatesAtOnce = 50

// Lately is who used AI in the last 30 days and cannot use it now: the people an
// administrator probably wants to choose first.
func (s *Service) Lately(ctx context.Context, tenant shared.ID) ([]aiaccess.Entry, error) {
	return s.repo.Lately(ctx, tenant)
}

// NotListed is who may give findings to AI by their role, or holds this role, and
// is not on the list. The caller has checked the permission to change the list.
func (s *Service) NotListed(ctx context.Context, tenant shared.ID, role *shared.ID) (aiaccess.NotListed, error) {
	return s.repo.NotListed(ctx, tenant, role)
}

// ChangeInput gives Level to the subjects Who, or to everything Matching finds
// when that is still Expected many. None takes them off the list.
type ChangeInput struct {
	Level    aiaccess.Level
	Who      []aiaccess.Subject
	Matching *aiaccess.Filter
	Expected int
}

// Change applies the input, all or none, and returns how many changed. The
// caller has checked the permission; what somebody who is no owner or administrator
// may change with it, the repository checks where it writes.
func (s *Service) Change(ctx context.Context, actx auditapp.AuditContext, in ChangeInput) (int, error) {
	tenant, err := shared.IDFromString(actx.TenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid organization", shared.ErrValidation)
	}
	actor, err := shared.IDFromString(actx.ActorID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid actor", shared.ErrValidation)
	}
	if (in.Matching != nil) == (len(in.Who) > 0) {
		return 0, fmt.Errorf("%w: name the people and groups, or what to search for", shared.ErrValidation)
	}
	who := in.Who
	if in.Matching != nil {
		if who, err = s.repo.Matching(ctx, tenant, *in.Matching); err != nil {
			return 0, err
		}
	}
	if len(who) > aiaccess.MaxAtOnce {
		return 0, fmt.Errorf("%w: choose at most %d people and groups at once", shared.ErrValidation, aiaccess.MaxAtOnce)
	}
	if in.Matching != nil && len(who) != in.Expected {
		return 0, &MovedError{Now: len(who)}
	}
	if len(who) == 0 {
		return 0, nil
	}
	changed, err := s.repo.Set(ctx, tenant, &actor, in.Level, who)
	if err != nil {
		return 0, err
	}
	for _, c := range changed {
		s.record(ctx, actx, c, in.Level)
	}
	s.follow(ctx, tenant, in.Level, changed)
	return len(changed), nil
}

// follow takes back what waits for the people taken off who have no other way to
// AI left, and wakes what waited for somebody given AI. The list is what counts:
// a failure here is logged, and the worker asks the list again before each run.
func (s *Service) follow(ctx context.Context, tenant shared.ID, now aiaccess.Level, changed []aiaccess.Change) {
	if s.work == nil || len(changed) == 0 {
		return
	}
	if now != aiaccess.None {
		if err := s.work.WakeHeld(ctx, tenant, aitriage.WaitNoAIAccess); err != nil {
			s.logger.Error("waiting AI work not woken", "error", err)
		}
		return
	}
	subjects := make([]aiaccess.Subject, len(changed))
	for i, c := range changed {
		subjects[i] = c.Subject
	}
	people, err := s.repo.WithoutAI(ctx, tenant, subjects)
	if err != nil {
		s.logger.Error("waiting AI work not taken back", "error", err)
		return
	}
	for _, p := range people {
		if _, err := s.work.WithdrawAll(ctx, tenant, p); err != nil {
			s.logger.Error("waiting AI work not taken back", "error", err, "user_id", p.String())
		}
	}
}

// record writes who may use AI now and who could before.
func (s *Service) record(ctx context.Context, actx auditapp.AuditContext, c aiaccess.Change, now aiaccess.Level) {
	action, did := audit.ActionRoleAssigned, "can use AI"
	if now == aiaccess.None {
		action, did = audit.ActionRoleUnassigned, "can no longer use AI through an entry of its own"
	}
	kind := audit.ResourceTypeUser
	if c.Subject.Kind == aiaccess.KindGroup {
		kind = audit.ResourceTypeGroup
	}
	event := auditapp.NewSuccessEvent(action, kind, c.Subject.ID.String()).
		WithResourceName(c.Name).
		WithMessage(fmt.Sprintf("%s %s", c.Name, did)).
		WithChanges(audit.NewChanges().Set("ai_access", string(c.Before), string(now))).
		WithSeverity(audit.SeverityHigh)
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.logger.Error("change of who can use AI not recorded", "error", err, "resource_id", c.Subject.ID.String())
	}
}
