// Package controllowering ends an organization's notice period for
// compensating controls: it tells the owners and administrators, and at the
// end date (or when one of them applies it early) queues the open findings to
// be ranked without the old step down
// (docs/specs/compensating-controls-and-priority.md).
package controllowering

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// ReminderLead is how long before the end date the reminder goes out.
const ReminderLead = 7 * 24 * time.Hour

// tenantsPerRun bounds one run; the rest is picked up an hour later.
const tenantsPerRun = 100

// State is one organization's notice period.
type State struct {
	// EndsAt is nil for an organization that never had the old rule.
	EndsAt    *time.Time
	AppliedAt *time.Time
}

// Pending reports whether the organization is still in its notice period.
func (s State) Pending(now time.Time) bool {
	return s.EndsAt != nil && s.AppliedAt == nil && now.Before(*s.EndsAt)
}

// Repository stores the notice period. Every claim is a compare-and-swap, so
// two servers never both act.
type Repository interface {
	State(ctx context.Context, tenantID shared.ID) (State, error)
	// ListToNotify answers the organizations owed the first notice or the
	// reminder.
	ListToNotify(ctx context.Context, now time.Time, lead time.Duration, limit int) ([]shared.ID, error)
	// ClaimNotice marks the first notice and, in the same transaction, queues
	// the findings when a leaked secret was ranked by the old rule.
	ClaimNotice(ctx context.Context, tenantID shared.ID, now time.Time) (bool, error)
	ClaimReminder(ctx context.Context, tenantID shared.ID, now time.Time, lead time.Duration) (bool, error)
	ListDue(ctx context.Context, now time.Time, limit int) ([]shared.ID, error)
	// Apply records the change and queues the open findings, once. force ends
	// the notice period now. False: nothing to do.
	Apply(ctx context.Context, tenantID shared.ID, now time.Time, force bool) (bool, error)
	Admins(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// Previewer counts what the end of the notice period does.
type Previewer interface {
	PreviewControlLowering(ctx context.Context, tenantID shared.ID, deadline findingapp.DeadlineFor) (*findingapp.ControlLoweringImpact, error)
}

// Deadlines answers the organization's SLA windows for the counts.
type Deadlines func(ctx context.Context, tenantID shared.ID) findingapp.DeadlineFor

// Notifier sends an in-app notice to one user.
type Notifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// Service runs the notice period.
type Service struct {
	repo      Repository
	preview   Previewer
	deadlines Deadlines
	notifier  Notifier
	logger    *logger.Logger
}

// NewService wires the service. A nil notifier sends no notices.
func NewService(repo Repository, preview Previewer, deadlines Deadlines, notifier Notifier, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, preview: preview, deadlines: deadlines, notifier: notifier,
		logger: log.With("service", "control-lowering")}
}

// State returns the organization's notice period.
func (s *Service) State(ctx context.Context, tenantID shared.ID) (State, error) {
	return s.repo.State(ctx, tenantID)
}

// Impact counts what the end of the notice period does to the open findings.
func (s *Service) Impact(ctx context.Context, tenantID shared.ID) (*findingapp.ControlLoweringImpact, error) {
	var deadline findingapp.DeadlineFor
	if s.deadlines != nil {
		deadline = s.deadlines(ctx, tenantID)
	}
	return s.preview.PreviewControlLowering(ctx, tenantID, deadline)
}

// ApplyNow ends the notice period of one organization. It is idempotent: a
// second call changes nothing and answers false.
func (s *Service) ApplyNow(ctx context.Context, tenantID shared.ID) (bool, error) {
	return s.repo.Apply(ctx, tenantID, time.Now().UTC(), true)
}

// Run sends the notices that are due and applies the changes whose date has
// passed. It answers how many organizations it acted on.
func (s *Service) Run(ctx context.Context, now time.Time) (int, error) {
	acted := 0
	var errs []error
	toNotify, err := s.repo.ListToNotify(ctx, now, ReminderLead, tenantsPerRun)
	if err != nil {
		errs = append(errs, err)
	}
	for _, tenantID := range toNotify {
		sent, err := s.notify(ctx, tenantID, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("notice for %s: %w", tenantID, err))
		} else if sent {
			acted++
		}
	}
	due, err := s.repo.ListDue(ctx, now, tenantsPerRun)
	if err != nil {
		errs = append(errs, err)
	}
	for _, tenantID := range due {
		applied, err := s.repo.Apply(ctx, tenantID, now, false)
		if err != nil {
			errs = append(errs, fmt.Errorf("apply for %s: %w", tenantID, err))
		} else if applied {
			acted++
		}
	}
	return acted, errors.Join(errs...)
}

// notify sends the first notice, or the reminder, to the organization's
// owners and administrators. The counts are read first, so a failed count
// leaves the notice to the next run.
func (s *Service) notify(ctx context.Context, tenantID shared.ID, now time.Time) (bool, error) {
	if s.notifier == nil {
		return false, nil
	}
	state, err := s.repo.State(ctx, tenantID)
	if err != nil || !state.Pending(now) {
		return false, err
	}
	impact, err := s.Impact(ctx, tenantID)
	if err != nil {
		return false, err
	}
	admins, err := s.repo.Admins(ctx, tenantID)
	if err != nil {
		return false, err
	}
	claimed, err := s.repo.ClaimNotice(ctx, tenantID, now)
	if err != nil {
		return false, err
	}
	if !claimed {
		if claimed, err = s.repo.ClaimReminder(ctx, tenantID, now, ReminderLead); err != nil || !claimed {
			return false, err
		}
	}
	for _, id := range admins {
		if err := s.notifier.Notify(ctx, noticeFor(tenantID, id, *state.EndsAt, *impact)); err != nil {
			s.logger.Warn("control lowering notice", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	return true, nil
}

func noticeFor(tenantID, userID shared.ID, ends time.Time, impact findingapp.ControlLoweringImpact) notificationdom.NotificationParams {
	body := []string{
		fmt.Sprintf("From %s, compensating controls no longer lower finding priority.", notifymsg.Date(ends)),
		fmt.Sprintf("%s will move up, %s to P0 and %s to P1.",
			notifymsg.Counted(impact.Raised, "open finding", "open findings"),
			notifymsg.Count(impact.ToP0), notifymsg.Count(impact.ToP1)),
		"Their due dates may come closer. None becomes overdue at once.",
	}
	return notificationdom.NotificationParams{
		TenantID:         tenantID,
		Audience:         notificationdom.AudienceUser,
		AudienceID:       &userID,
		NotificationType: notificationdom.TypeSystemAlert,
		Title:            "Compensating controls will stop lowering priority",
		Body:             strings.Join(body, " "),
		Message: notificationdom.Msg("control_lowering.notice", "ends_at", ends.UTC().Format(time.RFC3339),
			"count", impact.Raised, "to_p0", impact.ToP0, "to_p1", impact.ToP1),
		Severity: notificationdom.SeverityMedium,
		URL:      "/controls",
	}
}
