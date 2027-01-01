package scanpolicy

// The hold on organizations whose scan approval the platform forced off
// (docs/architecture/scan-approval.md). The platform can no longer lower an
// owner's choice, so on the upgrade the choice of those organizations would
// have applied at once and stopped scans nobody expected to stop. Instead they
// stay Off for 14 days (tenants.scan_approval_held_until, set by the
// migration), every owner is told at the start and again three days before the
// end, and an owner may end the hold at any time by saving the mode.
//
// Threat model: a hold only ever keeps an organization at Off, or at the least
// mode the platform set, and only until the stored time. Nothing in the
// product starts or extends one. The time is compared on every read, so a hold
// ends also when no controller runs, and a hold that cannot be read is an
// error, which the callers treat as the strictest answer.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// holdLastNotice is how long before the end the owners are told again.
const holdLastNotice = 3 * 24 * time.Hour

// scanApprovalPage is where an owner sees and ends the hold.
const scanApprovalPage = "/settings/scanning/scan-approval"

// Hold is one organization's hold.
type Hold struct {
	TenantID shared.ID
	Until    time.Time
	// Notices is how many of the two notices every owner got.
	Notices int
	// Told is who got the notice that is being sent, and how (holdTold).
	Told []string
}

// The two ways an owner is told.
const (
	holdByApp  = "app"
	holdByMail = "mail"
)

// holdTold is the record that one owner got one notice in one way.
func holdTold(notice int, channel string, owner shared.ID) string {
	return fmt.Sprintf("%d:%s:%s", notice, channel, owner)
}

// HoldStore keeps the holds (tenants.scan_approval_held_until).
type HoldStore interface {
	// GetHold returns when the organization's hold ends (nil: no hold).
	GetHold(ctx context.Context, tenantID shared.ID) (*time.Time, error)
	ListHolds(ctx context.Context) ([]Hold, error)
	// SaveHoldNotices stores how many notices every owner got and who got
	// the one that is being sent.
	SaveHoldNotices(ctx context.Context, tenantID shared.ID, notices int, told []string) error
	ClearHold(ctx context.Context, tenantID shared.ID) error
}

// HoldOwners lists an organization's active owners.
type HoldOwners interface {
	ListActiveOwners(ctx context.Context, tenantID shared.ID) ([]ssochange.OwnerContact, error)
}

// HoldInApp delivers an in-app notice.
type HoldInApp interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// HoldMailer emails an owner about the hold. The delivery is asynchronous: an
// error means that no delivery was started.
type HoldMailer interface {
	NotifyScanApprovalHold(ctx context.Context, tenantID shared.ID, ownerEmail, ownerName string, mode scangov.Mode, until time.Time, last bool) error
}

// HoldAuditor writes the organization's own audit log.
type HoldAuditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// SetHoldNotices wires who is told about a hold and where its end is
// recorded. mail may be nil.
func (s *Service) SetHoldNotices(owners HoldOwners, inApp HoldInApp, mail HoldMailer, audit HoldAuditor) {
	s.holdOwners, s.holdInApp, s.holdMail, s.holdAudit = owners, inApp, mail, audit
}

func (s *Service) holds() HoldStore {
	st, _ := s.repo.(HoldStore)
	return st
}

// HeldUntil returns when the owner's choice applies again (nil: it applies
// now).
func (s *Service) HeldUntil(ctx context.Context, tenantID shared.ID) (*time.Time, error) {
	st := s.holds()
	if st == nil {
		return nil, nil
	}
	until, err := st.GetHold(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read scan approval hold: %w", err)
	}
	if until == nil || !s.now().Before(*until) {
		return nil, nil
	}
	return until, nil
}

// ReleaseHold ends the organization's hold: its owner chose a mode.
func (s *Service) ReleaseHold(ctx context.Context, tenantID shared.ID) error {
	st := s.holds()
	if st == nil {
		return nil
	}
	return st.ClearHold(ctx, tenantID)
}

// HandleHolds tells the owners of the held organizations and closes the holds
// that ended. One organization's failure is logged and does not stop the
// others; it is tried again at the next run. It returns how many it handled.
func (s *Service) HandleHolds(ctx context.Context) (int, error) {
	st := s.holds()
	if st == nil {
		return 0, nil
	}
	holds, err := st.ListHolds(ctx)
	if err != nil {
		return 0, fmt.Errorf("list scan approval holds: %w", err)
	}
	done := 0
	for _, h := range holds {
		acted, err := s.settleHold(ctx, st, h)
		if err != nil {
			s.log.Warn("scan approval hold", "tenant_id", h.TenantID.String(), "error", logger.SanitizeError(err))
			continue
		}
		if acted {
			done++
		}
	}
	return done, nil
}

func (s *Service) settleHold(ctx context.Context, st HoldStore, h Hold) (bool, error) {
	policy, _, err := s.Policy(ctx, h.TenantID)
	if err != nil {
		return false, err
	}
	chosen, err := s.ownersChoice(ctx, h.TenantID)
	if err != nil {
		return false, err
	}
	held, _ := scangov.Effective(scangov.ModeOff, policy)
	next, _ := scangov.Effective(chosen, policy)
	if held == next {
		// The hold changes nothing (any more).
		return true, st.ClearHold(ctx, h.TenantID)
	}
	left := h.Until.Sub(s.now())
	if left <= 0 {
		return true, s.commitCeilings(ctx, h.TenantID, held, next, func() error {
			if err := s.recordHoldEnd(ctx, h.TenantID, held, next); err != nil {
				return err
			}
			return st.ClearHold(ctx, h.TenantID)
		})
	}
	due := 1
	if left <= holdLastNotice {
		due = 2
	}
	if h.Notices >= due {
		return false, nil
	}
	if err := s.tellHeldOwners(ctx, st, &h, next, due); err != nil {
		return false, err
	}
	return true, st.SaveHoldNotices(ctx, h.TenantID, due, nil)
}

// tellHeldOwners tells every active owner in the app and by e-mail. Each owner
// and each way stands alone: one that fails does not stop the others, and only
// what failed is sent again at the next run. An error means that something is
// left to send.
func (s *Service) tellHeldOwners(ctx context.Context, st HoldStore, h *Hold, next scangov.Mode, notice int) error {
	if s.holdOwners == nil || s.holdInApp == nil {
		return errors.New("the notices of a scan approval hold are not wired")
	}
	owners, err := s.holdOwners.ListActiveOwners(ctx, h.TenantID)
	if err != nil {
		return err
	}
	if len(owners) == 0 {
		return errors.New("no active owner to tell")
	}
	note, last := holdNote(*h, next, notice == 2), notice == 2
	var failed []error
	for _, o := range owners {
		id := o.UserID
		if err := s.tellOnce(ctx, st, h, holdTold(notice, holdByApp, id), func() error {
			n := note
			n.AudienceID = &id
			return s.holdInApp.Notify(ctx, n)
		}); err != nil {
			failed = append(failed, fmt.Errorf("tell an owner in the app: %w", err))
		}
		if s.holdMail == nil || o.Email == "" {
			continue
		}
		if err := s.tellOnce(ctx, st, h, holdTold(notice, holdByMail, id), func() error {
			return s.holdMail.NotifyScanApprovalHold(ctx, h.TenantID, o.Email, o.Name, next, h.Until, last)
		}); err != nil {
			failed = append(failed, fmt.Errorf("tell an owner by e-mail: %w", err))
		}
	}
	return errors.Join(failed...)
}

// tellOnce sends one notice unless it was sent. It is recorded first and the
// record is taken back when the sending fails: a record that cannot be stored
// stops the notice, instead of sending it again at every run.
func (s *Service) tellOnce(ctx context.Context, st HoldStore, h *Hold, key string, send func() error) error {
	if slices.Contains(h.Told, key) {
		return nil
	}
	before := h.Told
	told := append(slices.Clone(before), key)
	if err := st.SaveHoldNotices(ctx, h.TenantID, h.Notices, told); err != nil {
		return err
	}
	h.Told = told
	if err := send(); err != nil {
		h.Told = before
		// Also when the run is being stopped, or the notice would be lost.
		undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, st.SaveHoldNotices(undo, h.TenantID, h.Notices, before))
	}
	return nil
}

// holdNote is the in-app notice, without its reader.
func holdNote(h Hold, next scangov.Mode, last bool) notificationdom.NotificationParams {
	day := h.Until.UTC().Format("2006-01-02")
	code, title := "scanpolicy.hold_started", "Scan approval applies again soon"
	body := fmt.Sprintf("Your platform administrator can no longer keep scan approval off. From %s, the setting your organization chose applies again. It is %s. To use it now, open the scan approval settings.",
		day, describeMode(next))
	if last {
		code, title = "scanpolicy.hold_ends_soon", "Your scan approval choice applies soon"
		body = fmt.Sprintf("From %s, the scan approval setting your organization chose applies. It is %s. To use it now or to choose another one, open the scan approval settings.",
			day, describeMode(next))
	}
	return notificationdom.NotificationParams{
		TenantID: h.TenantID, Audience: notificationdom.AudienceUser,
		NotificationType: notificationdom.TypeSystemAlert,
		Title:            title, Body: body,
		Message:      notificationdom.Msg(code, "mode", modeMessage(next), "applies_at", h.Until.UTC().Format(time.RFC3339)),
		Severity:     notificationdom.SeverityHigh,
		ResourceType: "scan_approval", URL: scanApprovalPage,
	}
}

// recordHoldEnd writes to the organization's audit log that its own choice
// applies again.
func (s *Service) recordHoldEnd(ctx context.Context, tenantID shared.ID, before, after scangov.Mode) error {
	if s.holdAudit == nil {
		return errors.New("the audit log of a scan approval hold is not wired")
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionScanGovernanceModeChanged, auditdom.ResourceTypeTenant, tenantID.String()).
		WithMessage("The scan approval mode the organization chose applies again: the platform no longer keeps it off").
		WithSeverity(auditdom.SeverityHigh).
		WithMetadata("actor", "system").
		WithMetadata("in_effect_before", string(before)).
		WithMetadata("in_effect_after", string(after))
	return s.holdAudit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, ev)
}
