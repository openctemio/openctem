package asset

// Owner confirmation answers (docs/architecture/owner-confirmation.md): a
// listed owner, or someone who holds assets:write, says an asset is theirs
// ("mine") or is not theirs ("not_mine"). The answer never changes the
// owners: "not mine" only raises the asset for an administrator and tells the
// asset's user owners and the administrators, by asset name.

import (
	"context"
	"errors"
	"fmt"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrOwnerNothingToConfirm: the asset is not one owners are asked about and
// has no open question.
var ErrOwnerNothingToConfirm = errors.New("nothing to confirm")

// OwnerConfirmationStore stores one answer with its checks
// (*postgres.OwnerConfirmationRepository).
type OwnerConfirmationStore interface {
	Answer(ctx context.Context, p ownerconfirm.AnswerParams) (ownerconfirm.AnswerOutcome, error)
}

// OwnerConfirmationScope is the data scope check by id (*datascope.Enforcer).
type OwnerConfirmationScope interface {
	AssertAsset(ctx context.Context, tenantID, assetID shared.ID) error
}

// OwnerConfirmationNotifier creates in-app notifications.
type OwnerConfirmationNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// OwnerConfirmationAdmins lists a tenant's active administrators.
type OwnerConfirmationAdmins interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// OwnerConfirmationService records owner confirmation answers.
type OwnerConfirmationService struct {
	store    OwnerConfirmationStore
	scope    OwnerConfirmationScope
	notifier OwnerConfirmationNotifier
	admins   OwnerConfirmationAdmins
	audit    auditapp.EventWriter
	log      *logger.Logger
}

// NewOwnerConfirmationService creates the service. A nil scope leaves the
// by-id scope check to the caller (tests only; the server wires the enforcer).
// Nil sinks skip their part.
func NewOwnerConfirmationService(store OwnerConfirmationStore, scope OwnerConfirmationScope, log *logger.Logger) *OwnerConfirmationService {
	if log == nil {
		log = logger.NewNop()
	}
	return &OwnerConfirmationService{store: store, scope: scope, log: log}
}

// SetNotifications wires the notices of a "not mine" answer.
func (s *OwnerConfirmationService) SetNotifications(admins OwnerConfirmationAdmins, n OwnerConfirmationNotifier) {
	s.admins, s.notifier = admins, n
}

// SetAudit wires the audit trail.
func (s *OwnerConfirmationService) SetAudit(w auditapp.EventWriter) { s.audit = w }

// OwnerAnswerCaller is who answers, taken from the authenticated request,
// never from the body.
type OwnerAnswerCaller struct {
	TenantID string
	UserID   string
	// Person is the name used in a notice.
	Person string
	// CanWrite: the caller holds assets:write and may answer for an owner.
	CanWrite bool
	Audit    auditapp.AuditContext
}

// OwnerBulkResult counts a bulk answer.
type OwnerBulkResult struct {
	Answered int `json:"answered"`
	Skipped  int `json:"skipped"`
}

// Answer records one answer. Errors: ErrNotFound (no such asset in the
// caller's scope), ErrForbidden (not a listed owner), ErrOwnerNothingToConfirm,
// ErrValidation (bad answer or note).
func (s *OwnerConfirmationService) Answer(ctx context.Context, c OwnerAnswerCaller, assetID, answer, note string) error {
	mine, cleaned, err := parseOwnerAnswer(answer, note)
	if err != nil {
		return err
	}
	tenant, aid, user, err := parseOwnerIDs(c, assetID)
	if err != nil {
		return err
	}
	return s.answerOne(ctx, c, tenant, aid, user, mine, cleaned)
}

// AnswerBulk records the same answer for up to ownerconfirm.MaxBulk assets.
// An asset the caller cannot see, may not answer for, or that has nothing to
// confirm is skipped and counted; the rest are answered.
func (s *OwnerConfirmationService) AnswerBulk(ctx context.Context, c OwnerAnswerCaller, assetIDs []string, answer, note string) (OwnerBulkResult, error) {
	var res OwnerBulkResult
	mine, cleaned, err := parseOwnerAnswer(answer, note)
	if err != nil {
		return res, err
	}
	if len(assetIDs) == 0 || len(assetIDs) > ownerconfirm.MaxBulk {
		return res, fmt.Errorf("%w: name 1 to %d assets", shared.ErrValidation, ownerconfirm.MaxBulk)
	}
	tenant, _, user, err := parseOwnerIDs(c, shared.NewID().String())
	if err != nil {
		return res, err
	}
	seen := make(map[string]bool, len(assetIDs))
	for _, raw := range assetIDs {
		aid, err := shared.IDFromString(raw)
		if err != nil || seen[aid.String()] {
			res.Skipped++
			continue
		}
		seen[aid.String()] = true
		switch err := s.answerOne(ctx, c, tenant, aid, user, mine, cleaned); {
		case err == nil:
			res.Answered++
		case errors.Is(err, shared.ErrNotFound), errors.Is(err, shared.ErrForbidden), errors.Is(err, ErrOwnerNothingToConfirm):
			res.Skipped++
		default:
			return res, err
		}
	}
	return res, nil
}

func parseOwnerAnswer(answer, note string) (mine bool, cleaned string, err error) {
	switch answer {
	case ownerconfirm.AnswerMine:
		mine = true
	case ownerconfirm.AnswerNotMine:
	default:
		return false, "", fmt.Errorf("%w: answer must be mine or not_mine", shared.ErrValidation)
	}
	cleaned, ok := ownerconfirm.CleanNote(note)
	if !ok {
		return false, "", fmt.Errorf("%w: the note is at most %d characters", shared.ErrValidation, ownerconfirm.MaxNote)
	}
	return mine, cleaned, nil
}

func parseOwnerIDs(c OwnerAnswerCaller, assetID string) (tenant, asset, user shared.ID, err error) {
	if tenant, err = shared.IDFromString(c.TenantID); err != nil || tenant.IsZero() {
		return tenant, asset, user, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if user, err = shared.IDFromString(c.UserID); err != nil || user.IsZero() {
		// An API key or a call with no person has no owner standing.
		return tenant, asset, user, shared.ErrForbidden
	}
	if asset, err = shared.IDFromString(assetID); err != nil {
		// A malformed id names nothing: 404, like any id that does not exist.
		return tenant, asset, user, shared.ErrNotFound
	}
	return tenant, asset, user, nil
}

func (s *OwnerConfirmationService) answerOne(ctx context.Context, c OwnerAnswerCaller, tenant, asset, user shared.ID, mine bool, note string) error {
	// Out of the caller's data scope is 404, like any asset they cannot see.
	if s.scope != nil {
		if err := s.scope.AssertAsset(ctx, tenant, asset); err != nil {
			return shared.ErrNotFound
		}
	}
	out, err := s.store.Answer(ctx, ownerconfirm.AnswerParams{
		TenantID: tenant.String(), AssetID: asset.String(), UserID: user.String(),
		Mine: mine, Note: note, CanWrite: c.CanWrite,
	})
	if err != nil {
		return err
	}
	switch out.Result {
	case ownerconfirm.ResultAnswered:
	case ownerconfirm.ResultNotFound:
		return shared.ErrNotFound
	case ownerconfirm.ResultForbidden:
		return fmt.Errorf("%w: only an owner of this asset, or someone who can edit assets, can answer", shared.ErrForbidden)
	case ownerconfirm.ResultNothing:
		return ErrOwnerNothingToConfirm
	default:
		return fmt.Errorf("owner confirmation: unexpected result %q", out.Result)
	}
	s.record(ctx, c, asset, mine, note != "", out)
	if !mine {
		s.tellDisputed(ctx, c, tenant, asset, out)
	}
	return nil
}

func (s *OwnerConfirmationService) record(ctx context.Context, c OwnerAnswerCaller, asset shared.ID, mine, hasNote bool, out ownerconfirm.AnswerOutcome) {
	if s.audit == nil {
		return
	}
	action, msg := audit.ActionAssetOwnerDisputed, "An owner said the asset is not theirs"
	if mine {
		action, msg = audit.ActionAssetOwnerConfirmed, "An owner confirmed the asset"
	}
	note := "no"
	if hasNote {
		note = "yes"
	}
	event := auditapp.NewSuccessEvent(action, audit.ResourceTypeAsset, asset.String()).
		WithResourceName(out.AssetName).
		WithMessage(msg).
		WithSeverity(audit.SeverityForAction(action)).
		WithMetadata("previous_state", out.Previous).
		WithMetadata("note", note)
	auditapp.RecordOrWarn(ctx, s.log, s.audit, c.Audit, event)
}

// tellDisputed tells the asset's user owners and the administrators, once
// each, that a person says the asset is not theirs. Names only.
func (s *OwnerConfirmationService) tellDisputed(ctx context.Context, c OwnerAnswerCaller, tenant, asset shared.ID, out ownerconfirm.AnswerOutcome) {
	if s.notifier == nil {
		return
	}
	recipients := map[string]bool{}
	for _, id := range out.OwnerUserIDs {
		recipients[id] = true
	}
	if s.admins != nil {
		admins, err := s.admins.ActiveAdminIDs(ctx, tenant)
		if err != nil {
			s.log.Warn("owner confirmation: list administrators", "tenant_id", tenant.String(), "error", logger.SanitizeError(err))
		}
		for _, id := range admins {
			recipients[id.String()] = true
		}
	}
	// The person who answered knows; they are not told.
	delete(recipients, c.UserID)
	title, body := ownerconfirm.DisputeNotice(c.Person, out.AssetName)
	for id := range recipients {
		uid, err := shared.IDFromString(id)
		if err != nil {
			continue
		}
		aid := asset
		if err := s.notifier.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenant, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeOwnerConfirmation, Severity: notificationdom.SeverityMedium,
			Title: title, Body: body, ResourceType: "asset", ResourceID: &aid, URL: ownerconfirm.QueueURL,
		}); err != nil {
			s.log.Warn("owner confirmation: notify", "tenant_id", tenant.String(), "error", logger.SanitizeError(err))
		}
	}
}
