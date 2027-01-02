// Package evidence stores and serves the typed proof attached to findings
// (docs/architecture/finding-evidence.md): it normalizes and masks what a
// tool sent, encrypts the secret values apart from the masked item, lists
// the masked items, and reveals secret values to a person who may see them,
// with an audit record and a timeline entry for every reveal.
package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Reveal purposes, recorded with every reveal.
const (
	PurposeView     = "view"
	PurposeCopy     = "copy"
	PurposeCopyCurl = "copy_curl"
)

// ErrRevealUnavailable: the reveal cannot be recorded (no audit service, or
// the audit write failed). A reveal that is not audited is refused.
var ErrRevealUnavailable = errors.New("evidence reveal is unavailable")

// Repository is what the service needs from storage.
type Repository interface {
	evidencedom.Repository
	// FindingExists reports whether the finding belongs to the tenant.
	FindingExists(ctx context.Context, tenantID, findingID shared.ID) (bool, error)
}

// SettingsReader returns a tenant's evidence settings.
type SettingsReader interface {
	GetEvidenceSettings(ctx context.Context, tenantID string) (*tenant.EvidenceSettings, error)
}

// ActivityWriter appends a finding timeline entry.
type ActivityWriter interface {
	Create(ctx context.Context, a *vulnerability.FindingActivity) error
}

// Auditor records an audit event.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service is the evidence application service.
type Service struct {
	repo     Repository
	enc      crypto.Encryptor
	settings SettingsReader
	activity ActivityWriter
	audit    Auditor
	log      *logger.Logger
	findings FindingReader
	team     CampaignTeam
	now      func() time.Time
	// dailyCap bounds new records per tenant per 24 h (0 = default).
	dailyCap int
}

// SetDailyCap sets the per-tenant daily limit of new records (0 = default).
func (s *Service) SetDailyCap(n int) { s.dailyCap = n }

// NewService builds the service. A nil enc refuses every secret; with a no-op
// encryptor (no APP_ENCRYPTION_KEY, development only) secrets are still kept
// apart from the item, but not encrypted.
func NewService(repo Repository, enc crypto.Encryptor, settings SettingsReader, activity ActivityWriter, audit Auditor, log *logger.Logger) *Service {
	return &Service{repo: repo, enc: crypto.OrRefuse(enc), settings: settings, activity: activity, audit: audit, log: log, now: time.Now}
}

// Meta describes where items came from.
type Meta struct {
	ToolName       string
	RuleID         string
	TemplateDigest string
	CapturedAt     time.Time
}

// prepare normalizes, hashes, masks and encrypts items into records.
func (s *Service) prepare(ctx context.Context, tenantID, findingID shared.ID, retestID *shared.ID, origin evidencedom.Origin,
	items []evidencedom.Item, meta Meta,
) []evidencedom.NewRecord {
	if len(items) == 0 {
		return nil
	}
	retention := s.secretRetention(ctx, tenantID)
	now := s.now()
	captured := meta.CapturedAt
	if captured.IsZero() || captured.After(now.Add(time.Minute)) {
		captured = now
	}
	out := make([]evidencedom.NewRecord, 0, len(items))
	for _, raw := range items {
		it, ok := evidencedom.Normalize(raw)
		if !ok {
			continue
		}
		it.ContentSHA256 = "" // the tool's own hash, taken before masking
		plain := evidencedom.Hash(it)
		masked, secrets := evidencedom.Mask(it)
		hash, sameAs := s.contentHash(tenantID, plain, masked)
		if masked.CapturedAt == nil {
			c := captured
			masked.CapturedAt = &c
		}
		rec := evidencedom.Record{
			ID: shared.NewID(), TenantID: tenantID, FindingID: findingID, RetestID: retestID, Origin: origin,
			Kind: masked.Kind, ToolName: truncate(meta.ToolName, 100), RuleID: truncate(meta.RuleID, 500),
			TemplateDigest: truncate(meta.TemplateDigest, 80), Item: masked, ContentSHA256: hash,
			Truncated: masked.Truncated, CapturedAt: *masked.CapturedAt,
		}
		nr := evidencedom.NewRecord{Record: rec, SameAs: sameAs}
		if len(secrets) > 0 {
			exp := now.Add(retention)
			nr.Record.SecretsExpireAt = &exp
			for _, sec := range secrets {
				ct, err := s.enc.EncryptString(evidencedom.SecretAAD(tenantID, rec.ID, sec.Placeholder) + sec.Value)
				if err != nil {
					// Without its ciphertext the value stays masked forever;
					// never fall back to storing it in clear.
					s.log.Warn("evidence secret not encrypted; it stays masked", "error", logger.SanitizeError(err))
					continue
				}
				nr.Secrets = append(nr.Secrets, evidencedom.StoredSecret{
					Placeholder: sec.Placeholder, Kind: sec.Kind, Ciphertext: ct, ExpiresAt: exp,
				})
			}
		}
		nr.Record.MaskedCount = len(nr.Secrets)
		nr.Record.Placeholders = make([]string, 0, len(nr.Secrets))
		for _, sec := range nr.Secrets {
			nr.Record.Placeholders = append(nr.Record.Placeholders, sec.Placeholder)
		}
		out = append(out, nr)
	}
	return out
}

// contentHash returns what an item is recognized by when it arrives again,
// and the forms an equal item may already be stored under. plain is the hash
// of the item before masking; the key is made for this use and organization,
// so what is stored says nothing without the key and cannot be compared
// between organizations. The keyed form is made from plain, so an item stored
// under plain matches without being read or changed.
func (s *Service) contentHash(tenantID shared.ID, plain string, masked evidencedom.Item) (hash string, sameAs []string) {
	keys, ok := s.enc.(interface {
		SecretFingerprints(purpose, value string) []string
	})
	if !ok {
		return evidencedom.Hash(masked), []string{plain}
	}
	for _, fp := range keys.SecretFingerprints("finding-evidence/v1/"+tenantID.String(), plain) {
		sameAs = append(sameAs, "hmac-sha256:"+fp)
	}
	return sameAs[0], append(sameAs[1:], plain)
}

// Detection is one finding's evidence from a scan report.
type Detection struct {
	Fingerprint string
	Items       []evidencedom.Item
	Meta        Meta
}

// StoreDetections stores scan-report evidence for findings matched by
// fingerprint. Best-effort: errors are logged, never returned to ingest.
func (s *Service) StoreDetections(ctx context.Context, tenantID shared.ID, dets []Detection) {
	if s == nil || len(dets) == 0 {
		return
	}
	budget, ok := s.dailyBudget(ctx, tenantID)
	if !ok {
		return
	}
	by := make(map[string][]evidencedom.NewRecord, len(dets))
	n := 0
	for _, d := range dets {
		if n >= budget {
			s.log.Warn("evidence daily cap reached; detection evidence dropped", "tenant_id", tenantID.String())
			break
		}
		items := d.Items
		if len(items) > evidencedom.MaxItemsPerReport {
			items = items[:evidencedom.MaxItemsPerReport]
		}
		recs := s.prepare(ctx, tenantID, shared.ID{}, nil, evidencedom.OriginDetection, items, d.Meta)
		if len(recs) > budget-n {
			recs = recs[:budget-n]
		}
		n += len(recs)
		by[d.Fingerprint] = append(by[d.Fingerprint], recs...)
	}
	if stored, err := s.repo.InsertForFingerprints(ctx, tenantID, by); err != nil {
		s.log.Warn("failed to store finding evidence", "error", logger.SanitizeError(err), "findings", len(by))
	} else if stored > 0 {
		s.log.Debug("stored finding evidence", "records", stored)
	}
}

// StoreRetest stores a retest attempt's evidence. Best-effort.
func (s *Service) StoreRetest(ctx context.Context, tenantID, findingID, retestID shared.ID, items []evidencedom.Item, meta Meta) {
	if s == nil || len(items) == 0 {
		return
	}
	if len(items) > evidencedom.MaxItemsPerRetest {
		items = items[:evidencedom.MaxItemsPerRetest]
	}
	budget, ok := s.dailyBudget(ctx, tenantID)
	if !ok || budget <= 0 {
		return
	}
	rid := retestID
	recs := s.prepare(ctx, tenantID, findingID, &rid, evidencedom.OriginRetest, items, meta)
	if len(recs) > budget {
		recs = recs[:budget]
	}
	if err := s.repo.InsertForFinding(ctx, tenantID, findingID, recs); err != nil {
		s.log.Warn("failed to store retest evidence", "error", logger.SanitizeError(err), "retest_id", retestID.String())
	}
}

// dailyCapWindow is the cap and window dailyBudget counts against.
func (s *Service) dailyCapWindow() evidencedom.DailyCap {
	limit := s.dailyCap
	if limit <= 0 {
		limit = evidencedom.DefaultTenantDailyItems
	}
	return evidencedom.DailyCap{Limit: limit, Since: s.now().Add(-24 * time.Hour)}
}

func (s *Service) dailyBudget(ctx context.Context, tenantID shared.ID) (int, bool) {
	limit := s.dailyCap
	if limit <= 0 {
		limit = evidencedom.DefaultTenantDailyItems
	}
	n, err := s.repo.CountSince(ctx, tenantID, s.now().Add(-24*time.Hour))
	if err != nil {
		s.log.Warn("evidence quota check failed; evidence dropped", "error", logger.SanitizeError(err))
		return 0, false
	}
	return max(limit-n, 0), true
}

func (s *Service) secretRetention(ctx context.Context, tenantID shared.ID) time.Duration {
	days := tenant.DefaultEvidenceSecretRetentionDays
	if s.settings != nil {
		if es, err := s.settings.GetEvidenceSettings(ctx, tenantID.String()); err == nil && es != nil {
			days = es.EffectiveSecretRetentionDays()
		}
	}
	return time.Duration(days) * 24 * time.Hour
}

// List returns a finding's masked evidence, newest first. A finding outside
// the tenant is ErrNotFound.
func (s *Service) List(ctx context.Context, tenantID, findingID shared.ID, retestID *shared.ID) ([]*evidencedom.Record, error) {
	if err := s.findingInTenant(ctx, tenantID, findingID); err != nil {
		return nil, err
	}
	return s.repo.List(ctx, tenantID, findingID, retestID, evidencedom.MaxListItems)
}

// State returns the finding's evidence version and proof count. A finding
// outside the tenant is ErrNotFound.
func (s *Service) State(ctx context.Context, tenantID, findingID shared.ID) (evidencedom.State, error) {
	return s.repo.State(ctx, tenantID, findingID)
}

// IsPentestFinding reports whether the finding is a pentest finding, whose
// evidence changes follow the campaign's rules. A finding outside the tenant
// is ErrNotFound.
func (s *Service) IsPentestFinding(ctx context.Context, tenantID, findingID shared.ID) (bool, error) {
	src, err := s.repo.FindingSource(ctx, tenantID, findingID)
	if err != nil {
		return false, err
	}
	return src == "pentest", nil
}

// UpdateInput changes how one evidence item is shown: its role, its
// position, or both.
type UpdateInput struct {
	TenantID   shared.ID
	FindingID  shared.ID
	EvidenceID shared.ID
	Role       *string
	Position   *int
	ActorID    *shared.ID
	Audit      auditapp.AuditContext
}

// Update sets the role and/or position of one item of a finding, audits it
// and returns the item. The caller has passed the permission and data-scope
// gates (and, for a pentest finding, the campaign gate).
func (s *Service) Update(ctx context.Context, in UpdateInput) (*evidencedom.Record, error) {
	if in.Role == nil && in.Position == nil {
		return nil, fmt.Errorf("%w: role or position is required", shared.ErrValidation)
	}
	var role *evidencedom.Role
	if in.Role != nil {
		r, err := evidencedom.ParseRole(*in.Role)
		if err != nil {
			return nil, err
		}
		role = &r
	}
	if in.Position != nil && (*in.Position < 0 || *in.Position > evidencedom.MaxPosition) {
		return nil, fmt.Errorf("%w: position must be between 0 and %d", shared.ErrValidation, evidencedom.MaxPosition)
	}
	if err := s.findingInTenant(ctx, in.TenantID, in.FindingID); err != nil {
		return nil, err
	}
	rec, err := s.repo.Update(ctx, in.TenantID, in.FindingID, in.EvidenceID, role, in.Position)
	if err != nil {
		return nil, err
	}
	s.recordChange(ctx, in.TenantID, in.FindingID, in.ActorID, in.Audit, map[string]any{
		"evidence_id": rec.ID.String(), "role": string(rec.Role), "position": rec.Position,
	})
	return rec, nil
}

// Reorder puts the listed items first, in that order. Every id must be an
// item of the finding.
func (s *Service) Reorder(ctx context.Context, tenantID, findingID shared.ID, ids []shared.ID, actor *shared.ID, actx auditapp.AuditContext) error {
	if len(ids) == 0 || len(ids) > evidencedom.MaxListItems {
		return fmt.Errorf("%w: item_ids needs 1 to %d ids", shared.ErrValidation, evidencedom.MaxListItems)
	}
	seen := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			return fmt.Errorf("%w: item_ids has a repeated id", shared.ErrValidation)
		}
		seen[id] = true
	}
	if err := s.findingInTenant(ctx, tenantID, findingID); err != nil {
		return err
	}
	if err := s.repo.SetOrder(ctx, tenantID, findingID, ids); err != nil {
		return err
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	s.recordChange(ctx, tenantID, findingID, actor, actx, map[string]any{"order": strs})
	return nil
}

// recordChange audits a role or order change and adds a timeline entry. Both
// are best-effort: the change is already made and holds no secret.
func (s *Service) recordChange(ctx context.Context, tenantID, findingID shared.ID, actor *shared.ID, actx auditapp.AuditContext, changes map[string]any) {
	if s.audit != nil {
		actx.TenantID = tenantID.String()
		ev := auditapp.NewSuccessEvent(auditdom.ActionFindingEvidenceUpdated, auditdom.ResourceTypeFinding, findingID.String()).
			WithResourceName(findingID.String()).
			WithMessage("Finding evidence role or order changed").
			WithSeverity(auditdom.SeverityLow)
		for k, v := range changes {
			ev = ev.WithMetadata(k, v)
		}
		if err := s.audit.LogEvent(ctx, actx, ev); err != nil {
			s.log.Warn("evidence change: audit not recorded", "error", logger.SanitizeError(err))
		}
	}
	if s.activity == nil {
		return
	}
	changes["updated_fields"] = "evidence"
	a, err := vulnerability.NewFindingActivity(tenantID, findingID, vulnerability.ActivityMetadataUpdated,
		actor, vulnerability.ActorTypeUser, changes, vulnerability.SourceAPI, nil)
	if err == nil {
		err = s.activity.Create(ctx, a)
	}
	if err != nil {
		s.log.Warn("evidence change: timeline entry not written", "error", logger.SanitizeError(err))
	}
}

func (s *Service) findingInTenant(ctx context.Context, tenantID, findingID shared.ID) error {
	ok, err := s.repo.FindingExists(ctx, tenantID, findingID)
	if err != nil {
		return err
	}
	if !ok {
		return evidencedom.ErrNotFound
	}
	return nil
}

// RevealInput is one reveal request.
type RevealInput struct {
	TenantID     shared.ID
	FindingID    shared.ID
	EvidenceID   shared.ID
	Placeholders []string
	Purpose      string
	ActorID      *shared.ID
	Audit        auditapp.AuditContext
}

// Reveal returns the plaintext of the requested placeholders of one record.
// The caller has passed the permission, data-scope and step-up gates. The
// reveal is audited before anything is returned; if the audit record cannot
// be written the reveal is refused.
func (s *Service) Reveal(ctx context.Context, in RevealInput) (map[string]string, error) {
	purpose, err := revealPurpose(in.Purpose)
	if err != nil {
		return nil, err
	}
	in.Purpose = purpose
	want, err := cleanPlaceholders(in.Placeholders)
	if err != nil {
		return nil, err
	}
	if err := s.findingInTenant(ctx, in.TenantID, in.FindingID); err != nil {
		return nil, err
	}
	rec, err := s.repo.Get(ctx, in.TenantID, in.FindingID, in.EvidenceID)
	if err != nil {
		return nil, err
	}
	if !rec.SecretsAvailable(s.now()) {
		return nil, evidencedom.ErrSecretsExpired
	}
	stored, err := s.repo.Secrets(ctx, in.TenantID, rec.ID, want)
	if err != nil {
		return nil, err
	}
	if len(stored) == 0 {
		return nil, evidencedom.ErrSecretsExpired
	}
	out := make(map[string]string, len(stored))
	for _, st := range stored {
		if !st.ExpiresAt.After(s.now()) {
			continue
		}
		plain, err := s.enc.DecryptString(st.Ciphertext)
		if err != nil {
			return nil, evidencedom.ErrSecretUnreadable
		}
		prefix := evidencedom.SecretAAD(in.TenantID, rec.ID, st.Placeholder)
		v, ok := strings.CutPrefix(plain, prefix)
		if !ok {
			return nil, evidencedom.ErrSecretUnreadable
		}
		out[st.Placeholder] = v
	}
	if len(out) == 0 {
		return nil, evidencedom.ErrSecretsExpired
	}
	revealed := make([]string, 0, len(out))
	for _, p := range want {
		if _, ok := out[p]; ok {
			revealed = append(revealed, p)
		}
	}
	if err := s.record(ctx, in, fromEvidence(rec), revealed); err != nil {
		return nil, err
	}
	return out, nil
}

func revealPurpose(p string) (string, error) {
	switch p {
	case PurposeView, PurposeCopy, PurposeCopyCurl:
		return p, nil
	case "":
		return PurposeView, nil
	}
	return "", fmt.Errorf("%w: purpose must be view, copy or copy_curl", shared.ErrValidation)
}

// record writes the audit event (required) and the timeline entry.
func (s *Service) record(ctx context.Context, in RevealInput, from revealedFrom, placeholders []string) error {
	if s.audit == nil {
		return ErrRevealUnavailable
	}
	in.Audit.TenantID = in.TenantID.String()
	event := auditapp.NewSuccessEvent(auditdom.ActionFindingEvidenceRevealed, auditdom.ResourceTypeFinding, in.FindingID.String()).
		WithResourceName(in.FindingID.String()).
		WithMessage(fmt.Sprintf("Revealed %d masked value(s) of %s (%s)", len(placeholders), from.what, in.Purpose)).
		WithMetadata("placeholders", placeholders).
		WithMetadata("purpose", in.Purpose).
		WithSeverity(auditdom.SeverityHigh)
	changes := map[string]any{"placeholders": placeholders, "purpose": in.Purpose}
	for k, v := range from.meta {
		event = event.WithMetadata(k, v)
		changes[k] = v
	}
	if err := s.audit.LogEvent(ctx, in.Audit, event); err != nil {
		s.log.Error("evidence reveal refused: audit not recorded", "error", logger.SanitizeError(err))
		return ErrRevealUnavailable
	}
	if s.activity == nil {
		return nil
	}
	a, err := vulnerability.NewFindingActivity(in.TenantID, in.FindingID, vulnerability.ActivityEvidenceRevealed,
		in.ActorID, vulnerability.ActorTypeUser, changes, vulnerability.SourceAPI, nil)
	if err == nil {
		err = s.activity.Create(ctx, a)
	}
	if err != nil {
		// The audit record exists; the timeline entry is best-effort.
		s.log.Warn("evidence reveal: timeline entry not written", "error", logger.SanitizeError(err))
	}
	return nil
}

func cleanPlaceholders(ps []string) ([]string, error) {
	if len(ps) == 0 {
		return nil, fmt.Errorf("%w: placeholders are required", shared.ErrValidation)
	}
	if len(ps) > evidencedom.MaxRevealPlaceholders {
		return nil, fmt.Errorf("%w: at most %d placeholders per reveal", shared.ErrValidation, evidencedom.MaxRevealPlaceholders)
	}
	seen := make(map[string]bool, len(ps))
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		if !evidencedom.IsPlaceholder(p) {
			return nil, fmt.Errorf("%w: invalid placeholder", shared.ErrValidation)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// Sweep deletes expired secrets and records past the retention.
func (s *Service) Sweep(ctx context.Context) error {
	secrets, records, err := s.repo.DeleteExpired(ctx, s.now(), time.Duration(evidencedom.RetentionDays)*24*time.Hour)
	if err != nil {
		return err
	}
	if secrets > 0 || records > 0 {
		s.log.Info("evidence retention sweep", "secrets_deleted", secrets, "records_deleted", records)
	}
	// Defense in depth: request/responses that reappear in clear in a
	// finding's metadata (an old replica during a rolling deploy) are moved
	// on every tick, not only at startup.
	if _, err := s.MoveLegacyRequestResponses(ctx); err != nil {
		return err
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
