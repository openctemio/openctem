package tenantai

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/aimask"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The organization's AI masking policy and its preview
// (docs/architecture/ai-context-masking.md).
//
// Security model:
//   - The policy only governs internal data; restricted data and secrets are
//     always masked. The API requires an administrator, settings:write and a
//     recent sign-in for a change; a change that masks less is flagged in the
//     audit row (high severity).
//   - The preview reads the finding under the caller's own data scope and
//     pentest campaign rules, applies the AI egress policy (a refused finding
//     is never previewed), builds the real bundle with a throwaway key, and
//     returns the masked text and the placeholders with their class only.
//     The mapping is discarded; no real value is returned. Audited.

// FindingReader reads a finding under the caller's data scope
// (*finding.VulnerabilityService).
type FindingReader interface {
	GetFindingWithScope(ctx context.Context, tenantID, findingID, actingUserID string, isAdmin bool) (*vulnerability.Finding, error)
}

// AssetReader reads an asset of the tenant.
type AssetReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*assetdom.Asset, error)
}

// TenantReader reads the organization (its name is masked as ORG).
type TenantReader interface {
	GetByID(ctx context.Context, id shared.ID) (*tenant.Tenant, error)
}

// OwnNames tells which of these names are the organization's own. known is false
// when that cannot be said now.
type OwnNames interface {
	OwnNames(ctx context.Context, tenantID shared.ID, names []string) (own []string, known bool, err error)
}

// SetOwnNames wires the look-up. Without it every name in a line of code that
// looks like a host is masked.
func (s *MaskingService) SetOwnNames(o OwnNames) { s.ownNames = o }

// SetSecretPlaces wires the look-up of where the leaked secrets are. Without it
// no code goes to a model.
func (s *MaskingService) SetSecretPlaces(p codeview.Places) { s.places = p }

// KnownExploited reads the catalog of known exploited vulnerabilities.
type KnownExploited interface {
	GetByCVEID(ctx context.Context, cveID string) (*threatintel.KEVEntry, error)
}

// SetKnownExploited wires the catalog. Without it nothing is said about ransomware.
func (s *MaskingService) SetKnownExploited(k KnownExploited) { s.exploited = k }

// MaskingService reads and changes the masking policy and previews it.
type MaskingService struct {
	repo     tenant.AIMaskingRepository
	findings FindingReader
	assets   AssetReader
	tenants  TenantReader
	bundles  *aibundle.Builder
	audit    *auditapp.AuditService
	// settings and grants serve the permission to send a connection real
	// data (real_data.go). nil: every connection is masked.
	settings tenant.AISettingsRepository
	grants   tenant.AIRealDataRepository
	// evidence and evidenceStore serve the switch for what scanners recorded
	// (evidence.go). nil: no connection gets any.
	evidence      EvidenceSource
	evidenceStore tenant.AIEvidenceRepository
	notifier      LooseningNotifier
	ownNames      OwnNames
	// places says where the leaked secrets are (codeview). nil: no code.
	places    codeview.Places
	exploited KnownExploited
	log       *logger.Logger
	now       func() time.Time
}

// NewMaskingService builds the service. findings, assets and tenants may be
// nil: the preview is then unavailable (assets and tenants only enrich it).
func NewMaskingService(repo tenant.AIMaskingRepository, findings FindingReader, assets AssetReader, tenants TenantReader,
	bundles *aibundle.Builder, auditSvc *auditapp.AuditService, log *logger.Logger) *MaskingService {
	if log == nil {
		log = logger.NewNop()
	}
	return &MaskingService{repo: repo, findings: findings, assets: assets, tenants: tenants, bundles: bundles,
		audit: auditSvc, log: log.With("service", "ai_masking"), now: time.Now}
}

// ErrPreviewUnavailable: the server was built without a finding reader.
var ErrPreviewUnavailable = errors.New("AI masking preview is not available")

// MaskingClass is one configurable class and whether it is masked.
type MaskingClass struct {
	Class  string `json:"class"`
	Masked bool   `json:"masked"`
}

// MaskingView is the policy as the API shows it.
type MaskingView struct {
	Classes             []MaskingClass
	MaskSubdomainLabels bool
	Terms               []string
	MaxTerms            int
	UpdatedAt           *time.Time
	UpdatedBy           string
	// Connection is where the organization's AI requests go now, and what it
	// may get.
	Connection ConnectionView
}

// MaskingUpdate replaces the policy.
type MaskingUpdate struct {
	// Off are the classes left readable in internal data.
	Off                 []string
	MaskSubdomainLabels bool
	Terms               []string
}

// MaskingPreview is what the AI would get for one finding.
type MaskingPreview struct {
	Text           string
	Placeholders   []aimask.Placeholder
	FieldsSent     []string
	FieldsWithheld []string
	DataClass      string
}

func maskingView(p tenant.AIMaskingPolicy) MaskingView {
	v := MaskingView{MaskSubdomainLabels: p.MaskSubdomainLabels, Terms: append([]string{}, p.Terms...),
		MaxTerms: aimask.MaxTerms, UpdatedAt: p.UpdatedAt, UpdatedBy: p.UpdatedBy}
	for _, c := range tenant.AIMaskClasses {
		v.Classes = append(v.Classes, MaskingClass{Class: string(c), Masked: p.Masked(c)})
	}
	return v
}

// Policy returns the organization's masking policy (for the bundle builder).
func (s *MaskingService) Policy(ctx context.Context, tenantID shared.ID) (tenant.AIMaskingPolicy, error) {
	return s.repo.GetMasking(ctx, tenantID)
}

// GetMasking returns the organization's policy.
func (s *MaskingService) GetMasking(ctx context.Context, tenantID string) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	p, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	return s.view(ctx, tid, p)
}

// SaveMasking replaces the organization's policy and audits the change.
func (s *MaskingService) SaveMasking(ctx context.Context, tenantID string, in MaskingUpdate, actx auditapp.AuditContext) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	cur, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	next := tenant.AIMaskingPolicy{MaskSubdomainLabels: in.MaskSubdomainLabels, Terms: in.Terms}
	for _, o := range in.Off {
		next.Off = append(next.Off, tenant.AIMaskClass(o))
	}
	next, err = next.Normalize()
	if err != nil {
		return MaskingView{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	next.UpdatedAt, next.UpdatedBy = &now, actx.ActorID
	if err := s.repo.SaveMasking(ctx, tid, next); err != nil {
		return MaskingView{}, err
	}
	loosens := cur.Loosens(next)
	actx.TenantID = tenantID
	msg := "The organization's AI masking policy changed"
	if loosens {
		msg = "The organization's AI masking policy changed: less is masked before AI providers see finding content"
	}
	event := auditapp.NewSuccessEvent(audit.ActionAIMaskingUpdated, audit.ResourceTypeTenant, tenantID).
		WithChanges(auditapp.DiffChanges(
							map[string]any{"off": classNames(cur.Off), "mask_subdomain_labels": cur.MaskSubdomainLabels, "terms": len(cur.Terms)},
							map[string]any{"off": classNames(next.Off), "mask_subdomain_labels": next.MaskSubdomainLabels, "terms": len(next.Terms)})).
		WithMetadata("loosened", loosens). // term values are customer names: counted, never logged
		WithMessage(msg).
		WithSeverity(audit.SeverityHigh)
	s.logAudit(ctx, actx, event)
	next.Connections, next.Evidence = cur.Connections, cur.Evidence
	return s.view(ctx, tid, next)
}

func classNames(cs []tenant.AIMaskClass) string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, string(c))
	}
	return strings.Join(out, ",")
}

// PreviewInput selects the finding and the data class to preview.
type PreviewInput struct {
	TenantID  string
	FindingID string
	UserID    string
	IsAdmin   bool
	// DataClass is the ceiling to preview under; "" is internal.
	DataClass string
}

// PreviewMasking builds the bundle the AI would get for one finding, with a
// throwaway key, and returns it masked, as the connection in use would get it.
func (s *MaskingService) PreviewMasking(ctx context.Context, in PreviewInput, actx auditapp.AuditContext) (MaskingPreview, error) {
	if s.findings == nil || s.bundles == nil {
		return MaskingPreview{}, ErrPreviewUnavailable
	}
	tid, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return MaskingPreview{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	ceiling := aipolicy.ClassInternal
	if in.DataClass != "" {
		c, err := aipolicy.ParseClass(in.DataClass)
		if err != nil || c == aipolicy.ClassTenantOnly {
			return MaskingPreview{}, fmt.Errorf("%w: data class is public, internal or restricted", shared.ErrValidation)
		}
		ceiling = c
	}
	// The caller's own access decides: out of scope or another
	// organization's finding is not found.
	f, err := s.findings.GetFindingWithScope(ctx, in.TenantID, in.FindingID, in.UserID, in.IsAdmin)
	if err != nil {
		return MaskingPreview{}, err
	}
	if f.TenantID() != tid {
		return MaskingPreview{}, shared.ErrNotFound
	}
	policy, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingPreview{}, err
	}
	key := make([]byte, aimask.KeySize)
	if _, err := rand.Read(key); err != nil {
		return MaskingPreview{}, fmt.Errorf("masking key: %w", err)
	}
	set, err := s.current(ctx, tid)
	if err != nil {
		return MaskingPreview{}, err
	}
	conn := set.Connection()
	// The preview shows what the connection in use gets, but never a secret,
	// whether or not secret values are sent.
	masker := policy.MaskerPolicyFor(conn).SecretsMasked()
	bin, err := s.bundleInput(ctx, tid, f, ceiling, conn, masker, key)
	if err != nil {
		return MaskingPreview{}, err
	}
	b, err := s.bundles.Build(ctx, bin)
	if err != nil {
		return MaskingPreview{}, err
	}
	out := MaskingPreview{Text: b.Text, Placeholders: b.Masker.Placeholders(), DataClass: string(b.DataClass)}
	for _, f := range b.FieldsSent {
		out.FieldsSent = append(out.FieldsSent, string(f))
	}
	for _, f := range b.FieldsWithheld {
		out.FieldsWithheld = append(out.FieldsWithheld, string(f))
	}
	actx.TenantID = in.TenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIMaskingPreviewed, audit.ResourceTypeFinding, f.ID().String()).
		WithMetadata("data_class", string(ceiling)).
		WithMessage("Previewed the masked AI context of a finding").
		WithSeverity(audit.SeverityLow))
	return out, nil
}

func (s *MaskingService) logAudit(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.log.Error("failed to log audit event", "error", err, "action", event.Action)
	}
}

// BundleInput assembles the bundle builder's input for a finding under the
// organization's masking policy: its asset and the organization's name as
// seeded identifiers. conn is the connection the caller is about to use: the
// masking is that connection's (real_data.go), and an unknown one is masked.
// The preview and the built-in executor use the same input, so the preview
// shows what a run sends.
func (s *MaskingService) BundleInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, runKey []byte) (aibundle.Input, error) {
	policy, err := s.repo.GetMasking(ctx, tenantID)
	if err != nil {
		return aibundle.Input{}, err
	}
	return s.bundleInput(ctx, tenantID, f, ceiling, conn, policy.MaskerPolicyFor(conn), runKey)
}

// MaskerInput is BundleInput without what scanners recorded, for a caller that
// needs the masker alone: reading and cleaning that is most of the work.
func (s *MaskingService) MaskerInput(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, runKey []byte) (aibundle.Input, error) {
	policy, err := s.repo.GetMasking(ctx, tenantID)
	if err != nil {
		return aibundle.Input{}, err
	}
	return s.maskerInput(ctx, tenantID, f, ceiling, policy.MaskerPolicyFor(conn), runKey)
}

// AssetNames are the names and addresses of the finding's own asset.
func (s *MaskingService) AssetNames(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) ([]string, error) {
	a, err := s.assetOf(ctx, tenantID, f)
	if err != nil || a == nil {
		return nil, err
	}
	return a.Identifiers, nil
}

// InternetReach says whether the finding can be reached from the internet, with
// its asset as it is now.
func (s *MaskingService) InternetReach(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) (vulnerability.InternetReach, error) {
	a, err := s.assetOf(ctx, tenantID, f)
	if err != nil {
		return vulnerability.InternetReach{State: vulnerability.InternetReachUnknown}, err
	}
	return aibundle.InternetReach(f, a), nil
}

// usedByRansomware: the catalog says so. A failed read leaves the fact out.
func (s *MaskingService) usedByRansomware(ctx context.Context, f *vulnerability.Finding) bool {
	if s.exploited == nil || !f.IsInKEV() || f.CVEID() == "" {
		return false
	}
	e, err := s.exploited.GetByCVEID(ctx, f.CVEID())
	if err != nil {
		if !errors.Is(err, shared.ErrNotFound) {
			s.log.Warn("known exploited vulnerability not read, ransomware use is left out", "error", err)
		}
		return false
	}
	return e != nil && e.HasRansomwareUse()
}

func (s *MaskingService) assetOf(ctx context.Context, tid shared.ID, f *vulnerability.Finding) (*aibundle.Asset, error) {
	if s.assets == nil || f.AssetID().IsZero() {
		return nil, nil //nolint:nilnil // no asset is no error
	}
	a, err := s.assets.GetByID(ctx, tid, f.AssetID())
	if err != nil || a == nil {
		return nil, fmt.Errorf("masking: asset name unavailable: %w", errOrMissing(err))
	}
	return &aibundle.Asset{Name: a.Name(), Type: string(a.Type()), Criticality: string(a.Criticality()),
		Exposure: string(a.Exposure()), Reached: a.IsInternetAccessible(), Identifiers: []string{a.Name()}}, nil
}

func (s *MaskingService) bundleInput(ctx context.Context, tid shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, conn tenant.AIConnection, policy aimask.Policy, key []byte) (aibundle.Input, error) {
	bin, err := s.maskerInput(ctx, tid, f, ceiling, policy, key)
	if err != nil || s.evidence == nil {
		return bin, err
	}
	var hosts []string
	if bin.Asset != nil {
		hosts = bin.Asset.Identifiers
	}
	ev, err := s.evidence.ForFinding(ctx, f, conn, ceiling, hosts)
	if err != nil { // fail closed: the run is tried again
		return aibundle.Input{}, err
	}
	if len(ev.Parts) == 0 {
		n, err := s.evidence.CountRecorded(ctx, f)
		if err != nil {
			return aibundle.Input{}, err
		}
		ev.Recorded = &n
	}
	bin.Evidence = &ev
	return bin, nil
}

func (s *MaskingService) maskerInput(ctx context.Context, tid shared.ID, f *vulnerability.Finding, ceiling aipolicy.Class, policy aimask.Policy, key []byte) (aibundle.Input, error) {
	bin := aibundle.Input{TenantID: tid, Finding: f, Ceiling: ceiling, Policy: policy, RunKey: key}
	// The organization's and the asset's names are seeded identifiers the
	// masker replaces wherever they appear. Without them the text would go out
	// with those names readable, so a failed lookup stops the run (fail closed).
	if s.tenants != nil {
		t, err := s.tenants.GetByID(ctx, tid)
		if err != nil || t == nil {
			return aibundle.Input{}, fmt.Errorf("masking: organization name unavailable: %w", errOrMissing(err))
		}
		bin.OrgNames = []string{t.Name()}
	}
	var err error
	if bin.Asset, err = s.assetOf(ctx, tid, f); err != nil {
		return aibundle.Input{}, err
	}
	bin.Ransomware = s.usedByRansomware(ctx, f)
	// The code is checked against the leaked secrets of its files. A failed
	// read stops the run: no code goes out unchecked.
	if s.places != nil {
		if bin.Hidden, err = codeview.Load(ctx, s.places, []*vulnerability.Finding{f}); err != nil {
			return aibundle.Input{}, fmt.Errorf("masking: code not checked for leaked secrets: %w", err)
		}
	}
	// The code of a secret finding goes to no model, so nothing in it is looked up.
	secret := f.FindingType() == vulnerability.FindingTypeSecret || f.Source() == vulnerability.FindingSourceSecret
	if secret || s.ownNames == nil || policy.Real || ceiling != aipolicy.ClassRestricted {
		return bin, nil
	}
	if names := codeNames(f, bin.Hidden); len(names) > 0 {
		own, known, err := s.ownNames.OwnNames(ctx, tid, names)
		switch {
		case err != nil: // more is masked, nothing is lost
			s.log.Warn("own names not read, identifiers in code are masked", "error", err)
		case known:
			bin.CheckedNames, bin.OwnNames = names, own
		}
	}
	return bin, nil
}

// codeNames are the names in the lines of code a question can hold: the finding's own
// and those of its data flow.
func codeNames(f *vulnerability.Finding, leaks codeview.Hidden) []string {
	code := codeview.For(f, leaks)
	names := aimask.CodeNames(aiprompt.CleanStored(code.Snippet()+"\n"+code.Context(), f.FilePath()).Text, f.FilePath())
	for _, c := range aiquestion.FlowOf(f, leaks).Code {
		names = append(names, aimask.CodeNames(aiprompt.CleanStored(c.Text, c.File).Text, c.File)...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func errOrMissing(err error) error {
	if err != nil {
		return err
	}
	return shared.ErrNotFound
}
