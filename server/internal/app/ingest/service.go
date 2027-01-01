package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/assetdiscovery"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetfreshness"
	"github.com/openctemio/openctem/server/pkg/domain/assetresolution"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// DiscoverySourceSensor is the discovery source of an asset a sensor
	// reported without naming one.
	DiscoverySourceSensor = "sensor"
	// CodeNoTenantContext refuses ingest from a sensor without a tenant
	// (a platform sensor outside a job).
	CodeNoTenantContext = "NO_TENANT_CONTEXT"

	// ctisDefaultDiscoverySource is how the ctis recon converter labels a
	// discovery by default. Sensors embed that converter and still send it
	// (over protocol v2 too), so it is stored as DiscoverySourceSensor.
	ctisDefaultDiscoverySource = "agent"
)

// normalizeDiscoverySource maps the ctis converter's default label onto the
// stored value; any other value passes through unchanged.
func normalizeDiscoverySource(s string) string {
	if s == ctisDefaultDiscoverySource {
		return DiscoverySourceSensor
	}
	return s
}

// Service handles ingestion of assets and findings from various formats.
// This is the unified service that uses CTIS as the internal format.
// Supported input formats: CTIS (native), SARIF (via SDK converter), Recon (via SDK converter).
type Service struct {
	// inBackground is what still runs after an ingest returned (background.go).
	inBackground backgroundWork
	// vaStore: network scanner evidence (va_evidence.go).
	vaStore VAEvidenceStore
	// scopeStage: the configured scope of connectors (source_scope.go).
	scopeStage         SourceScopeStage
	assetProcessor     *AssetProcessor
	findingProcessor   *FindingProcessor
	componentProcessor *ComponentProcessor
	cveProcessor       *CVEProcessor
	validator          *Validator

	assetRepo   asset.Repository
	findingRepo vulnerability.FindingRepository
	// heldOutbox carries the notice about held critical findings (held.go).
	heldOutbox   heldNoticeEnqueuer
	vulnRepo     vulnerability.VulnerabilityRepository
	compRepo     software.PackageWriter
	webEndpoints webendpoint.Repository
	software     *softwareRecorder
	attributes   AttributeReconciler
	sets         SetReconciler
	techs        assettech.Repository
	rules        DetectionRules
	webRules     WebRuleSource
	sensorRepo   sensor.Repository
	branchRepo   branch.Repository
	tenantRepo   tenant.Repository
	auditRepo    audit.Repository

	// auditSvc is the SHARED application audit service. Ingest audit
	// events go through it so they carry the service's actor and API-key
	// attribution. The database chains every stored row itself (trigger
	// audit_log_chain_append), whichever path wrote it.
	auditSvc *auditapp.AuditService

	// stepUp asks for a recent re-authentication before the policy for
	// unsolicited results is loosened (quarantine.go).
	stepUp shared.RecentAuthGate

	// assetExposureProjector promotes recon-discovered assets (open ports,
	// exposed services, TLS certificates) into the Exposure Register. Runs
	// post-asset-insert, best-effort. Nil-safe: when unwired, recon assets are
	// not projected (prior behavior).
	assetExposureProjector AssetExposureProjector

	// scanAttribution stamps tenant_scanned attribution evidence on the
	// assets of command-bound reports (RFC-036 O8). Nil-safe.
	scanAttribution ScanAttributionStamper
	// certNames proposes certificate SANs as candidate subdomains
	// (cert_names.go). Nil-safe.
	certNames CertificateNamePromoter
	// importCandidates holds the new hosts of an import for review.
	importCandidates ImportCandidateHolder
	// groupRules is told when a report created or updated assets, so the
	// tenant's rule groups are evaluated again (debounced). Nil-safe.
	groupRules AssetChangeNotifier

	// takeoverConfirmer raises subdomain_takeover from nuclei takeover
	// findings of command-bound reports (RFC-036 P1). Nil-safe.
	takeoverConfirmer TakeoverConfirmer

	// stepOutputs records what command-bound reports of workflow steps
	// wrote, for chained stages; commandIngested is told when a v2 report
	// of a command finished (step_outputs.go). Nil-safe.
	stepOutputs StepOutputRecorder
	// templateMatches files template info matches as exposures and
	// stepInfo counts them on their step run (info_matches.go).
	templateMatches TemplateMatchProjector
	stepInfo        StepInfoRecorder
	// templateFacts is the mapping of template info matches to asset facts
	// (info_facts.go); nil: the embedded mapping.
	templateFacts TemplateFactsSource
	// stepDispositions counts held and refused findings on their step run.
	stepDispositions StepDispositionRecorder
	commandIngested  CommandIngestedHook

	// coverageMode and coverageGuard drive coverage-scoped auto-resolve of
	// non-repository findings (coverage_autoresolve.go). The zero mode is
	// dry_run.
	coverageMode  CoverageAutoResolveMode
	coverageGuard BlindingGuard
	// closureSettings reads the organization's closing mode (closure_mode.go).
	closureSettings ClosureSettingsReader

	// commands binds reports to the commands they name; results holds the
	// tenant policy for unsolicited reports and their quarantine (RFC-040
	// §5.3). Without results every tenant behaves as in "warn" mode.
	commands commandReader
	// wildcardDNS keeps the names a filtered resolution did not report.
	wildcardDNS assetfreshness.WildcardDNSStore
	// nameProber and resolutionStore: names that do not resolve
	// (name_probe.go).
	nameProber      NameProber
	resolutionStore assetresolution.Store
	// vantage records the sensors' own DNS answers (vantage.go).
	vantage scanzone.VantageWriter
	results sensorresult.Repository
	// auditQueue keeps the audit entries of intake (audit_entries.go).
	auditQueue AuditQueue
	// release is the progress of the out-of-contract release sweeps
	// (quarantine_release.go).
	release releaseState
	// mismatch tells the administrators of undeclared types (contract_mismatch.go).
	mismatch mismatchNotices
	// policyVersions and policies: the versioned policy snapshots.
	policyVersions PolicyVersionReader
	policies       policyCache
	// retiredSources: the sources a tenant stopped using (policy snapshot).
	retiredSources RetiredSourceReader
	resultLimits   sensorresult.Limits
	// grants and pushRefusals enforce the sensor's push-ingest grant before
	// the unsolicited policy (RFC-052 §5.3); nil: not enforced.
	grants GrantReader
	// collectorAssets records which assets each trusted collector source
	// reported (collector_reports.go). Nil: collector reports keep the
	// unsolicited limits.
	collectorAssets CollectorAssetStore
	pushRefusals    PushRefusalObserver
	// contracts reads the submitting sensor's manifest, where a ported
	// tool declares what it produces (output_binding.go). Nil-safe.
	contracts ToolContractSource
	// reach reads what a sensor's lookups may answer about
	// (sensor_reach.go); nil: nothing outside the tenant-wide roles.
	reach ReachSource

	// receipts records what each ingest and coverage decision did
	// (receipt.go). Nil: no receipts are written.
	receipts ReceiptRecorder

	logger *logger.Logger

	// statsUpdateMu protects concurrent stats updates
	statsUpdateMu sync.Mutex
}

// AssetExposureProjector projects recon-discovered assets into the exposure
// store. Implemented by *exposurebridge.AssetBridge. Best-effort: a failure is
// logged and never aborts ingest.
type AssetExposureProjector interface {
	ProjectAssets(ctx context.Context, tenantID shared.ID, assets []*asset.Asset) error
}

// NewService creates a new unified ingest service.
func NewService(
	assetRepo asset.Repository,
	findingRepo vulnerability.FindingRepository,
	vulnRepo vulnerability.VulnerabilityRepository,
	compRepo software.PackageWriter,
	sensorRepo sensor.Repository,
	branchRepo branch.Repository,
	tenantRepo tenant.Repository,
	auditRepo audit.Repository,
	log *logger.Logger,
) *Service {
	l := log.With("service", "ingest")

	return &Service{
		assetProcessor:     NewAssetProcessor(assetRepo, l),
		findingProcessor:   NewFindingProcessor(findingRepo, branchRepo, assetRepo, l),
		componentProcessor: NewComponentProcessor(compRepo, slog.New(l.Handler())),
		cveProcessor:       NewCVEProcessor(vulnRepo, l),
		validator:          NewValidator(),

		assetRepo:   assetRepo,
		findingRepo: findingRepo,
		vulnRepo:    vulnRepo,
		compRepo:    compRepo,
		sensorRepo:  sensorRepo,
		branchRepo:  branchRepo,
		tenantRepo:  tenantRepo,
		auditRepo:   auditRepo,

		coverageGuard: DefaultBlindingGuard(),

		logger: l,
	}
}

// SetAuditService wires the shared audit application service so ingest
// audit events (ingest.completed / ingest.partial_success / ingest.failed)
// are appended to the tenant's tamper-evident hash chain like every other
// tenant-scoped event.
//
// Pass the SAME instance used elsewhere in the process — see the auditSvc
// field comment for why a second instance is unsafe.
func (s *Service) SetAuditService(svc *auditapp.AuditService) {
	s.auditSvc = svc
}

// SetDataFlowRepository sets the data flow repository for persisting taint tracking traces.
func (s *Service) SetDataFlowRepository(repo vulnerability.DataFlowRepository) {
	s.findingProcessor.SetDataFlowRepository(repo)
}

// SetComponentRepository sets the component repository for linking findings to components.
func (s *Service) SetComponentRepository(repo software.PackageWriter) {
	s.findingProcessor.SetComponentRepository(repo)
}

// SetRepositoryExtensionRepository sets the repository extension repository for auto-creating
// repository extensions with web_url during asset ingestion.
func (s *Service) SetRepositoryExtensionRepository(repo asset.RepositoryExtensionRepository) {
	s.assetProcessor.SetRepositoryExtensionRepository(repo)
}

// SetRelationshipRepository sets the asset relationship repository for creating
// subdomain-to-domain relationships during asset ingestion.
func (s *Service) SetRelationshipRepository(repo asset.RelationshipRepository) {
	s.assetProcessor.SetRelationshipRepository(repo)
}

// SetAssetStateHistoryRepository wires the asset state-history store so the
// discovery scan workflow records appeared/recovered events. Optional.
func (s *Service) SetAssetStateHistoryRepository(repo asset.StateHistoryRepository) {
	s.assetProcessor.SetStateHistoryRepository(repo)
}

// SetCorrelator sets the asset correlator for IP-based deduplication (RFC-001).
func (s *Service) SetCorrelator(c *AssetCorrelator) {
	s.assetProcessor.SetCorrelator(c)
}

// SetDedupEnqueuer wires the duplicate-review enqueuer used when correlation
// detects multiple existing assets sharing identity (RFC-001).
func (s *Service) SetDedupEnqueuer(e DedupReviewEnqueuer) {
	s.assetProcessor.SetDedupEnqueuer(e)
}

// SetIdentityStore enables identifier-based asset matching (asset identity
// model); conflicts are raised as duplicate reviews through reviewer.
func (s *Service) SetIdentityStore(store IdentityStore, reviewer IdentityReviewer) {
	s.assetProcessor.SetIdentityStore(store, reviewer)
}

// SetFindingCreatedCallback sets the callback for when findings are created.
// This is used to trigger workflows when new findings are ingested.
func (s *Service) SetFindingCreatedCallback(callback FindingCreatedCallback) {
	s.findingProcessor.SetFindingCreatedCallback(callback)
}

// SetWebContentRecorder enables page monitoring ingest (RFC-138).
func (s *Service) SetWebContentRecorder(r WebContentRecorder) {
	s.assetProcessor.SetWebContentRecorder(r)
}

// SetWebEvidenceRecorder enables web evidence captures (RFC-081).
func (s *Service) SetWebEvidenceRecorder(r WebEvidenceRecorder) {
	s.assetProcessor.SetWebEvidenceRecorder(r)
}

// SetPageChangeNotifier schedules a new capture of a web service whose page
// changed (RFC-081).
func (s *Service) SetPageChangeNotifier(n PageChangeNotifier) {
	s.assetProcessor.SetPageChangeNotifier(n)
}

// SetAssetsObservedCallback sets the callback for every asset an ingest
// wrote, with the report's tool and observation time (asset freshness).
func (s *Service) SetAssetsObservedCallback(callback AssetsObservedCallback) {
	s.assetProcessor.SetAssetsObservedCallback(callback)
}

// SetAssetsDiscoveredCallback sets the callback for assets an ingest newly
// created (not merged, not manually created). It drives the asset_discovered
// workflow trigger and the new-internet-facing-asset notification.
func (s *Service) SetAssetsDiscoveredCallback(callback AssetsDiscoveredCallback) {
	s.assetProcessor.SetAssetsDiscoveredCallback(callback)
}

// SetAssetsExposedCallback sets the callback for existing assets a re-scan
// turned internet-facing. It drives the newly-exposed notification.
func (s *Service) SetAssetsExposedCallback(callback AssetsDiscoveredCallback) {
	s.assetProcessor.SetAssetsExposedCallback(callback)
}

// SetPriorityClassifier sets the priority classification service (RFC-004).
func (s *Service) SetPriorityClassifier(classifier PriorityClassifier) {
	s.findingProcessor.SetPriorityClassifier(classifier)
}

// SetRegressionHandler wires the follow-up on findings a scan reopened as
// regressions: a fresh SLA deadline and a ticket comment + notification
// (RFC-039 D2).
func (s *Service) SetRegressionHandler(h RegressionHandler) {
	s.findingProcessor.SetRegressionHandler(h)
}

// SetSLAApplier wires the SLA-deadline calculator used after priority
// classification (F3 wire). Nil-safe: when not wired, findings persist
// with NULL sla_deadline, matching pre-F3 behavior.
func (s *Service) SetSLAApplier(applier SLAApplier) {
	s.findingProcessor.SetSLAApplier(applier)
}

// SetAssignmentApplier wires the post-insert group-routing applier so
// scanner-ingested findings are auto-routed to groups via assignment rules.
// Nil-safe: when not wired, findings are not auto-routed (prior behavior).
func (s *Service) SetAssignmentApplier(applier AssignmentApplier) {
	s.findingProcessor.SetAssignmentApplier(applier)
}

// SetRemediationKeyApplier wires post-insert remediation-group key derivation
// (RFC-015). Nil-safe: when not wired, findings are not grouped.
// SetLicenseEvaluator wires the license policy evaluation after each write
// of an asset's packages.
func (s *Service) SetLicenseEvaluator(e LicenseEvaluator) {
	if s.componentProcessor != nil {
		s.componentProcessor.SetLicenseEvaluator(e)
	}
}

// SetVEXStatementApplier wires the organization's VEX statements, applied
// to the findings of every report.
func (s *Service) SetVEXStatementApplier(a VEXStatementApplier) {
	s.findingProcessor.SetVEXStatementApplier(a)
}

func (s *Service) SetRemediationKeyApplier(applier RemediationKeyApplier) {
	s.findingProcessor.SetRemediationKeyApplier(applier)
}

// SetExposureBridge wires the post-insert secret-scan → exposure-store bridge
// so hardcoded secrets surface in the Credentials/Exposures view. Nil-safe:
// when not wired, secret findings are not bridged (prior behavior).
func (s *Service) SetExposureBridge(bridge ExposureBridge) {
	s.findingProcessor.SetExposureBridge(bridge)
}

// SetSecretFingerprinter wires the keyed fingerprint stored for secret
// findings. Without it, secret findings carry no fingerprint.
func (s *Service) SetSecretFingerprinter(fp *vulnerability.SecretFingerprinter) {
	s.findingProcessor.SetSecretFingerprinter(fp)
}

// SetCorrelationStore wires cross-rule finding correlation (nil: off).
func (s *Service) SetCorrelationStore(c CorrelationStore) { s.findingProcessor.SetCorrelationStore(c) }

// SetVulnAliasResolver wires the feed's vulnerability id aliases into
// keying (nil: off).
func (s *Service) SetVulnAliasResolver(r VulnAliasResolver) {
	s.findingProcessor.SetVulnAliasResolver(r)
}

// SetIssueLinkStore wires same-issue links between findings (nil: off).
func (s *Service) SetIssueLinkStore(l IssueLinkStore) { s.findingProcessor.SetIssueLinkStore(l) }

// SetSuppressionChecker wires approved suppression-rule enforcement into the
// ingest finding path: a new finding matching an active (approved, non-expired)
// rule lands resolved+suppressed. Nil-safe: when not wired, findings are never
// suppressed at ingest (prior behavior).
func (s *Service) SetSuppressionChecker(checker SuppressionChecker) {
	s.findingProcessor.SetSuppressionChecker(checker)
}

// SetAssetExposureProjector wires the post-insert recon-asset → exposure-store
// projector so open ports, exposed services and weak/expiring TLS certificates
// surface continuously in the Exposure Register (CTEM Discovery). Nil-safe:
// when not wired, recon assets are not projected into exposures (prior behavior).
func (s *Service) SetAssetExposureProjector(p AssetExposureProjector) {
	s.assetExposureProjector = p
}

// =============================================================================
// Main Ingestion Methods
// =============================================================================

// Ingest processes a CTIS report from a sensor.
// This is the main entry point for all ingestion.
//
//nolint:cyclop,gocognit // Ingestion dispatches to multiple processors with validation
func (s *Service) Ingest(ctx context.Context, agt *sensor.Sensor, input Input) (*Output, error) {
	ctx = withIntakeName(ctx)
	// Validate sensor context
	if err := s.validateSensor(agt); err != nil {
		return nil, err
	}
	tenantID := *agt.TenantID
	// A shared sensor writes only the results of a shared job it holds,
	// into that job's tenant (RFC-040 §11.2, RFC-100 §8): never unsolicited.
	if agt.IsShared() && (input.Options.Binding.Kind != BindingCommand || input.Options.Binding.CommandID == nil) {
		return nil, shared.NewDomainError("FORBIDDEN", "a shared sensor reports only for a job it holds", shared.ErrForbidden)
	}

	report := input.Report
	if report == nil {
		return nil, shared.NewDomainError("INVALID_INPUT", "report is required", nil)
	}
	// The receiver's own id of this delivery: from the transport (a v2
	// report id, an import receipt, a job), else a new one. metadata.id is
	// the producer's idempotency key and never becomes one of our ids.
	reportID := strings.TrimSpace(input.ReportID)
	if reportID == "" {
		reportID = shared.NewID().String()
	}
	ctx = withReportID(ctx, reportID)
	ctx = withBountyMode(ctx, bountyModeFor(agt, input))
	// One name per tool from here on: a sensor released before a tool was
	// replaced still reports the old name (gitleaks -> betterleaks).
	if report.Tool != nil {
		report.Tool.Name = tooldom.CanonicalName(report.Tool.Name)
	}

	// Validate report limits
	if err := s.validator.ValidateReport(report); err != nil {
		return nil, err
	}
	// Every path (sensor, CI, import, connector, quarantine accept) applies
	// only a valid CTIS 2.0 document: canonical asset values, document
	// references that are never UUID-shaped, every finding on an asset of
	// the document. The protocol v2 receiver ran this already; the rest of
	// the paths meet it here, before anything is changed or stored.
	if err := report.Validate(); err != nil {
		return nil, shared.NewDomainError("INVALID_INPUT", "the report is not a valid CTIS 2.0 document",
			withCause(shared.ErrValidation, err))
	}
	nameRunRepository(report, input.Options.Binding)
	// properties carry no meaning in CTIS 2.0: the keys the stored model
	// keeps come from typed members and the io.openctem extension.
	adoptCTIS2Members(report, keepsOwnProperties(agt, input.Options))
	// The policies this ingest applies, before anything is written: no
	// snapshot, no ingest (the caller retries).
	policy, err := s.loadPolicySnapshot(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// SECURITY: mask a secret scanner's raw match wherever a finding
	// repeats it (title, description, message, tags, properties), before
	// anything is stored, fingerprinted, quarantined or logged.
	// Partial-fingerprint keys only the server writes are refused from the
	// report, and a raw secret the report carried is keyed (server HMAC)
	// before the masking below hides it, so two secrets that mask alike
	// stay two findings.
	s.findingProcessor.keyRawSecrets(tenantID, report)
	redactReportSecrets(report)
	// PRIVACY: e-mail addresses in any tool's finding text and evidence are
	// masked (local part), before anything is stored (email_mask.go).
	maskReportEmails(report)
	// Fill the normalized members a CTIS 1.4 report left empty from its
	// typed ids and native identity (interop.go), before the CVE catalog
	// step and the identity recipes read them.
	for i := range report.Findings {
		fillFromInterop(&report.Findings[i])
		webLocationFallback(&report.Findings[i])
	}
	// Cap sensor-supplied text before anything is stored or fingerprinted:
	// an oversized value is cut with a marker, the finding still lands
	// (RFC-040 §5.4).
	if n := capReportText(report); n > 0 {
		s.logger.Warn("ingest: capped oversized finding text",
			"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(),
			"report_id", reportID, "values_capped", n)
	}
	// Then what is longer than its column: stored shortened, kept complete in
	// the source data, counted on the receipt (long_values.go).
	shortened := shortenLongValues(report)

	// Result binding (RFC-040 §5.3). A server-side ingest (synthetic sensor,
	// zero id) is trusted. A sensor report without a command passes the
	// unsolicited gate unless the accept side ran it already: quarantined
	// (stored, not applied) or applied with the unsolicited limits.
	opts := input.Options
	// CTIS 2.0: a finding names its asset (asset_ref, required); it never
	// lands on an asset made up from the metadata or on "the only asset".
	opts.RequireAssetForFindings = true
	binding := opts.Binding
	// A server-side ingest (synthetic sensor, zero id) is trusted, except a
	// CI run's report: it has no sensor row either, and keeps its binding.
	// An edge page's report (RFC-159) keeps its limited binding too.
	if agt.ID.IsZero() && binding.Kind != BindingCIRun && binding.Kind != BindingEdge {
		binding = TrustedBinding()
	}
	// The "edge:" tool names belong to edge reports: no other source may
	// borrow the label, and an edge report always carries one.
	if (binding.Kind == BindingEdge) != (report.Tool != nil && hasEdgeToolPrefix(report.Tool.Name)) {
		return nil, ErrToolNotPermitted
	}
	if binding.Kind == BindingEdge && !agt.ID.IsZero() {
		return nil, shared.NewDomainError("FORBIDDEN", "an edge report is ingested by the platform, never by a sensor", shared.ErrForbidden)
	}
	if (binding.Kind == BindingCommand || binding.Kind == BindingLate) && binding.Tool != "" &&
		(report.Tool == nil || !tooldom.SameTool(binding.Tool, report.Tool.Name)) {
		return nil, ErrToolNotPermitted
	}
	// A command's report: its findings on a host the command's result names
	// as throttled are held (held.go).
	if binding.Kind == BindingCommand && binding.CommandID != nil {
		ctx = s.withRunHold(ctx, *binding.CommandID)
	}
	unsolicitedWarned := false
	if binding.Kind == BindingUnsolicited && !opts.Admitted {
		warned, err := s.admitUnsolicited(ctx, agt, tenantID, unsolicitedSubmission{
			Protocol: sensorresult.ProtocolV1, Route: opts.Route, ReportID: reportID, Report: report,
		})
		if err != nil {
			return nil, err
		}
		unsolicitedWarned = warned
	}
	// An unsolicited report never auto-resolves when its mode is quarantine
	// (owner decision Q6 (a)); in warn mode (saved, or the default for the
	// tenant's own trusted sensors) it keeps the previous behavior.
	// A late report (observations of a run that lost its lease) never
	// resolves anything either.
	unsolicitedMayResolve := binding.Kind != BindingEdge && binding.Kind != BindingLate && (binding.Kind != BindingUnsolicited ||
		s.unsolicitedMode(ctx, agt, tenantID) == sensorresult.ModeWarn)
	// From here on the intake stores: first the entry that says so.
	if ctx, err = s.beginIntake(ctx, agt, tenantID, report, reportID); err != nil {
		return nil, err
	}
	// Output-type binding (research/27 G12): a command-bound report may
	// carry only the asset types its tool produces or takes.
	sentFindings := len(report.Findings)
	sent := report
	report, findingsHeld, findingsLost, holds, mismatched, err := s.bindOutputTypesFlagged(ctx, agt, tenantID, binding, report, opts)
	if err != nil {
		return nil, err
	}
	outOfContract := sentFindings - len(report.Findings)
	packagesHeld := len(report.Dependencies) < len(sent.Dependencies)
	// Which channel reported the findings is the platform's to say, from
	// the principal: a sensor's metadata.source_type is ignored, so it can
	// never file its findings as a person's or an integration's.
	report.Metadata.Channel = ctis.Channel(principalSourceType(agt, binding, string(report.Metadata.Channel)))
	scope := newAlterScope(binding).withActor(ctx, opts.Actor)

	// metadata.id and channel come from the CTIS payload submitted by the
	// sensor. A compromised/malicious sensor can embed CR/LF in those
	// fields to forge log lines downstream (CodeQL go/log-injection).
	// Strip control chars before logging.
	s.logger.Info("ingesting report",
		"sensor_id", agt.ID.String(),
		"tenant_id", tenantID.String(),
		"report_id", reportID,
		"producer_report_id", sanitizeIngestLogField(report.Metadata.ID),
		"channel", sanitizeIngestLogField(string(report.Metadata.Channel)),
		"assets_count", len(report.Assets),
		"findings_count", len(report.Findings),
	)

	output := &Output{
		FindingsReceived:  sentFindings + max(opts.FindingsRefusedBeforeIngest, 0),
		ReportID:          reportID,
		Binding:           binding.String(),
		UnsolicitedWarned: unsolicitedWarned,
		policy:            policy,
		FindingsHeld:      findingsHeld,
		FindingsLost:      findingsLost,
		fileObserved:      opts.Receipt != nil && opts.Receipt.Kind == ingestreceipt.SourceUpload,
	}
	output.addOutcome(ingestreceipt.OutcomeUnresolvedRef, opts.FindingsRefusedBeforeIngest)
	output.addOutcome(ingestreceipt.OutcomeOutOfContract, outOfContract)
	for code, n := range shortened {
		output.addOutcome(code, n)
	}
	if holds != nil {
		output.HeldAssetRefs, output.HeldFindings, output.HoldLost = holds.assetRefs, holds.findings, holds.lost
		output.findingsLeft(sentFindings, holds.findings)
	}
	addRefusedItems(output, sent, holds, opts.RefusedItems)
	if mismatched != nil {
		output.ContractMismatchTypes, output.ContractMismatchRefs = mismatched.Types, mismatched.AssetRefs
	}
	// A source the organization stopped using: nothing of its report is
	// applied (no asset, no finding); the receipt counts every finding it
	// sent as source_retired, so the refusal is never silent.
	if s.refuseRetiredSource(ctx, agt, tenantID, binding, opts, reportID, report, output) {
		s.endIntake(ctx)
		return output, nil
	}
	// Web endpoints (and legacy discovered_url assets) go to the web surface
	// sub-inventory under their origin asset, never one asset per URL.
	// Detection rules read the web services before anything is stored
	// (fingerprints join the assets' technologies).
	// Detection rules run first, so a technology a rule detects keeps its
	// rule source; the facts template info matches prove (technologies,
	// header posture, web surface) then join their report assets without
	// repeating it (info_facts.go).
	factsMap := s.templateFactsMap(ctx)
	report, detections := s.detectThenApplyFacts(ctx, tenantID, report, factsMap, scope)
	report, endpoints := s.planEndpoints(report, binding, output)

	// Load tenant settings once for both asset processing and finding processing
	tenantRules, assetIdentityCfg, reconcilePolicy := s.loadTenantIngestConfig(ctx, tenantID)
	// Who this report is for attribute reconciliation (RFC-069), and when
	// its source saw what it reports.
	sourceKind, sourceName := reportSource(binding, opts, report)
	trustedCollector := binding.Kind == BindingUnsolicited && s.trustedCollector(ctx, agt, tenantID)
	if trustedCollector {
		// A trusted collector reports the tenant's own inventory systems.
		sourceKind = asset.SourceKindIntegration
	}
	packagesSeenAt := statedPackageTime(report, binding, time.Now())
	clampReportTimestamp(report, binding, time.Now())
	observedAt := reportObservedAt(report, time.Now())
	if opts.RanAgain {
		ctx = vulnerability.WithOldReport(ctx, observedAt)
	}
	sourceRun := binding.Run()
	if binding.Kind == BindingTrusted {
		sourceRun = opts.SourceRun
	}
	scope.untrusted = untrustedAttributes(reconcilePolicy, sourceKind, sourceName)
	scope.lowersExposure = sourceKind.MayLowerExposure()
	// A trusted collector's report: its source's sightings, and for a
	// complete report the existing assets the source owns.
	collector := s.collectorScopeFor(ctx, trustedCollector, agt.ID, tenantID, report)
	scope.collector = collector

	// Step 1: Process assets using batch operations
	assetMap, err := s.assetProcessor.processBatch(assetdiscovery.WithStepRun(ctx, binding.StepRunID), tenantID, report, output, assetIdentityCfg, opts.RequireAssetForFindings, scope)
	if err != nil && noteRetryable(output, err) {
		// A database blip, timeout or write conflict: the asset upsert is
		// one transaction, so nothing of it was written. Stop here and let
		// the report run again; counting its findings as rejected would
		// let the sensor delete data the platform never stored.
		s.logger.Warn("asset batch hit a transient store error; the report is retried",
			"report_id", reportID, "error", logger.SanitizeError(err))
		return nil, retryLater("assets", err)
	}
	if err != nil {
		s.logger.Error("failed to process assets batch", "error", logger.SanitizeError(err))
		// Continue with partial results, but say so: the asset upsert is one
		// transaction, so a failure here drops every asset in the report and
		// the findings on new ones. It was logged only, and the sensor got a
		// clean response.
		addError(output, fmt.Sprintf("assets: %v", err))
	}

	// A restricted upload creates no asset, so every asset it maps must be
	// one its actor may change; drop any other (an id a concurrent create
	// race remapped to an existing row) with its findings.
	if scope.actorRestricted() {
		for ref, id := range assetMap {
			if scope.actorDenies(id) {
				delete(assetMap, ref)
				skipOutOfScope(output, ref)
			}
		}
	}

	output.AssetMap = assetMap
	s.recordVantage(ctx, agt, tenantID, binding, report, observedAt)
	s.recordCollectorSightings(ctx, collector, scope, observedAt, assetMap)

	// The tracked values this report states (RFC-069), before findings are
	// prioritized on the assets' criticality and exposure.
	src := attributeSource{kind: sourceKind, name: sourceName, run: sourceRun}
	s.recordAttributes(ctx, tenantID, scope, src, observedAt, report, assetMap)
	// What the findings' responses say the assets run joins the
	// technologies, for versions the inventory already holds.
	seen, restored := s.withResponseSoftware(ctx, tenantID, scope, src, report, assetMap)
	written := s.recordSets(ctx, tenantID, scope, src, observedAt, seen, binding, assetMap)
	s.settleProviderAnswers(ctx, tenantID, scope, written, output)
	// What each asset was fingerprinted with (RFC-112), after the sets
	// decided which technologies the asset shows.
	s.recordTechnologies(ctx, tenantID, scope, src, observedAt, seen, assetMap)
	s.recordDetectionRules(ctx, tenantID, scope, binding, detections, assetMap, observedAt)
	if binding.Kind == BindingTrusted && sourceKind == asset.SourceKindImport {
		s.holdImportCandidates(ctx, tenantID, scope, report, assetMap, output)
	}

	if s.groupRules != nil && output.AssetsCreated+output.AssetsUpdated > 0 {
		s.groupRules.NotifyAssetsChanged(tenantID)
	}

	s.logger.Debug("asset processing complete",
		"assets_created", output.AssetsCreated,
		"assets_updated", output.AssetsUpdated,
		"asset_map_size", len(assetMap),
	)

	// Step 1a: attribution of what a sensor report wrote (RFC-036 §6.4,
	// research/22 E7): command-bound and unsolicited sensor reports.
	// Best-effort.
	if binding.Kind == BindingCommand || binding.Kind == BindingUnsolicited {
		toolName := ""
		if report.Tool != nil {
			toolName = report.Tool.Name
		}
		s.stampScanAttribution(ctx, agt, tenantID, binding, scope, toolName, reportID, assetMap)
	}
	if binding.Kind == BindingEdge {
		s.stampEdgeAttribution(ctx, tenantID, scope, opts.SourceName, reportID)
	}
	// What a workflow step's report wrote, for the stages chained after it.
	s.recordStepOutputs(ctx, tenantID, binding, scope)
	// The names in the certificates this report wrote become candidate
	// subdomains under the tenant's roots (cert_names.go). Best-effort.
	s.promoteCertificateNames(ctx, tenantID, binding, report, assetMap)

	// Step 1b: Project recon-discovered assets (open ports, exposed services,
	// TLS certificates) into the Exposure Register. Best-effort — a failure here
	// must never abort ingest. Only the relevant CTIS asset types are re-loaded
	// (by their AUTHORITATIVE persisted id, so the exposure→asset FK is valid),
	// keeping non-recon scans (which create no such assets) free of extra work.
	if s.assetExposureProjector != nil && !opts.NoExposureProjection {
		s.projectAssetExposures(ctx, tenantID, report, assetMap)
	}

	// Step 1c: the web endpoints, under their persisted origin assets.
	s.recordEndpoints(ctx, agt, tenantID, binding, scope, endpoints, assetMap, report, output)
	// The findings' web locations name their endpoints through this.
	ctx = withWebRefs(ctx, endpoints.resolveRefs(assetMap))

	// What the report may do to a repository's package list.
	inventory := s.inventoryModes(ctx, agt, binding, report, assetMap, tenantRules, output)

	// Step 1d: the software the assets run (RFC-066). Best-effort.
	s.recordSoftware(ctx, tenantID, scope, seen, assetMap, inventory, packagesSeenAt)
	// A restored version changes what the version matches rest on.
	if len(restored) > 0 && s.software.sink != nil {
		s.software.sink.SoftwareChanged(tenantID, restored)
	}

	// Step 2: Process dependencies/components (SBOM)
	if s.compRepo != nil && s.componentProcessor != nil && len(report.Dependencies) > 0 {
		if err := s.componentProcessor.ProcessBatch(ctx, tenantID, report, assetMap,
			PackageChannel(!agt.ID.IsZero() && binding.Kind != BindingCIRun, string(report.Metadata.Channel)), packageRules{modes: inventory, addOnly: opts.AddPackagesOnly || opts.RanAgain,
				observedAt: packagesSeenAt, complete: completePackageLists(report, binding, packagesHeld, inventory)}, output); err != nil {
			s.logger.Error("failed to process components batch", "error", err)
			// Continue with partial results
		}
		if output.retryErr != nil {
			// A package list the store could not take for now: finishing the
			// report would leave the asset with its old list.
			s.logger.Warn("package write hit a transient store error; the report is retried",
				"report_id", reportID, "error", logger.SanitizeError(output.retryErr))
			return nil, retryLater("packages", output.retryErr)
		}
	}

	// Step 2b: Upsert CVE catalog entries from findings. Protocol v2 only
	// reads the catalog: a sensor never writes the global vulnerability
	// catalog (RFC-026 §5.3); it is written by trusted feeds.
	var (
		cveMap map[string]shared.ID
		cveErr error
	)
	if opts.NoCatalogWrites {
		cveMap, cveErr = s.cveProcessor.LookupBatch(ctx, report)
	} else {
		cveMap, cveErr = s.cveProcessor.ProcessBatch(ctx, report, output)
	}
	if cveErr != nil && noteRetryable(output, cveErr) {
		// Findings stored now would lose their catalog link for good.
		s.logger.Warn("CVE lookup hit a transient store error; the report is retried",
			"report_id", reportID, "error", logger.SanitizeError(cveErr))
		return nil, retryLater("cves", cveErr)
	}
	if cveErr != nil {
		s.logger.Warn("CVE upsert failed; findings will not be linked to vulnerability catalog",
			"error", cveErr)
		cveMap = map[string]shared.ID{}
		// Record the failure so the audit log reflects partial/failed rather than
		// completed: every finding here persists with a nil VulnerabilityID, and
		// createIngestAuditLog derives run status from len(output.Errors). Without
		// this the degraded run was silently audited as a success.
		addError(output, fmt.Sprintf("cve upsert failed: %v", cveErr))
	}

	// The version-match tool name belongs to the inventory matcher (RFC-066):
	// only it may create findings under it, and only its own findings are
	// closed when software changes. A report claiming it is refused.
	if report.Tool != nil && tooldom.SameTool(report.Tool.Name, softwarematch.ToolName) && len(report.Findings) > 0 {
		addError(output, "findings: the tool name "+softwarematch.ToolName+" is reserved")
		output.addOutcome(ingestreceipt.OutcomeReservedTool, len(report.Findings))
		report.Findings = nil
	}

	// Step 2b: info matches of template scanners become exposures, not
	// findings (info_matches.go).
	if err := s.routeInfoMatches(ctx, tenantID, report, assetMap, output, binding, factsMap, scope); err != nil {
		s.logger.Warn("filing info matches hit a transient store error; the report is retried",
			"report_id", reportID, "error", logger.SanitizeError(err))
		return nil, retryLater("exposures", err)
	}

	s.stageSourceScope(ctx, tenantID, report, scope)

	// The host checks of a network scanner, whether or not the report also
	// lists findings (va_evidence.go).
	s.findingProcessor.recordVAHostChecks(ctx, tenantID, report, scope)

	// Step 2c: Process findings using batch operations (if findingRepo is available)
	if s.findingRepo != nil && len(report.Findings) > 0 {
		if err := s.findingProcessor.processBatch(withClosingResource(ctx, closingResource(binding, reportID)), agt, tenantID, report, assetMap, tenantRules, output, cveMap,
			opts.RequireAssetForFindings, scope, sourceIdentity(agt, binding, opts, report)); err != nil {
			s.logger.Error("failed to process findings batch", "error", err)
			// Continue with partial results
		}
		output.failedAsSent()
		if output.retryErr != nil {
			// A finding write failed for a transient reason: the findings
			// it kept out are not rejected, the report runs again (the
			// ones already written are re-sighted by fingerprint, not
			// duplicated), and no receipt is recorded for this attempt.
			s.logger.Warn("findings batch hit a transient store error; the report is retried",
				"report_id", reportID, "error", logger.SanitizeError(output.retryErr))
			return nil, retryLater("findings", output.retryErr)
		}
		if report.Tool != nil {
			s.auditSourceResolve(ctx, tenantID, binding, report.Tool.Name, output)
			s.auditVEX(ctx, tenantID, binding, report.Tool.Name, output)
		}
	}

	// What a hostname-scoped command's report named outside its targets was
	// dropped above (job_bound.go): count and audit it once.
	s.reportOutsideJob(ctx, agt, tenantID, binding, report, output)

	// Step 2d: takeover-template findings confirm open dangling CNAMEs
	// (RFC-036 P1); command-bound reports only. Best-effort.
	s.confirmTakeovers(ctx, agt, tenantID, binding, scope, report, assetMap)

	// Step 3: a protocol v1 report never closes findings (research 18 F3). A
	// scan closes default-branch findings only through the per-command
	// evaluation of a protocol v2 run (evaluateRepoCoverage): the command
	// completed with exit 0, nothing was rejected, the same tool and scan
	// profile, behind the blinding guard. A v1 report proves none of that,
	// and an unbound report or a tenant upload never closes (owner decision
	// O11). The per-branch occurrence sweep below is unchanged.
	if !opts.DeferAutoResolve && s.findingRepo != nil && report.Tool != nil && input.ShouldAutoResolve() {
		s.logger.Info("auto-resolve skipped: only a protocol v2 run bound to a command closes findings",
			"tool_name", sanitizeIngestLogField(report.Tool.Name), "binding", binding.String())
	}

	// Step 3b: Per-branch occurrence auto-resolve (branch-aware occurrence
	// model) for a report bound to a command that already completed by
	// itself, with full coverage: it marks the occurrences on the SCANNED
	// branch the scan no longer reports as auto_fixed. It only touches
	// occurrence rows. A run that exited non-zero, was killed or that the
	// sensor stopped proves nothing about what it did not report
	// (research/467 F6), and a report that lists an unfinished target is not
	// full. An unbound (warn mode) report marks nothing; a CI run's branch is
	// swept when the run is judged (EvaluateCIRunCoverage). Skipped when
	// this ingest could not record its occurrences: the sweep would mark the
	// findings it did see as gone from the branch.
	if !opts.DeferAutoResolve && unsolicitedMayResolve && !output.BranchOccurrencesFailed && !scope.actorRestricted() && input.IsFullCoverage() && s.findingRepo != nil && s.branchRepo != nil &&
		report.Tool != nil &&
		report.Metadata.Branch != nil && report.Metadata.Branch.Name != "" &&
		s.v1RunMaySweepBranch(ctx, tenantID, binding, report.Metadata) {
		toolName := report.Tool.Name
		scanID := reportID
		branchName := report.Metadata.Branch.Name
		for _, assetID := range assetMap {
			if (binding.Kind == BindingCommand || binding.Kind == BindingCIRun) && !scope.allowedAsset(assetID) {
				continue
			}
			br, err := s.branchRepo.GetByName(ctx, assetID, branchName)
			if err != nil || br == nil {
				continue // not a repository asset / branch not tracked — skip
			}
			// Marks the branch's own occurrences only; the canonical
			// finding changes through a command-bound protocol v2 run
			// (sweepRunBranchOccurrences) or a judged CI run
			// (EvaluateCIRunCoverage).
			n, err := s.sweepBranchOccurrences(ctx, tenantID, br, toolName, scanID, false)
			if err != nil {
				s.logger.Warn("failed to auto-resolve stale branch occurrences",
					"asset_id", assetID.String(), "branch", branchName, "error", err)
			} else if n > 0 {
				s.logger.Info("auto-resolved stale branch occurrences",
					"asset_id", assetID.String(), "branch", branchName, "count", n)
			}
		}
	}

	// Step 5: Update sensor statistics (with proper error handling). A v2
	// report counts once, when it completes (recordV2ReportStats).
	if !opts.DeferSensorStats {
		s.updateSensorStatsAsync(agt.ID, output)
	}

	s.logger.Info("ingestion complete",
		"report_id", output.ReportID,
		"assets_created", output.AssetsCreated,
		"assets_updated", output.AssetsUpdated,
		"findings_created", output.FindingsCreated,
		"findings_updated", output.FindingsUpdated,
		"findings_auto_resolved", output.FindingsAutoResolved,
		"findings_auto_reopened", output.FindingsAutoReopened,
		"components_created", output.ComponentsCreated,
		"dependencies_linked", output.DependenciesLinked,
		"errors", len(output.Errors),
	)

	recordWithheld(output)

	// Step 5b: the receipt of the upload or run this report belongs to.
	s.recordReceipt(ctx, agt, tenantID, binding, opts, report, output)
	s.recordStepInfo(ctx, tenantID, binding, output)

	// Step 6: Create audit log for ingestion
	s.createIngestAuditLog(ctx, agt, tenantID, report, output)
	s.endIntake(ctx)

	return output, nil
}

// projectAssetExposures re-loads the recon-discovered assets (open ports,
// exposed services, TLS certificates) by their AUTHORITATIVE persisted ids and
// hands them to the exposure projector. Loading by persisted id (from assetMap,
// already reconciled to the ids the DB actually wrote) keeps the exposure→asset
// FK valid. Best-effort: any error is logged and never aborts ingest.
func (s *Service) projectAssetExposures(ctx context.Context, tenantID shared.ID, report *ctis.Report, assetMap map[string]shared.ID) {
	if s.assetRepo == nil || len(assetMap) == 0 {
		return
	}

	// Select the persisted ids of the exposure-relevant asset types only, so a
	// non-recon scan (which produces none) does no extra work.
	seen := make(map[shared.ID]bool)
	ids := make([]shared.ID, 0)
	for i := range report.Assets {
		switch report.Assets[i].Type {
		case ctis.AssetTypeService, ctis.AssetTypeWebOrigin, ctis.AssetTypeCertificate:
			id, ok := assetMap[report.Assets[i].ID]
			if !ok || id.IsZero() || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}

	found, err := asset.LoadByIDs(ctx, s.assetRepo, tenantID, ids)
	if err != nil {
		s.logger.Warn("failed to load assets for exposure projection", "error", logger.SanitizeError(err))
		return
	}
	assets := make([]*asset.Asset, 0, len(found))
	for _, id := range ids {
		if a := found[id]; a != nil {
			assets = append(assets, a)
		}
	}
	if len(assets) == 0 {
		return
	}

	if err := s.assetExposureProjector.ProjectAssets(ctx, tenantID, assets); err != nil {
		s.logger.Warn("asset exposure projection failed", "error", err)
	}
}

// CheckFingerprints checks which fingerprints already exist in the database,
// among the findings on assets the sensor reaches (sensor_reach.go): a
// fingerprint outside its reach is answered as missing.
func (s *Service) CheckFingerprints(ctx context.Context, agt *sensor.Sensor, input CheckFingerprintsInput) (*CheckFingerprintsOutput, error) {
	// Platform sensors must have tenant context from job assignment
	if agt.TenantID == nil {
		return nil, fmt.Errorf("sensor has no tenant context: platform sensors require job assignment")
	}
	tenantID := *agt.TenantID

	reach, err := s.reachOf(ctx, agt, tenantID)
	if err != nil {
		return nil, err
	}
	known, err := s.findingProcessor.knownFingerprints(ctx, tenantID, input.Fingerprints)
	if err != nil {
		return nil, err
	}
	if known, err = s.reachableFingerprints(ctx, tenantID, reach, known); err != nil {
		return nil, err
	}
	existing := make([]string, 0, len(input.Fingerprints))
	missing := make([]string, 0, len(input.Fingerprints))
	for _, fp := range input.Fingerprints {
		if _, ok := known[fp]; ok {
			existing = append(existing, fp)
		} else {
			missing = append(missing, fp)
		}
	}

	return &CheckFingerprintsOutput{
		Existing: existing,
		Missing:  missing,
	}, nil
}

// NewVsBase computes which of the given fingerprints are new relative to a PR's
// base/target branch (RFC-008 Phase 3). A finding already open on the base
// branch is pre-existing tech debt — not introduced by the PR — so a PR gate /
// inline comments should focus on the genuinely-new set. Tenant-scoped via the
// authenticated sensor. If the repository or base branch is unknown (no history),
// every fingerprint is treated as new; so is a repository outside the sensor's
// reach (sensor_reach.go), with the same answer, so it is no existence oracle.
func (s *Service) BaselineDiff(ctx context.Context, agt *sensor.Sensor, input BaselineDiffInput) (*BaselineDiffOutput, error) {
	if agt == nil || agt.TenantID == nil {
		return nil, fmt.Errorf("sensor has no tenant context: platform sensors require job assignment")
	}
	tenantID := *agt.TenantID

	allNew := func() *BaselineDiffOutput {
		return &BaselineDiffOutput{New: append([]string{}, input.Fingerprints...), BaseBranchKnown: false}
	}

	if len(input.Fingerprints) == 0 {
		return &BaselineDiffOutput{New: []string{}, BaseBranchKnown: false}, nil
	}
	if input.Repository == "" || input.BaseBranch == "" || s.assetRepo == nil || s.branchRepo == nil || s.findingRepo == nil {
		return allNew(), nil
	}

	reach, err := s.reachOf(ctx, agt, tenantID)
	if err != nil {
		return nil, err
	}
	repoAsset, err := s.assetRepo.GetByName(ctx, tenantID, input.Repository)
	if err != nil || repoAsset == nil {
		return allNew(), nil // unknown repo → no base history
	}
	if !reach.covers(repoAsset.Name(), repoAsset.Properties()) {
		return allNew(), nil // outside the sensor's reach: answered as unknown
	}
	baseBranch, err := s.branchRepo.GetByName(ctx, repoAsset.ID(), input.BaseBranch)
	if err != nil || baseBranch == nil {
		return allNew(), nil // base branch never scanned → all new
	}

	openOnBase, err := s.findingRepo.FingerprintsOpenOnBranch(ctx, tenantID, baseBranch.ID(), input.Fingerprints)
	if err != nil {
		return nil, fmt.Errorf("query fingerprints open on base branch: %w", err)
	}

	newFps, preFps := partitionByBaseline(input.Fingerprints, openOnBase)
	return &BaselineDiffOutput{New: newFps, PreExisting: preFps, BaseBranchKnown: true}, nil
}

// partitionByBaseline splits fingerprints into those NOT already open on the
// base branch (new — introduced by the PR) and those that are (pre-existing).
func partitionByBaseline(fingerprints, openOnBase []string) (newFps, preExisting []string) {
	pre := make(map[string]bool, len(openOnBase))
	for _, fp := range openOnBase {
		pre[fp] = true
	}
	newFps = make([]string, 0, len(fingerprints))
	preExisting = make([]string, 0, len(openOnBase))
	for _, fp := range fingerprints {
		if pre[fp] {
			preExisting = append(preExisting, fp)
		} else {
			newFps = append(newFps, fp)
		}
	}
	return newFps, preExisting
}

// =============================================================================
// Validation Methods
// =============================================================================

// reservedAutoResolveTools are tool names stamped on findings that do NOT come
// from a sensor-run scanner (platform imports, pentest / manual entry). An
// sensor-pushed report claiming one of these names must never drive
// auto-resolve: the "not seen in this scan" sweep would close another source's
// findings. Compared case-insensitively.
var reservedAutoResolveTools = map[string]struct{}{
	"defectdojo":     {}, // DefectDojo platform import
	"pentest":        {},
	"pentest-manual": {}, // pentest campaign findings
	"manual":         {},
	"burp_suite":     {}, // Burp XML import (pentest)
	"csv_import":     {}, // CSV finding import (pentest)
}

// validateSensor checks if the sensor is valid for ingestion.
func (s *Service) validateSensor(agt *sensor.Sensor) error {
	if agt == nil {
		return shared.NewDomainError("UNAUTHORIZED", "sensor authentication required", shared.ErrUnauthorized)
	}

	if agt.TenantID == nil {
		return shared.NewDomainError(CodeNoTenantContext, "sensor has no tenant context: platform sensors require job assignment", nil)
	}

	// Check sensor status
	if !agt.Status.CanAuthenticate() {
		return shared.NewDomainError("FORBIDDEN", "sensor is not active", shared.ErrForbidden)
	}

	return nil
}

// =============================================================================
// Helper Methods
// =============================================================================

// updateSensorStatsAsync updates sensor statistics asynchronously with proper error handling.
func (s *Service) updateSensorStatsAsync(sensorID shared.ID, output *Output) {
	// Skip for synthetic ingests with no real sensor (e.g. tenant-initiated
	// .nessus upload via the synthetic-sensor path) — there is no sensor row to
	// update, and a zero ID would just produce a no-op write + a noisy warning.
	if sensorID.IsZero() {
		return
	}
	s.background("ingest:sensor-stats", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		s.statsUpdateMu.Lock()
		defer s.statsUpdateMu.Unlock()

		if err := s.sensorRepo.IncrementStats(
			ctx,
			sensorID,
			int64(output.FindingsCreated),
			1, // scans
			int64(len(output.Errors)),
		); err != nil {
			s.logger.Warn("failed to update sensor stats", "sensor_id", sensorID.String(), "error", err)
		}
	})
}

// recordV2ReportStats adds a completed protocol v2 report to its sensor's
// totals, as a v1 ingest does: one scan, the findings it accepted and its item
// errors. Finalization runs once per report, so a report counts once however
// many segments or retries it took. A failed update is logged, not returned:
// the report is already complete.
func (s *Service) recordV2ReportStats(ctx context.Context, rep *ingestreport.Report) {
	if s.sensorRepo == nil || rep == nil || rep.SensorID.IsZero() {
		return
	}
	var findings, errs int64
	for _, o := range rep.Outcomes {
		findings += int64(o.AcceptedFindings)
		errs += int64(len(o.Errors))
	}
	if err := s.sensorRepo.IncrementStats(ctx, rep.SensorID, findings, 1, errs); err != nil {
		s.logger.Warn("failed to update sensor stats", "sensor_id", rep.SensorID.String(), "error", err)
	}
}

// createIngestAuditLog creates an audit log entry for the ingestion result.
// This provides visibility for debugging when ingestion has issues.
func (s *Service) createIngestAuditLog(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, report *ctis.Report, output *Output) {
	if s.auditSvc == nil && s.auditRepo == nil {
		return
	}

	// Determine action based on result
	action := audit.ActionIngestCompleted
	result := audit.ResultSuccess
	if len(output.Errors) > 0 {
		if output.FindingsCreated > 0 || output.FindingsUpdated > 0 {
			action = audit.ActionIngestPartialSuccess
		} else {
			action = audit.ActionIngestFailed
			result = audit.ResultFailure
		}
	}

	// Create resource ID from report metadata
	resourceID := output.ReportID
	if resourceID == "" {
		resourceID = UnknownValue
	}

	// Build tool name for display
	toolName := UnknownValue
	if report.Tool != nil && report.Tool.Name != "" {
		toolName = report.Tool.Name
	}

	// Build message
	var message string
	switch action {
	case audit.ActionIngestCompleted:
		message = fmt.Sprintf("Ingestion completed: %d findings created, %d updated", output.FindingsCreated, output.FindingsUpdated)
	case audit.ActionIngestPartialSuccess:
		message = fmt.Sprintf("Ingestion partial success: %d findings created, %d updated, %d errors", output.FindingsCreated, output.FindingsUpdated, len(output.Errors))
	case audit.ActionIngestFailed:
		message = fmt.Sprintf("Ingestion failed: %d errors", len(output.Errors))
	}

	metadata := map[string]any{
		"sensor_id":              agt.ID.String(),
		"sensor_name":            agt.Name,
		"report_id":              output.ReportID,
		"channel":                string(report.Metadata.Channel),
		"findings_count":         len(report.Findings),
		"findings_created":       output.FindingsCreated,
		"findings_updated":       output.FindingsUpdated,
		"findings_skipped":       output.FindingsSkipped,
		"findings_auto_resolved": output.FindingsAutoResolved,
		"findings_auto_reopened": output.FindingsAutoReopened,
		"assets_created":         output.AssetsCreated,
		"assets_updated":         output.AssetsUpdated,
		"error_count":            len(output.Errors),
		"binding":                output.Binding,
	}
	if output.AssetsLimited > 0 {
		metadata["assets_limited"] = output.AssetsLimited
	}
	if output.ReopensWithheld > 0 {
		metadata["reopens_withheld"] = output.ReopensWithheld
	}
	if output.UnsolicitedWarned {
		// Tenant mode warn: quarantine mode would have held this report.
		metadata["unsolicited_warned"] = true
	}

	// Include first few errors for debugging (limit to 5 to avoid huge audit logs)
	if len(output.Errors) > 0 {
		errorsToInclude := output.Errors
		if len(errorsToInclude) > 5 {
			errorsToInclude = errorsToInclude[:5]
		}
		metadata["errors"] = errorsToInclude
	}

	// Include detailed info about failed findings (limit to 10 for audit log size)
	if len(output.FailedFindings) > 0 {
		failedToInclude := output.FailedFindings
		if len(failedToInclude) > 10 {
			failedToInclude = failedToInclude[:10]
		}
		// Convert to map slice for JSON serialization
		failedDetails := make([]map[string]any, len(failedToInclude))
		for i, ff := range failedToInclude {
			failedDetails[i] = map[string]any{
				"index":       ff.Index,
				"fingerprint": ff.Fingerprint,
				"rule_id":     ff.RuleID,
				"file_path":   ff.FilePath,
				"line":        ff.Line,
				"error":       ff.Error,
			}
		}
		metadata["failed_findings"] = failedDetails
		metadata["failed_findings_total"] = len(output.FailedFindings)
	}

	// Include branch info if available
	if report.Metadata.Branch != nil {
		metadata["branch_name"] = report.Metadata.Branch.Name
		metadata["is_default_branch"] = report.Metadata.Branch.IsDefaultBranch
		if report.Metadata.Branch.CommitSHA != "" {
			metadata["commit_sha"] = report.Metadata.Branch.CommitSHA
		}
	}

	actx := auditapp.AuditContext{TenantID: tenantID.String()}
	event := auditapp.AuditEvent{
		Action:       action,
		ResourceType: audit.ResourceTypeIngest,
		ResourceID:   resourceID,
		ResourceName: toolName,
		Result:       result,
		Message:      message,
		Metadata:     metadata,
	}

	if s.queueEntry(ctx, actx, event) {
		return // written with the end of the intake
	}
	// Without a queue (tests): written beside the ingest.
	s.background("ingest:audit-log", func() {
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()

		if err := s.writeIngestAuditLog(auditCtx, actx, event); err != nil {
			s.logger.Warn("failed to persist ingest audit log",
				"error", err,
				"action", action,
				"report_id", logger.SanitizeValue(resourceID),
			)
		}
	})
}

// writeIngestAuditLog persists one ingest audit event.
//
// Preferred path is the shared audit service. The direct-repository path is
// a fallback for callers that never wired the service; the database chains
// the row either way (trigger audit_log_chain_append), but the fallback
// skips the service's actor and API-key attribution, so it still warns.
func (s *Service) writeIngestAuditLog(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error {
	if s.queueEntry(ctx, actx, event) {
		return nil
	}
	if s.auditSvc != nil {
		return s.auditSvc.LogEvent(ctx, actx, event)
	}

	s.logger.Warn("ingest audit service not wired; audit log written without actor attribution",
		"action", event.Action.String(),
		"tenant_id", actx.TenantID,
	)

	auditLog, err := audit.NewAuditLog(event.Action, event.ResourceType, event.ResourceID, event.Result)
	if err != nil {
		return fmt.Errorf("build ingest audit log: %w", err)
	}
	if tenantID, err := shared.IDFromString(actx.TenantID); err == nil {
		auditLog.WithTenantID(tenantID)
	}
	auditLog.WithResourceName(event.ResourceName).WithMessage(event.Message)
	for k, v := range event.Metadata {
		auditLog.WithMetadata(k, v)
	}
	return s.auditRepo.Create(ctx, auditLog)
}

// =============================================================================
// Utility Functions
// =============================================================================

// UnmarshalReport parses a CTIS report from JSON bytes.
func UnmarshalReport(data []byte) (*ctis.Report, error) {
	var report ctis.Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to unmarshal CTIS report: %w", err)
	}
	return &report, nil
}

// AssetChangeNotifier is told when assets of a tenant were created or
// changed (*asset.GroupRuleScheduler).
type AssetChangeNotifier interface {
	NotifyAssetsChanged(tenantID shared.ID)
}

// SetAssetChangeNotifier wires the evaluation of rule groups after a report
// created or updated assets.
func (s *Service) SetAssetChangeNotifier(n AssetChangeNotifier) { s.groupRules = n }

// loadTenantIngestConfig reads the organization's branch rules, asset identity
// config and reconciliation policy. When the tenant cannot be loaded ingest
// goes on with the platform defaults rather than refuse a report, but the
// organization's rules did not apply: that is logged.
func (s *Service) loadTenantIngestConfig(ctx context.Context, tenantID shared.ID) (branch.BranchTypeRules, *CorrelationConfig, asset.ReconciliationPolicy) {
	var tenantRules branch.BranchTypeRules
	var assetIdentityCfg *CorrelationConfig
	reconcilePolicy := asset.DefaultReconciliationPolicy()
	if s.tenantRepo == nil {
		return tenantRules, assetIdentityCfg, reconcilePolicy
	}
	t, err := s.tenantRepo.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		s.logger.Warn("ingest: tenant settings not loaded; default identity and reconciliation rules used",
			"tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return tenantRules, assetIdentityCfg, reconcilePolicy
	}
	settings := t.TypedSettings()
	tenantRules = settings.Branch.TypeRules
	// Per-tenant asset identity config (RFC-001)
	aiSettings := settings.AssetIdentity
	cfg := s.assetProcessor.defaultCorrelationConfig().WithTenantOverrides(
		aiSettings.StaleAssetDays, aiSettings.MaxIPsPerAsset,
	)
	assetIdentityCfg = &cfg
	if p, perr := settings.AssetReconciliation.Policy(); perr == nil {
		reconcilePolicy = p
	}
	return tenantRules, assetIdentityCfg, reconcilePolicy
}

// SetTagGovernor wires the check that keeps a report from setting a tag that
// a team access rule, approval rule, scan window or assignment rule reads.
func (s *Service) SetTagGovernor(g TagGovernor) { s.assetProcessor.SetTagGovernor(g) }
