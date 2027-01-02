package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2/fingerprint"
	"github.com/openctemio/ctis/v2/severity"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	evidenceapp "github.com/openctemio/openctem/server/internal/app/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/compliancecheck"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FindingCreatedCallback is called when findings are created during ingestion.
type FindingCreatedCallback func(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding)

// FindingProcessor handles batch finding processing.
type FindingProcessor struct {
	// closing queues the audit entry of findings a write closes in that write's
	// transaction (audit_entries.go); nil or false: the caller records it.
	closing func(ctx context.Context, tenantID shared.ID, build func(closed []shared.ID) auditapp.AuditEvent) (context.Context, bool)
	// complianceChecks stores compliance check states (compliance_checks.go).
	complianceChecks ComplianceCheckRecorder
	// sourceResolveMode is the source-asserted resolve mode
	// (source_resolve.go); "" is dry_run (a processor the server did not
	// configure only counts).
	sourceResolveMode SourceResolveMode
	// closureSettings reads the organization's closing mode in front of
	// source-asserted resolve (source_resolve.go); nil is review.
	closureSettings ClosureSettingsReader
	// rotationRepos says which source repositories a connector's license
	// rotation empties (rotation_rows.go); nil skips the check.
	rotationRepos RotationRepositoryReader
	// vaStore records network scanner evidence and gates closing by it
	// (va_evidence.go); nil: such findings never close by a mitigated row.
	vaStore VAEvidenceStore
	// vexMode is how a VEX not_affected statement acts (interop.go); "" is
	// dry_run.
	vexMode VEXMode
	// vexGuard names the findings a statement may not ask about (nil: none).
	vexGuard VEXRequestGuard

	repo         vulnerability.FindingRepository
	dataFlowRepo vulnerability.DataFlowRepository
	branchRepo   branch.Repository
	assetRepo    asset.Repository
	compRepo     software.PackageWriter
	logger       *logger.Logger

	// findingCreatedCallback is called after findings are successfully created
	findingCreatedCallback FindingCreatedCallback
	// sideEffects, when set, stores that work durably instead (side_effects.go).
	sideEffects SideEffectQueue

	// priorityClassifier enriches + classifies findings after creation (RFC-004)
	priorityClassifier PriorityClassifier

	// slaApplier (F3 wire): computes and sets the SLA deadline on each
	// classified finding using priority class first, severity fallback.
	// Nil-safe: when not wired, findings get NULL sla_deadline as before.
	slaApplier SLAApplier

	// assignmentApplier routes created findings to groups via assignment rules.
	// Runs POST-insert (FGA records need persisted finding IDs), unlike the
	// pre-insert priority/SLA enrichers. Nil-safe: when unwired, scanner
	// findings are not auto-routed (prior behavior).
	assignmentApplier AssignmentApplier

	// evidence stores each sighting's typed proof (finding-evidence.md).
	// Nil-safe: when unwired, no evidence is kept.
	evidence EvidenceStore

	// regressions follows up on reopened findings (fresh SLA, announcement).
	regressions RegressionHandler

	// remediationKeyApplier derives + records each created finding's remediation
	// group key (RFC-015). Runs POST-insert (needs persisted finding IDs).
	// Nil-safe: when unwired, findings simply aren't grouped.
	remediationKeyApplier RemediationKeyApplier

	// vexStatements applies the organization's VEX statements to the
	// findings of the batch (sticky statements). Nil: not applied.
	vexStatements VEXStatementApplier

	// exposureBridge promotes secret-scan findings into the exposure/credential
	// store (labeled discovery_source=secret_scan). Runs POST-insert (needs the
	// persisted finding IDs to link back). Best-effort: errors are logged, never
	// fatal. Nil-safe: when unwired, secret findings are not bridged.
	exposureBridge ExposureBridge

	// suppressionChecker enforces approved suppression rules at ingest: a NEW
	// finding matching an active (approved, non-expired) rule lands
	// resolved+suppressed (out of the open backlog) rather than appearing and
	// being closed on a later pass. Active rules are loaded ONCE per batch
	// (tenant-scoped). Nil-safe: when unwired, findings are never suppressed at
	// ingest (prior behavior).
	suppressionChecker SuppressionChecker
	// correlations, when wired, re-derives cross-rule correlations of the
	// batch's assets (correlation_findings.go).
	correlations CorrelationStore
	issueLinks   IssueLinkStore
	vulnAliases  VulnAliasResolver

	// secretFingerprinter keys the fingerprint of a reported secret with a
	// server-held secret. Nil-safe: when unwired, no fingerprint is stored.
	secretFingerprinter *vulnerability.SecretFingerprinter
}

// PriorityClassifier enriches findings with EPSS/KEV and assigns priority class.
type PriorityClassifier interface {
	EnrichAndClassifyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, assets map[shared.ID]*asset.Asset) error
}

// SLAApplier computes SLA deadline for each finding and writes it via
// Finding.SetSLADeadline. MUST run AFTER priority classification so
// the P0..P3 class drives the deadline (F3 invariant).
type SLAApplier interface {
	ApplyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) error
}

// AssignmentApplier routes persisted findings to groups by evaluating the
// tenant's assignment rules and bulk-creating finding→group records. Runs
// POST-insert (the FGA foreign key needs persisted finding IDs). Implemented by
// *assignment.BatchAssigner. Returns the number of assignments created.
type AssignmentApplier interface {
	ApplyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (int, error)
}

// RegressionHandler follows up on findings a scan reopened as regressions: a
// fresh SLA deadline and an announcement (RFC-039). Implemented by
// *retest.ScanRegressions.
type RegressionHandler interface {
	HandleRegressions(ctx context.Context, tenantID shared.ID, reopened []vulnerability.ReopenedFinding, scanner string)
}

// VEXStatementApplier applies the organization's VEX statements to the
// findings with these fingerprints (internal/app/vex). Returns how many
// findings changed status.
type VEXStatementApplier interface {
	ApplyToFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (int, error)
}

// RemediationKeyApplier derives and persists each finding's remediation group
// key. Runs POST-insert (needs persisted finding IDs) for created findings and
// after enrichment for re-sighted ones, so a key follows a new fix version.
// Implemented by *remediation.KeyApplier. Best-effort: errors are logged,
// never fatal.
type RemediationKeyApplier interface {
	ApplyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) error
	ApplyByFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) error
}

// ExposureBridge promotes secret-scan findings into the exposure/credential
// store, labeled as an internal secret-scan discovery (distinct from an
// external breach import). Runs POST-insert (needs persisted finding IDs to
// link back). Implemented by *exposurebridge.Bridge. Best-effort: a failure is
// logged and never aborts ingest.
type ExposureBridge interface {
	ApplyBatch(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) error
}

// NewFindingProcessor creates a new finding processor.
func NewFindingProcessor(repo vulnerability.FindingRepository, branchRepo branch.Repository, assetRepo asset.Repository, log *logger.Logger) *FindingProcessor {
	return &FindingProcessor{
		repo:       repo,
		branchRepo: branchRepo,
		assetRepo:  assetRepo,
		logger:     log.With("processor", "findings"),
	}
}

// SetComponentRepository sets the component repository for linking findings to components.
func (p *FindingProcessor) SetComponentRepository(repo software.PackageWriter) {
	p.compRepo = repo
}

// SetDataFlowRepository sets the data flow repository for persisting data flow traces.
func (p *FindingProcessor) SetDataFlowRepository(repo vulnerability.DataFlowRepository) {
	p.dataFlowRepo = repo
}

// SetRegressionHandler wires the follow-up on scan regressions (RFC-039 D2).
func (p *FindingProcessor) SetRegressionHandler(h RegressionHandler) {
	p.regressions = h
}

// SetFindingCreatedCallback sets the callback for when findings are created.
func (p *FindingProcessor) SetFindingCreatedCallback(callback FindingCreatedCallback) {
	p.findingCreatedCallback = callback
}

// SetPriorityClassifier sets the priority classification service (RFC-004).
func (p *FindingProcessor) SetPriorityClassifier(classifier PriorityClassifier) {
	p.priorityClassifier = classifier
}

// SetSLAApplier wires the SLA-deadline calculator. F3: the
// applier is invoked AFTER priority classification so priority class
// drives the deadline; when the applier is nil the scan workflow behaves
// as before (sla_deadline left NULL).
func (p *FindingProcessor) SetSLAApplier(applier SLAApplier) {
	p.slaApplier = applier
}

// SetAssignmentApplier wires the post-insert group-routing applier. Nil-safe:
// when unwired, scanner findings are not auto-routed to groups.
func (p *FindingProcessor) SetAssignmentApplier(applier AssignmentApplier) {
	p.assignmentApplier = applier
}

// SetVEXStatementApplier wires the organization's VEX statements.
func (p *FindingProcessor) SetVEXStatementApplier(a VEXStatementApplier) {
	p.vexStatements = a
}

// SetRemediationKeyApplier wires remediation-group key derivation (RFC-015).
func (p *FindingProcessor) SetRemediationKeyApplier(applier RemediationKeyApplier) {
	p.remediationKeyApplier = applier
}

// SetSecretFingerprinter wires the keyed secret fingerprint (RFC-043).
func (p *FindingProcessor) SetSecretFingerprinter(fp *vulnerability.SecretFingerprinter) {
	p.secretFingerprinter = fp
}

// SetExposureBridge wires the secret-scan → exposure-store bridge. Nil-safe:
// when unwired, secret findings are not promoted into the Credentials/Exposures
// view (prior behavior).
func (p *FindingProcessor) SetExposureBridge(bridge ExposureBridge) {
	p.exposureBridge = bridge
}

// ProcessBatch processes all findings using batch operations.
func (p *FindingProcessor) ProcessBatch(
	ctx context.Context,
	agt *sensor.Sensor,
	tenantID shared.ID,
	report *ctis.Report,
	assetMap map[string]shared.ID,
	tenantRules branch.BranchTypeRules,
	output *Output,
	cveMap map[string]shared.ID,
) error {
	return p.processBatch(ctx, agt, tenantID, report, assetMap, tenantRules, output, cveMap, false, fullScope(),
		vulnerability.SourceIdentity{})
}

// processBatch is ProcessBatch; strictAssets (protocol v2,
// Options.RequireAssetForFindings) attaches a finding only to the asset its
// asset_ref resolves to, never to the report's single asset as a fallback.
//
//nolint:gocognit,nestif,cyclop,funlen // Batch ingestion inherently requires complex control flow
func (p *FindingProcessor) processBatch(
	ctx context.Context,
	agt *sensor.Sensor,
	tenantID shared.ID,
	report *ctis.Report,
	assetMap map[string]shared.ID,
	tenantRules branch.BranchTypeRules,
	output *Output,
	cveMap map[string]shared.ID,
	strictAssets bool,
	scope *alterScope,
	src vulnerability.SourceIdentity,
) error {
	if len(report.Findings) == 0 {
		return nil
	}

	// The persisted assets the report recorded outside its command's
	// targets: their new findings run no automations.
	for ref := range output.OutsideJobAssetRefs {
		if id, ok := assetMap[ref]; ok && !id.IsZero() {
			if output.OutsideTargetAssetIDs == nil {
				output.OutsideTargetAssetIDs = map[shared.ID]bool{}
			}
			output.OutsideTargetAssetIDs[id] = true
		}
	}

	// Step 0: Lookup/create branch record if branch info is available
	// This maps assetID -> branchID for setting findings.branch_id FK
	branchMap := p.resolveBranches(ctx, tenantID, report, assetMap, tenantRules)

	// Step 1: Pre-process findings to collect fingerprints
	type findingMeta struct {
		index       int
		finding     ctis.Finding
		assetID     shared.ID
		branchID    *shared.ID // FK to asset_branches
		fingerprint string
		base        string // pre-composite base, persisted for post-merge recompute
		// v1 is the version-1 key (composite of asset and base). A finding
		// stored under it is re-keyed to identity on its next sighting.
		v1 string
		// identity is the version-2 identity (RFC-043 §4.2), nil when no
		// recipe applies and the finding keeps its version-1 key.
		identity *vulnerability.IdentityKey
		// formers are the keys the finding may still be stored under: its
		// version-2 key, and the keys of earlier forms of its recipe
		// (sastFormerLineKey, a secret's mask keys).
		formers []string
		// legacy is the key the old ingest built from the report's own
		// fingerprint (legacyClientFingerprint), "" when none.
		legacy string
		// aliasFormer are the keys (current and version-2 form) the finding
		// had before its advisory ids were replaced by the CVE the feed
		// aliases them to.
		aliasFormer []string
		// pos is the position among the candidates.
		pos int
	}

	// Helper to create FailedFinding from findingMeta
	createFailedFinding := func(fm findingMeta, errMsg string) FailedFinding {
		ff := FailedFinding{
			Index:       fm.index,
			Fingerprint: fm.fingerprint,
			RuleID:      fm.finding.RuleID,
			Error:       errMsg,
		}
		if fm.finding.Location != nil {
			ff.FilePath = fm.finding.Location.Path
			ff.Line = fm.finding.Location.StartLine
		}
		return ff
	}

	candidates := make([]findingMeta, 0, len(report.Findings))
	validFindings := make([]findingMeta, 0, len(report.Findings))
	fingerprints := make([]string, 0, len(report.Findings))
	seenFingerprints := make(map[string]string, len(report.Findings)) // package URL of the finding kept, by fingerprint
	furtherPackages := make(map[string][]string)                      // other package URLs of its folded repeats, each once
	duplicatesInReport := 0

	// Debug: Log assetMap keys for diagnosis
	if len(assetMap) > 0 {
		assetMapKeys := make([]string, 0, len(assetMap))
		for k := range assetMap {
			assetMapKeys = append(assetMapKeys, k)
		}
		p.logger.Debug("asset map keys", "keys", assetMapKeys, "count", len(assetMap))
	} else {
		p.logger.Warn("asset map is empty - all findings will be skipped")
	}

	for i, reported := range report.Findings {
		// A network or SCA finding that names several CVEs is one finding
		// per CVE (RFC-043 decisions D3, D20).
		parts := splitMultiCVEFinding(reported)
		output.addOutcome(ingestreceipt.OutcomeSplit, len(parts)-1)
		for _, ctisFinding := range parts {
			if output.ExcludedAssetRefs[ctisFinding.AssetRef] {
				// Its asset matches a scope exclusion and was not added.
				output.FindingsSkipped++
				addItem(output, report, &ctisFinding, ingestreceipt.DispositionOutOfScope, ingestreceipt.ReasonExcluded,
					ingestreceipt.PolicyScopeExclusion, nil)
				continue
			}
			if output.OverCapAssetRefs[ctisFinding.AssetRef] {
				// Its asset lies outside the bound command's targets and the
				// report had recorded as many of those as one report may.
				output.FindingsSkipped++
				output.FindingsOverCap++
				addItem(output, report, &ctisFinding, ingestreceipt.DispositionRejected, ingestreceipt.ReasonOverCap,
					ingestreceipt.PolicyBinding, nil)
				continue
			}
			if output.OverLimitAssetRefs[ctisFinding.AssetRef] {
				// Its asset is new and over the organization's asset limit.
				output.FindingsSkipped++
				addItem(output, report, &ctisFinding, ingestreceipt.DispositionRejected, ingestreceipt.ReasonOverLimit,
					ingestreceipt.PolicyAssetLimit, nil)
				continue
			}
			if output.OutsideJobAssetRefs[ctisFinding.AssetRef] {
				// Its asset was recorded outside the bound command's targets:
				// the finding is kept (research 436) and runs no automations.
				output.FindingsOutsideJob++
			}
			if output.OutOfScopeAssetRefs[ctisFinding.AssetRef] {
				// The upload's actor may not change its asset.
				output.FindingsSkipped++
				addItem(output, report, &ctisFinding, ingestreceipt.DispositionOutOfScope, ingestreceipt.ReasonOutsideScope,
					ingestreceipt.PolicyUploaderScope, nil)
				continue
			}
			// Determine target asset
			var targetAssetID shared.ID
			if ctisFinding.AssetRef != "" {
				// Try to find by asset reference
				if id, ok := assetMap[ctisFinding.AssetRef]; ok {
					targetAssetID = id
				} else {
					p.logger.Debug("finding AssetRef not found in assetMap",
						"finding_index", i,
						"asset_ref", logValue(ctisFinding.AssetRef),
					)
				}
			}

			if targetAssetID.IsZero() {
				p.logger.Warn("finding skipped: no target asset",
					"finding_index", i,
					"asset_ref", logValue(ctisFinding.AssetRef),
					"asset_map_size", len(assetMap),
				)
				addError(output, fmt.Sprintf("finding %d: no target asset", i))
				output.FindingsSkipped++
				addItem(output, report, &ctisFinding, ingestreceipt.DispositionRejected, ingestreceipt.ReasonNoTargetAsset,
					ingestreceipt.PolicyValidation, nil)
				continue
			}

			// Generate fingerprint (+ the base, persisted so the composite can be
			// recomputed for a new asset_id after an asset merge).
			fp, base := generateFindingFingerprint(targetAssetID, &ctisFinding, report.Tool)

			// Get branch ID for this asset (if available)
			var branchID *shared.ID
			if bid, ok := branchMap[targetAssetID]; ok {
				branchID = &bid
			}

			candidates = append(candidates, findingMeta{
				index:       i,
				pos:         len(candidates),
				finding:     ctisFinding,
				assetID:     targetAssetID,
				branchID:    branchID,
				fingerprint: fp,
				base:        base,
				v1:          fp,
				legacy:      legacyClientFingerprint(targetAssetID, &ctisFinding),
			})
		}
	}

	if len(candidates) == 0 {
		return nil
	}

	// Step 1a0: a finding that names only advisory ids is keyed on the CVE
	// the signed feed ties them to (RFC-043 §17.2).
	canonicalVulnIDsOf(ctx, p, candidates, func(fm *findingMeta) (shared.ID, *ctis.Finding) { return fm.assetID, &fm.finding },
		func(fm *findingMeta, former []string) { fm.aliasFormer = former })

	// Step 1a: the version-2 identity, computed on the server (RFC-043 §4.2).
	setIdentity := func(fm *findingMeta, k vulnerability.IdentityKey, formers []string) {
		fm.identity = &k
		fm.fingerprint = k.Fingerprint()
		fm.base = ""
		fm.formers = formers
		for _, a := range fm.aliasFormer {
			if a != fm.fingerprint {
				fm.formers = append(fm.formers, a)
			}
		}
	}
	applyIdentityV2Of(p, tenantID, candidates, func(fm *findingMeta) (shared.ID, *ctis.Finding) { return fm.assetID, &fm.finding },
		setIdentity)

	// Step 1a': in a report that is not a full scan, a SAST result whose
	// occurrence among twin snippets cannot be trusted takes a key of its
	// own, so it never lands on (and is never hidden by) a stored copy's
	// decision (sast_twin_guard.go).
	n, err := guardSASTTwinsOf(ctx, p, tenantID, twinGuardCoverage(report), candidates,
		func(fm *findingMeta) (shared.ID, *ctis.Finding, *vulnerability.IdentityKey) {
			return fm.assetID, &fm.finding, fm.identity
		}, setIdentity)
	if err != nil {
		// With the keys as they are a new copy could take a decided one's.
		// Nothing of the findings is stored and the report runs again,
		// whatever the error is: after the last attempt it has failed.
		if output.retryErr == nil {
			output.retryErr = err
		}
		return fmt.Errorf("tell copies of the same code apart: %w", err)
	}
	if n > 0 {
		p.logger.Info("ingest: twin snippets keyed apart from their stored copies", "results", n)
	}

	// Which results may be another problem than the stored finding a former
	// key of theirs leads to (sast_line_decision.go).
	lineCandidates := make([]lineCandidate, len(candidates))
	for i := range candidates {
		lineCandidates[i] = lineCandidate{identity: candidates[i].identity}
	}
	rule := newLineRule(p, tenantID, lineCandidates)

	// Step 1b: a network finding without a CVE used to be keyed without its
	// port (RFC-043 P0). Hand a row stored under that old key to the first port
	// in this batch that reports it, so its triage carries over before the
	// existence check below sees the new key.
	p.adoptLegacyPortlessFingerprints(ctx, tenantID, validFindingsLegacy(candidates, func(fm findingMeta) (string, string, string) {
		legacy := legacyPortlessFingerprint(fm.assetID, &fm.finding)
		_, base := generateFindingFingerprint(fm.assetID, &fm.finding, report.Tool)
		return legacy, fm.v1, base
	}))

	// Step 1b': a finding still keyed by its version-1 key takes its
	// version-2 key on this sighting; the old key stays its alias (RFC-043 §6).
	adoptV1KeysOf(ctx, p, tenantID, candidates, func(fm findingMeta) adoptKeys {
		return adoptKeys{from: fm.v1, identity: fm.identity, guard: adoptGuardOf(fm.assetID, &fm.finding, report), rule: rule, item: fm.pos}
	})
	// A finding the old ingest keyed on the report's own fingerprint is taken
	// over only by the same issue (asset, rule, tool, location), never on
	// the fingerprint alone.
	adoptLegacyClientKeysOf(ctx, p, tenantID, candidates,
		func(fm findingMeta) (string, string, *vulnerability.IdentityKey, vulnerability.AdoptGuard) {
			return fm.legacy, fm.fingerprint, fm.identity, adoptGuardOf(fm.assetID, &fm.finding, report)
		}, rule, func(fm findingMeta) int { return fm.pos })
	// A SAST finding stored under its line-anchored key takes its
	// code-anchored key once a report carries the code (a producer that
	// started sending the snippet or its hash), keeping its triage.
	adoptFormerKeysOf(ctx, p, tenantID, candidates, func(fm findingMeta) adoptKeys {
		return adoptKeys{froms: fm.formers, identity: fm.identity, guard: adoptGuardOf(fm.assetID, &fm.finding, report), rule: rule, item: fm.pos}
	})

	// Step 1c: a key a finding gave up (an asset merge, a duplicate folded
	// into another finding, an older recipe) is an alias of the finding that
	// carries it now (RFC-043 §6). Look the keys up so the re-sighting lands
	// on that finding instead of creating a new one.
	aliases := resolveFingerprintAliasesOf(ctx, p, tenantID, candidates, func(fm findingMeta) string { return fm.fingerprint })
	keyOf := func(item int) string { return candidates[item].fingerprint }
	rule.dropAliases(ctx, aliases, keyOf)
	if err := rule.failed(); err != nil {
		// Nothing of the findings is stored and the report runs again.
		if output.retryErr == nil {
			output.retryErr = err
		}
		return fmt.Errorf("check stored findings: %w", err)
	}
	apartFrom := rule.apartByKey(keyOf)

	var mitigations []vulnerability.SourceMitigation
	// Every result naming each finding, repeats too (blocked_sighting.go).
	sighted := make(map[string][]*ctis.Finding, len(candidates))
	repoOf := sourceRepositoryLookup(report)
	// The machine and check of every sighting and mitigated row of a
	// network scanner, recorded before anything in the report may close a
	// finding (va_evidence.go).
	vaIdx := newVAReport(report)
	var vaKeys []vaevidence.Key
	mitigatedNow := time.Now()
	// The compliance results of the batch, recorded once the findings are
	// written (a failure's state links its finding).
	var checks []compliancecheck.Observation
	checksRecorded := false
	recordChecks := func() {
		if !checksRecorded {
			checksRecorded = true
			p.recordComplianceChecks(ctx, tenantID, checks)
		}
	}
	// Recorded before the remediation keys are derived (a failure's
	// control key reads its state); the deferred call covers a batch that
	// ends early (only passes).
	defer recordChecks()
	for _, fm := range candidates {
		if current, ok := aliases[fm.fingerprint]; ok {
			fm.fingerprint = current
		}
		if output.FingerprintsByIndex == nil {
			output.FingerprintsByIndex = make(map[int][]string, len(candidates))
		}
		at := output.sentIndex(fm.index)
		output.FingerprintsByIndex[at] = append(output.FingerprintsByIndex[at], fm.fingerprint)
		if vaIdx != nil {
			if k, ok := vaIdx.key(fm.fingerprint, &fm.finding); ok {
				vaKeys = append(vaKeys, k)
			}
		}
		// The source says it is mitigated (RFC-047 §7.6): not a sighting.
		if isSourceMitigated(report, &fm.finding) {
			mitigations = append(mitigations, vulnerability.SourceMitigation{
				Fingerprint: fm.fingerprint,
				AssetID:     fm.assetID,
				MitigatedAt: mitigatedAt(&fm.finding, mitigatedNow),
				Repository:  repoOf(&fm.finding),
			})
			output.addOutcome(ingestreceipt.OutcomeSourceMitigated, 1)
			continue
		}
		// Any other source that says it is fixed: not a sighting either. No
		// setting lets such a source close its findings yet, so it is counted.
		if isReportedFixed(&fm.finding) {
			output.addOutcome(ingestreceipt.OutcomeSourceFixedNotAllowed, 1)
			continue
		}
		// Every compliance result is the state of its control
		// (compliance_checks.go). A pass, a not-applicable and an error are
		// no finding and no sighting of the failure of the same check
		// (observation.go); a pass may resolve that failure.
		if o, ok := complianceObservation(&fm.finding, fm.assetID, fm.fingerprint, toolNameOf(report, &fm.finding),
			findingObservedAt(&fm.finding, reportObservedAt(report, mitigatedNow), mitigatedNow)); ok {
			checks = append(checks, o)
			switch {
			case o.Result == compliancecheck.ResultPass:
				output.CompliancePassed = append(output.CompliancePassed, CompliancePass{Fingerprint: fm.fingerprint,
					BenchmarkKey: compliancecheck.BenchmarkKey(firstExtra(&fm.finding, benchmarkNameKeys)), AssetID: fm.assetID, ObservedAt: o.ObservedAt})
				output.addOutcome(ingestreceipt.OutcomeCompliancePassed, 1)
				continue
			case !o.Result.OpensFinding():
				output.addOutcome(ingestreceipt.OutcomeComplianceState, 1)
				continue
			}
		}
		sighted[fm.fingerprint] = append(sighted[fm.fingerprint], &fm.finding)
		// One report naming the same finding twice (the same package in two
		// lockfiles, a template matching twice, two keys of one finding) is
		// one observation. Keep the first; the rest would otherwise reach the
		// multi-row upsert twice, fail it, and be counted as two created
		// findings (RFC-043 B2).
		packageURL := ""
		if v := fm.finding.Vulnerability; v != nil {
			packageURL = v.PURL
		}
		if kept, dup := seenFingerprints[fm.fingerprint]; dup {
			duplicatesInReport++
			output.addOutcome(ingestreceipt.OutcomeMerged, 1)
			if packageURL != "" && packageURL != kept && !slices.Contains(furtherPackages[fm.fingerprint], packageURL) {
				furtherPackages[fm.fingerprint] = append(furtherPackages[fm.fingerprint], packageURL)
			}
			continue
		}
		seenFingerprints[fm.fingerprint] = packageURL
		validFindings = append(validFindings, fm)
		fingerprints = append(fingerprints, fm.fingerprint)
	}

	if duplicatesInReport > 0 {
		p.logger.Debug("folded repeated findings within one report", "count", duplicatesInReport)
	}

	p.recordVAKeys(ctx, tenantID, vaIdx, vaKeys, scope)
	p.applySourceMitigations(ctx, tenantID, report, mitigations, scope, output)
	output.SightedFingerprints = append(output.SightedFingerprints, fingerprints...)
	if len(validFindings) == 0 {
		return nil
	}

	// Step 2: Batch check existing fingerprints
	existsMap, err := p.repo.CheckFingerprintsExist(ctx, tenantID, fingerprints)
	if err != nil {
		if noteRetryable(output, err) {
			// Nothing of this batch is stored and the report runs again.
			return fmt.Errorf("failed to check fingerprints: %w", err)
		}
		// Nothing of this batch is stored: each finding is counted as
		// failed on the receipt, never dropped without a trace.
		addError(output, fmt.Sprintf("check %d findings failed: %v", len(validFindings), err))
		for _, fm := range validFindings {
			output.FindingsSkipped++
			output.FailedFindings = append(output.FailedFindings, createFailedFinding(fm, err.Error()))
		}
		return fmt.Errorf("failed to check fingerprints: %w", err)
	}

	p.logger.Debug("fingerprint check complete",
		"total", len(fingerprints),
		"existing", countTrue(existsMap),
	)

	// Step 3: Separate new vs existing findings
	newFindings := make([]*vulnerability.Finding, 0)
	newFindingsMeta := make([]findingMeta, 0) // Track metadata for error reporting
	traced := make(map[string]struct{})       // Findings whose data flow is stored already
	existingFingerprints := make([]string, 0)
	existingNewData := make([]*vulnerability.Finding, 0) // Built findings for enrichment
	unenrichedFingerprints := make([]string, 0)          // Fingerprints where buildFinding failed
	existingSnippets := make(map[string]string)          // Track snippets for existing findings

	// When the producer says it first saw each finding (observation.go).
	now := time.Now().UTC()
	// When the file saw each finding (an upload; observation.go).
	observed := validFindingTimes(ctx, validFindings, func(fm findingMeta) (string, *ctis.Finding) {
		return fm.fingerprint, &fm.finding
	}, output.fileObserved)

	// Fingerprints on assets the report may not change (RFC-040 §5.3): a
	// finding a person resolved there stays resolved.
	var guardedFingerprints []string
	_, ranAgain := vulnerability.OldReportSeenAt(ctx)
	for _, fm := range validFindings {
		if existsMap[fm.fingerprint] {
			existingFingerprints = append(existingFingerprints, fm.fingerprint)
			if !scope.mayReopen(fm.assetID) {
				guardedFingerprints = append(guardedFingerprints, fm.fingerprint)
			}
			// Track snippet for potential update (if current DB value is invalid)
			if fm.finding.Location != nil && fm.finding.Location.Snippet != "" && fm.finding.Location.Snippet != "requires login" {
				existingSnippets[fm.fingerprint] = fm.finding.Location.Snippet
			}
			// Build Finding from scan data for enrichment
			newData, err := p.buildFinding(ctx, tenantID, fm.assetID, fm.branchID, agt.ID, report, &fm.finding, fm.fingerprint, fm.base, cveMap)
			if err == nil {
				applyIdentityToFinding(newData, fm.identity, &fm.finding)
				newData.ObservedAt(observed[fm.fingerprint])
				if ranAgain {
					newData.MarkFromOldReport()
				}
				applyReportedFirstSeen(newData, &fm.finding, now)
				for _, purl := range furtherPackages[fm.fingerprint] {
					if id, known := p.packageVersion(ctx, tenantID, purl); known {
						newData.AlsoReportsPackage(id)
					}
				}
				existingNewData = append(existingNewData, newData)
			} else {
				// buildFinding failed — fall back to scan-id-only update for this fingerprint
				unenrichedFingerprints = append(unenrichedFingerprints, fm.fingerprint)
			}
		} else {
			f, err := p.buildFinding(ctx, tenantID, fm.assetID, fm.branchID, agt.ID, report, &fm.finding, fm.fingerprint, fm.base, cveMap)
			if err == nil {
				applyIdentityToFinding(f, fm.identity, &fm.finding)
				f.ObservedAt(observed[fm.fingerprint])
				applyReportedFirstSeen(f, &fm.finding, now)
			}
			if err != nil {
				addError(output, fmt.Sprintf("finding %d: %v", fm.index, err))
				output.FindingsSkipped++
				// Track failed finding for audit
				output.FailedFindings = append(output.FailedFindings, createFailedFinding(fm, err.Error()))
				continue
			}
			newFindings = append(newFindings, f)
			newFindingsMeta = append(newFindingsMeta, fm)
		}
	}

	// Step 3b: Batch-reopen re-detected findings that were closed as fixed or
	// downgraded by validation (regressions).
	// PERFORMANCE: Single query instead of N queries per existing finding
	existingFingerprints = p.withoutHumanResolved(ctx, tenantID, existingFingerprints, guardedFingerprints, output)
	// Only a run on a branch that counts (the default or a protected one)
	// may reopen what was resolved on the default branch: a feature or
	// pull-request sighting is recorded as a branch occurrence (step 6) and
	// leaves the status alone. A protected branch reopens only what a scan
	// closed as fixed (protected_branch.go).
	branchSightings := make([]branchSighting, 0, len(validFindings))
	for _, fm := range validFindings {
		branchSightings = append(branchSightings, branchSighting{fingerprint: fm.fingerprint, assetID: fm.assetID, branchID: fm.branchID})
	}
	offDefault := p.offDefaultBranchFingerprints(ctx, report, branchSightings)
	existingFingerprints = p.withoutDefaultBranchResolved(ctx, tenantID, existingFingerprints, offDefault,
		p.protectedOffDefault(ctx, tenantID, branchSightings, offDefault), output)
	if len(existingFingerprints) > 0 {
		scanner := ""
		if report.Tool != nil {
			scanner = report.Tool.Name
		}
		// A duplicate seen again is a sighting of the finding it was folded
		// into: that one is not auto-resolved (marked seen here) and reopens
		// below if it was closed. The duplicate itself is never reopened.
		p.sightDuplicateTargets(ctx, tenantID, existingFingerprints, reportIDOf(ctx), scanner)
		// Each reopen writes its timeline entry with the scan behind it.
		reopenCtx := vulnerability.WithTransitionEvidence(ctx, map[string]any{"scanner": scanner, "scan_id": reportIDOf(ctx)}) //nolint:goconst // evidence key, as in the other transition evidence maps
		// A result matched behind a block page reopens nothing; the sighting
		// is still recorded below (step 5).
		mayReopen := p.withoutBlockedSightings(ctx, tenantID, report, existingFingerprints, sighted, observed)
		reopenedMap, err := p.autoReopen(reopenCtx, tenantID, report, mayReopen, observed)
		if err != nil {
			p.logger.Warn("failed to batch auto-reopen findings", "error", err)
		} else if len(reopenedMap) > 0 {
			output.FindingsAutoReopened = len(reopenedMap)
			p.logger.Info("batch auto-reopened findings",
				"count", len(reopenedMap),
			)
			reopened := make([]vulnerability.ReopenedFinding, 0, len(reopenedMap))
			for _, rf := range reopenedMap {
				reopened = append(reopened, rf)
				output.ReopenedIDs = append(output.ReopenedIDs, rf.ID)
			}
			// Fresh SLA + ticket comment + notification (RFC-039 D2, §7.4-7.5),
			// for findings that count as exposure.
			if p.regressions != nil {
				if counting := p.reopenedWithoutBranchOnly(ctx, tenantID, reopened); len(counting) > 0 {
					p.regressions.HandleRegressions(ctx, tenantID, counting, scanner)
				}
			}
		}
	}

	// Fingerprints of findings that already existed: their remediation keys
	// are re-derived after enrichment (Step 5c).
	var resighted []string

	// Step 3c: a compliance finding's severity comes from its benchmark
	// level and its asset, never the scanner (compliance_severity.go); set
	// before it is classified and written, new or re-sighted.
	p.applyComplianceSeverity(ctx, tenantID, newFindings, existingNewData)

	// Step 3d: enrich and classify the new findings and enforce the approved
	// suppression rules, BEFORE persist: a finding an active rule closes lands
	// out of the open backlog rather than appearing then being closed on a
	// later pass, and the enriched fields are written by the INSERT. The
	// returned map (index → rule id) is recorded for audit AFTER insert, once
	// the findings have persisted IDs.
	suppressionDecisions := p.classifyAndDecide(ctx, tenantID, newFindings, output.policy)

	// Step 4: Batch create new findings with partial success support
	if len(newFindings) > 0 {
		// The practice is derived on insert from the facts of the assets the
		// asset processor already holds (practice_facts.go).
		attachPracticeFacts(newFindings, tenantID, output)

		result, err := p.repo.CreateBatchWithResult(ctx, newFindings)
		switch {
		case err != nil && noteRetryable(output, err):
			// The report runs again; these findings are not rejected.
			p.logger.Warn("batch create of findings hit a transient store error", "error", err, "count", len(newFindings))
		case err != nil:
			// Fatal error - could not process any findings
			p.logger.Error("failed to batch create findings", "error", err, "count", len(newFindings))
			addError(output, fmt.Sprintf("batch create failed: %v", err))
			// Track all findings as failed for audit. Skipped holds the
			// failures too (the receipt's skipped count leaves them out).
			for i, fm := range newFindingsMeta {
				output.FindingsSkipped++
				output.FailedFindings = append(output.FailedFindings, createFailedFinding(fm, fmt.Sprintf("batch failed at index %d: %v", i, err)))
			}
		default:
			output.FindingsCreated = result.Created
			// A row that met an existing finding (a concurrent ingest created it
			// between the fingerprint check and this insert) is a re-sighting,
			// not a new finding.
			output.FindingsUpdated += result.Updated
			output.FindingsSkipped += result.Skipped

			// Only rows this insert created get the new-finding treatment.
			// The others already exist under another id (re-pointed by the
			// repository) and their side effects ran when they were created.
			createdFindings := make([]*vulnerability.Finding, 0, result.Created)
			createdIndex := make(map[int]struct{}, result.Created)
			for i, f := range newFindings {
				if result.WasInserted(i) {
					createdFindings = append(createdFindings, f)
					createdIndex[i] = struct{}{}
					output.CreatedIDs = append(output.CreatedIDs, f.ID())
				} else {
					resighted = append(resighted, f.Fingerprint())
				}
			}

			// Log individual errors for debugging
			if result.HasErrors() {
				p.logger.Warn("some findings failed to create",
					"created", result.Created,
					"skipped", result.Skipped,
					"error_count", len(result.Errors),
				)
				for idx, errMsg := range result.Errors {
					// Log each error with finding details for debugging
					if idx < len(newFindingsMeta) {
						fm := newFindingsMeta[idx]
						p.logger.Error("finding insert failed",
							"index", idx,
							"fingerprint", fm.fingerprint,
							"rule_id", fm.finding.RuleID,
							"asset_id", fm.assetID.String(),
							"error", errMsg,
						)
					} else {
						p.logger.Error("finding insert failed", "index", idx, "error", errMsg)
					}
					addError(output, fmt.Sprintf("finding %d: %s", idx, errMsg))
					// Track failed finding with full context for audit
					if idx < len(newFindingsMeta) {
						fm := newFindingsMeta[idx]
						output.FailedFindings = append(output.FailedFindings, createFailedFinding(fm, errMsg))
					}
				}
			}

			recordChecks()
			p.linkSeparateFindings(ctx, tenantID, createdFindings, apartFrom)
			if len(createdFindings) > 0 {
				// Their data flows first: what runs for a new finding (a
				// ticket rule) reads them. Step 7a leaves these alone.
				traces := make([]vulnerability.FindingTrace, 0)
				for i := range newFindingsMeta {
					if _, ok := createdIndex[i]; !ok {
						continue
					}
					if t, ok := reportTrace(report, newFindingsMeta[i].fingerprint, &newFindingsMeta[i].finding); ok {
						traces = append(traces, t)
						traced[t.Fingerprint] = struct{}{}
					}
				}
				p.persistDataFlows(ctx, tenantID, traces)

				p.afterCreate(ctx, tenantID, output, newFindings, createdFindings, createdIndex, suppressionDecisions)
			}
		}
	}

	// Step 5: Enrich existing findings with new scan data
	if len(existingFingerprints) > 0 {
		scanID := reportIDOf(ctx)

		// An edge report's sighting keeps the finding's scan identity
		// (the source that owns it decides absence and closure).
		if scope != nil && scope.evidenceOnly {
			scanID = ""
			for _, f := range existingNewData {
				f.MarkEvidenceOnly()
			}
		}

		// Step 5a: Enrich findings where buildFinding succeeded
		if len(existingNewData) > 0 {
			enriched, err := p.repo.EnrichBatchByFingerprints(ctx, tenantID, existingNewData, scanID)
			if err != nil {
				// Graceful fallback: the findings whose enrichment did not
				// land get a sighting-only update. Logged and reported on the
				// ingest result: their new scanner data is not stored. Only
				// the ones not written are retried, so a finding the batch
				// already counted is not counted (or rewritten) twice.
				fallbackFPs := make([]string, 0, len(existingNewData))
				var incomplete *vulnerability.EnrichIncompleteError
				if errors.As(err, &incomplete) {
					fallbackFPs = append(fallbackFPs, incomplete.Fingerprints...)
				} else if noteRetryable(output, err) {
					// The report runs again and enriches them then.
					return fmt.Errorf("enrich existing findings: %w", err)
				} else {
					for _, f := range existingNewData {
						fallbackFPs = append(fallbackFPs, f.Fingerprint())
					}
				}
				output.FindingsUpdated = int(enriched)
				p.logger.Error("enrichment failed, falling back to scan-id-only update",
					"error", err,
					"count", len(fallbackFPs),
				)
				addError(output, fmt.Sprintf("enrich %d existing findings failed, only their sighting was recorded: %v", len(fallbackFPs), err))
				unenrichedFingerprints = append(unenrichedFingerprints, fallbackFPs...)
			} else {
				output.FindingsUpdated = int(enriched)
				if enriched > 0 {
					p.logger.Info("enriched existing findings",
						"count", enriched,
					)
				}
			}
		}

		// Step 5b: Fallback scan-id-only update for findings where buildFinding or enrichment failed
		if len(unenrichedFingerprints) > 0 {
			sightingTool := ""
			if report.Tool != nil && (scope == nil || !scope.evidenceOnly) {
				sightingTool = report.Tool.Name
			}
			updated, err := p.repo.UpdateScanIDBatchByFingerprints(ctx, tenantID, unenrichedFingerprints, scanID, sightingTool)
			if err != nil && noteRetryable(output, err) {
				return fmt.Errorf("record sighting of existing findings: %w", err)
			}
			if err != nil {
				p.logger.Error("failed to update existing findings (fallback)", "error", err)
				addError(output, fmt.Sprintf("record sighting of %d existing findings failed: %v", len(unenrichedFingerprints), err))
			} else {
				output.FindingsUpdated += int(updated)
			}

			// Update snippets only for unenriched findings (enrichment already handles snippet via LastWins)
			// This fixes the "requires login" issue when Semgrep pro features are unavailable
			unenrichedSnippets := make(map[string]string, len(unenrichedFingerprints))
			for _, fp := range unenrichedFingerprints {
				if s, ok := existingSnippets[fp]; ok {
					unenrichedSnippets[fp] = s
				}
			}
			if len(unenrichedSnippets) > 0 {
				snippetUpdated, err := p.repo.UpdateSnippetBatchByFingerprints(ctx, tenantID, unenrichedSnippets)
				if err != nil {
					p.logger.Warn("failed to update snippets for existing findings", "error", err)
				} else if snippetUpdated > 0 {
					p.logger.Info("updated snippets for unenriched findings",
						"count", snippetUpdated,
					)
				}
			}
		}
	}

	// Step 5c: Re-derive the remediation keys of re-sighted findings: a new
	// fixed version or changed advice moves the finding to the right group.
	recordChecks()
	resighted = append(resighted, existingFingerprints...)
	if p.remediationKeyApplier != nil && len(resighted) > 0 {
		if err := p.remediationKeyApplier.ApplyByFingerprints(ctx, tenantID, resighted); err != nil {
			p.logger.Warn("failed to refresh remediation keys", "error", err)
		}
	}

	// Step 6: Branch-aware occurrence model. Record, per branch, where each
	// finding was observed in this scan. Matched by fingerprint so it covers
	// both newly-created and enriched findings, and is additive to the finding
	// row (which keeps its branch-independent identity). Best-effort: a failure
	// here must not fail the ingest.
	reportCommit := ""
	if report.Metadata.Branch != nil {
		reportCommit = report.Metadata.Branch.CommitSHA
	}
	occurrences := make([]vulnerability.BranchOccurrenceUpsert, 0, len(validFindings))
	ciRun, _ := ciRunOf(ctx)
	for _, fm := range validFindings {
		if fm.branchID == nil {
			continue
		}
		commit := reportCommit
		if commit == "" && fm.finding.Location != nil {
			commit = commitSHA(fm.finding.Location)
		}
		occurrences = append(occurrences, vulnerability.BranchOccurrenceUpsert{
			Fingerprint: fm.fingerprint,
			BranchID:    *fm.branchID,
			ScanID:      reportIDOf(ctx),
			CommitSHA:   commit,
			CIRunID:     ciRun.id,
		})
	}
	if len(occurrences) > 0 {
		// Give existing findings the branch this scan saw them on. A finding
		// first ingested without branch info (or first seen on a feature
		// branch) otherwise never sits on the default branch, and
		// default-branch auto-resolve can never close it.
		if n, err := p.repo.BackfillFindingBranches(ctx, tenantID, occurrences); err != nil {
			p.logger.Warn("failed to backfill finding branches", "error", err, "count", len(occurrences))
		} else if n > 0 {
			p.logger.Info("backfilled finding branches", "count", n)
		}
		if err := p.repo.UpsertBranchOccurrences(ctx, tenantID, occurrences); err != nil {
			p.logger.Error("failed to record branch occurrences", "error", err, "count", len(occurrences))
			addError(output, fmt.Sprintf("record branch occurrences of %d findings failed: %v", len(occurrences), err))
			output.BranchOccurrencesFailed = true
		} else {
			p.promoteBranchOnly(ctx, tenantID, occurrences)
		}
	}

	// What follows keeps the latest sighting's details. A report that failed
	// and ran again later leaves them alone where a newer scan saw the finding.
	latest, err := latestSightingsOf(ctx, p, tenantID, validFindings, func(fm findingMeta) string { return fm.fingerprint })
	if err != nil && noteRetryable(output, err) {
		return fmt.Errorf("read what newer scans saw: %w", err)
	}
	if err != nil {
		p.logger.Error("could not read what newer scans saw; their details stay", "error", err)
	}

	// Step 7: Scanner output and CVSS vectors (research 24 P0-2), matched by
	// fingerprint like step 6, so new and re-sighted findings both get the
	// latest output. Best-effort: a failure here must not fail the ingest.
	evidence := make([]vulnerability.ScannerEvidenceUpdate, 0, len(latest))
	for i := range latest {
		if u := scannerEvidenceUpdate(latest[i].fingerprint, &latest[i].finding); !u.IsEmpty() {
			evidence = append(evidence, u)
		}
	}
	p.storeScannerEvidence(ctx, tenantID, evidence)

	// Step 7a: data flows (taint traces), matched by fingerprint like step 7,
	// so a re-sighted finding has its trace replaced (a new one got it in
	// step 4) when the report's trace differs from the stored one. A report
	// without a trace leaves the stored one alone. Best-effort.
	traces := make([]vulnerability.FindingTrace, 0)
	for i := range latest {
		if _, done := traced[latest[i].fingerprint]; done {
			continue
		}
		if t, ok := reportTrace(report, latest[i].fingerprint, &latest[i].finding); ok {
			traces = append(traces, t)
		}
	}
	p.persistDataFlows(ctx, tenantID, traces)

	// Step 7b: source interoperability data (CTIS 1.4: native identity,
	// scores, vulnerability ids, source lifecycle, solution, VEX, source
	// extras, location key), matched by fingerprint like step 7, then the
	// VEX not_affected statements. Best-effort.
	interop := make([]vulnerability.InteropUpdate, 0, len(latest))
	vexSightings := make([]vexSighting, 0)
	// Step 7d, written with 7b in one statement: what this ingest's source
	// reported for each finding, kept per source so another source never
	// overwrites it (finding-source-records.md).
	records := make([]vulnerability.SourceRecordValues, 0, len(validFindings))
	built := make(map[string]*vulnerability.Finding, len(newFindings)+len(existingNewData))
	for _, f := range newFindings {
		built[f.Fingerprint()] = f
	}
	for _, f := range existingNewData {
		built[f.Fingerprint()] = f
	}
	reportTool := ""
	if report.Tool != nil {
		reportTool = report.Tool.Name
	}
	newest := make(map[string]bool, len(latest))
	for i := range latest {
		newest[latest[i].fingerprint] = true
	}
	for i := range validFindings {
		fm := &validFindings[i]
		u := interopUpdate(fm.fingerprint, &fm.finding)
		u.Tool = reportTool
		if !u.Data.IsEmpty() && newest[fm.fingerprint] {
			interop = append(interop, u)
		}
		if f, ok := built[fm.fingerprint]; ok {
			records = append(records, vulnerability.SourceRecordValuesFrom(f, u.Data, observed[fm.fingerprint]))
		}
		if fm.finding.VEX != nil && newest[fm.fingerprint] {
			vexSightings = append(vexSightings, vexSighting{fingerprint: fm.fingerprint, assetID: fm.assetID, finding: &fm.finding})
		}
	}
	p.storeSightingData(ctx, tenantID, interop, src, records)
	// Step 7e: the web location of each finding (method, parameter name,
	// status, endpoint), matched by fingerprint like 7b. Best-effort.
	refs := webRefsOf(ctx)
	webLocs := make([]vulnerability.WebLocationUpdate, 0)
	for i := range latest {
		if u, ok := webLocationUpdate(refs, latest[i].fingerprint, &latest[i].finding); ok {
			webLocs = append(webLocs, u)
		}
	}
	p.storeWebLocations(ctx, tenantID, webLocs)
	p.applyVEX(ctx, tenantID, report, vexNotAffectedItems(vexSightings), scope, output)

	// Step 7c: the organization's VEX statements cover findings reported
	// after the statement was made. Best-effort, like 7b.
	if p.vexStatements != nil {
		fps := make([]string, 0, len(validFindings))
		for i := range validFindings {
			fps = append(fps, validFindings[i].fingerprint)
		}
		p.applyVEXStatements(ctx, tenantID, fps)
	}

	// Step 8: the template content each finding was matched with
	// (research/18 O6): its new baseline for retests and later scans. A
	// record of the sighting, like the enrichment above; it never changes a
	// finding's status, and a baseline only narrows what later proves a fix.
	sightings := make([]vulnerability.TemplateSighting, 0, len(latest))
	for _, fm := range latest {
		if prov := sightingProvenance(&fm.finding, report, scope); !prov.Empty() {
			sightings = append(sightings, vulnerability.TemplateSighting{Fingerprint: fm.fingerprint, Provenance: prov})
		}
	}
	p.recordTemplateSightings(ctx, tenantID, sightings)

	// Step 9: the typed proof of each sighting (request, response, match,
	// reproduction), masked, its secret values encrypted apart. Best-effort.
	if p.evidence != nil {
		dets := make([]evidenceapp.Detection, 0)
		for i := range latest {
			if d, ok := findingEvidence(latest[i].fingerprint, &latest[i].finding, report); ok {
				dets = append(dets, d)
			}
		}
		p.evidence.StoreDetections(ctx, tenantID, dets)
	}

	// Step 10: cross-rule correlation of the batch's DAST findings.
	if p.correlations != nil {
		items := make([]correlationItem, len(validFindings))
		for i := range validFindings {
			items[i] = correlationItem{fingerprint: validFindings[i].fingerprint, assetID: validFindings[i].assetID, finding: &validFindings[i].finding}
		}
		p.correlateFindings(ctx, tenantID, items, fingerprints)
	}

	// Step 11: same-issue links of the batch's SAST and secret findings.
	if p.issueLinks != nil {
		items := make([]correlationItem, len(validFindings))
		for i := range validFindings {
			items[i] = correlationItem{fingerprint: validFindings[i].fingerprint, assetID: validFindings[i].assetID, finding: &validFindings[i].finding}
		}
		p.linkIssues(ctx, tenantID, items)
	}

	// Step 12: a finding still stored under its advisory key while another
	// holds the CVE key the feed gives it: the two are linked, not merged.
	var collisions []AliasCollision
	for i := range validFindings {
		for _, f := range validFindings[i].aliasFormer {
			if f != "" && f != validFindings[i].fingerprint {
				collisions = append(collisions, AliasCollision{Former: f, Canonical: validFindings[i].fingerprint})
			}
		}
	}
	p.linkAliasCollisions(ctx, tenantID, collisions)

	return nil
}

// storeScannerEvidence writes each sighting's scanner output and vectors.
func (p *FindingProcessor) storeScannerEvidence(ctx context.Context, tenantID shared.ID, updates []vulnerability.ScannerEvidenceUpdate) {
	w, ok := p.repo.(scannerEvidenceWriter)
	if !ok || len(updates) == 0 {
		return
	}
	if _, err := w.UpdateScannerEvidenceBatch(ctx, tenantID, updates); err != nil {
		p.logger.Warn("failed to store scanner output", "error", err, "count", len(updates))
	}
}

// CheckFingerprints checks which fingerprints already exist in the database.
func (p *FindingProcessor) CheckFingerprints(
	ctx context.Context,
	tenantID shared.ID,
	fingerprints []string,
) (existing, missing []string, err error) {
	known, err := p.knownFingerprints(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, nil, err
	}
	existing = make([]string, 0, len(fingerprints))
	missing = make([]string, 0, len(fingerprints))
	for _, fp := range fingerprints {
		if _, ok := known[fp]; ok {
			existing = append(existing, fp)
		} else {
			missing = append(missing, fp)
		}
	}
	return existing, missing, nil
}

// knownFingerprints maps each given fingerprint that is a finding's key,
// current or former (RFC-043 §6), to that finding's current key.
func (p *FindingProcessor) knownFingerprints(
	ctx context.Context,
	tenantID shared.ID,
	fingerprints []string,
) (map[string]string, error) {
	known := make(map[string]string, len(fingerprints))
	// Check in batches so a single query stays bounded, but check ALL
	// fingerprints — the previous code truncated to the first 100, so a caller
	// that sent >100 and used `missing` to decide what to upload silently lost
	// visibility of fingerprints 101+. The request body size is already capped
	// upstream, so the batch count is bounded.
	const batchSize = 100
	for start := 0; start < len(fingerprints); start += batchSize {
		end := min(start+batchSize, len(fingerprints))
		batch := fingerprints[start:end]

		existsMap, err := p.repo.CheckFingerprintsExist(ctx, tenantID, batch)
		if err != nil {
			return nil, fmt.Errorf("failed to check fingerprints: %w", err)
		}
		// A former key of a finding (RFC-043 §6) is known too.
		var unknown []string
		for _, fp := range batch {
			if existsMap[fp] {
				known[fp] = fp
			} else {
				unknown = append(unknown, fp)
			}
		}
		aliases := resolveFingerprintAliasesOf(ctx, p, tenantID, unknown, func(fp string) string { return fp })
		if err := p.withoutDecidedLineKeys(ctx, tenantID, aliases); err != nil {
			return nil, err
		}
		for alias, current := range aliases {
			known[alias] = current
		}
	}
	return known, nil
}

// generateFindingFingerprint is the version-1 key of a CTIS finding: the
// composite of the asset and a base from the CTIS recipe v1 helpers. A
// finding is keyed with it only when no identity recipe applies (no rule id,
// no recipe input); for every other finding it is the key a finding stored
// before version 2 may still carry, which ingest re-keys on this sighting
// (adoptV1KeysOf). It returns the composite and the base, so the base can be
// persisted (see FingerprintBaseKey) and the composite recomputed for a new
// asset_id after an asset merge.
func generateFindingFingerprint(assetID shared.ID, ctisFinding *ctis.Finding, tool *ctis.Tool) (composite, base string) {
	// Generate base fingerprint
	var baseFingerprint string

	// The report's own Fingerprint is never the base: an uploader who knows
	// another finding's base would otherwise choose which stored finding (and
	// its triage) a different issue lands on. It is a sighting hint only
	// (legacyClientFingerprint, partialSensorFingerprint).
	if cve, port, ok := networkVACVEKey(ctisFinding); ok {
		// Network/host vulnerability (Nessus/Qualys/Tenable): a CVE observed on a
		// host with no package and no code location. Left to fingerprint.DetectType
		// this falls to TypeGeneric (rule id + file + message) — or, if TargetHost
		// were set, to TypeDAST (rule id + host + path) — both of which key on the
		// scanner's plugin id/message. The SAME CVE on the SAME host reported by two
		// scanners then produced two findings. Key the base on CVE(+port) alone; the
		// host/asset is already bound via the composite asset id below, so this dedups
		// the finding across scanners independent of rule id and message.
		baseFingerprint = fingerprint.Hash("netva:" + port + ":" + cve)
	} else {
		// Generate using SDK fingerprint package
		input := fingerprint.Input{
			RuleID:  ctisFinding.RuleID,
			Message: ctisFinding.Title,
		}

		// Set location if available
		if ctisFinding.Location != nil {
			input.FilePath = ctisFinding.Location.Path
			input.StartLine = ctisFinding.Location.StartLine
			input.EndLine = ctisFinding.Location.EndLine
			input.StartColumn = ctisFinding.Location.StartColumn
			input.EndColumn = ctisFinding.Location.EndColumn
		}

		// Populate type-specific fields so fingerprint.Generate selects the
		// correct type-aware algorithm (see fingerprint.DetectType). Without
		// these, every finding fell back to the generic algorithm, which both
		// false-merged distinct SCA/secret findings and churned fingerprints
		// across scans when incidental fields (line numbers, messages) shifted.
		if v := ctisFinding.Vulnerability; v != nil {
			input.PackageName = v.PackageName
			input.PackageVersion = v.InstalledVersion
			if c := primaryCVE(v); c != "" {
				input.VulnerabilityID = c
			}
		}
		if s := ctisFinding.Secret; s != nil {
			// MaskedValue is stable per-secret and carries no plaintext.
			input.SecretValue = s.MaskedValue
		}
		if m := ctisFinding.Misconfiguration; m != nil {
			input.ResourceType = m.ResourceType
			input.ResourceName = m.ResourceName
		}
		if w := ctisFinding.Web3; w != nil {
			input.ContractAddress = w.ContractAddress
			input.ChainID = int(w.ChainID)
			input.SWCID = w.SWCID
			input.FunctionSignature = w.FunctionSignature
		}

		// GenerateAuto detects the type from the populated fields above and
		// applies the matching type-aware algorithm (plain Generate would key
		// everything by the generic location-based scheme).
		//lint:ignore SA1019 the version-1 key must stay reproducible to find findings stored under it
		baseFingerprint = fingerprint.GenerateAuto(input)

		// The generic recipe has no port: one scanner plugin without a CVE on
		// ports 443 and 8443 of a host was a single finding (RFC-043 P0). Key a
		// port-specific generic finding on its port and transport as well.
		if pp := genericNetworkPort(ctisFinding, input); pp != "" {
			baseFingerprint = fingerprint.Hash("netport:" + pp + ":" + baseFingerprint)
		}
	}

	// Create composite fingerprint including assetID
	// This ensures the same vulnerability on different assets produces different fingerprints
	return createCompositeFingerprint(assetID.String(), baseFingerprint), baseFingerprint
}

// clientPartialFingerprints is a report's partial fingerprints without the
// keys only the server writes: the pre-composite base an asset merge re-keys
// by (composite/*) and the sensor's own fingerprint (sensor/*). A report that
// set them could choose the key its finding takes after a merge. The
// producer's keyed hash of a raw secret (secretHMAC/v1) is dropped too: it
// has done its work as an identity input and is never stored.
func clientPartialFingerprints(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if vulnerability.IsServerPartialFingerprintKey(k) || vulnerability.IsSecretHashPartialFingerprintKey(k) {
			continue
		}
		out[k] = v
	}
	return out
}

// adoptGuardOf names the issue a result is, in the columns buildFinding
// stores it under: asset, rule, tool and location path.
func adoptGuardOf(assetID shared.ID, f *ctis.Finding, report *ctis.Report) vulnerability.AdoptGuard {
	g := vulnerability.AdoptGuard{AssetID: assetID.String(), RuleID: f.RuleID, Tool: UnknownValue}
	if report != nil && report.Tool != nil {
		g.Tool = report.Tool.Name
	}
	if f.Location != nil {
		g.Path = vulnerability.StoredPath(f.Location.Path)
	}
	return g
}

// legacyClientFingerprint is the key a finding got before the server decided
// identity on its own: the composite of the asset and the report's own
// fingerprint. "" when the report carries none (or not a hash-like one). A row
// still stored under it is taken over only by a result with the same asset,
// rule, tool and location (adoptLegacyClientKeysOf), never on the key alone.
func legacyClientFingerprint(assetID shared.ID, ctisFinding *ctis.Finding) string {
	if ctisFinding.Fingerprint == "" || !isValidFingerprint(ctisFinding.Fingerprint) {
		return ""
	}
	return createCompositeFingerprint(assetID.String(), ctisFinding.Fingerprint)
}

// networkVACVEKey reports whether a CTIS finding is a network/host vulnerability
// (a CVE observed on a host by a scanner like Nessus/Qualys/Tenable) and, if so,
// returns its scanner-independent dedup key parts: the CVE id and the port.
//
// It deliberately excludes findings that already dedup correctly under a
// type-aware algorithm: SCA/container (have a package), SAST/secret (have a code
// file location). Only a CVE-bearing finding with neither is treated as a network
// VA. port is "" for a host-level finding (no specific port). When multiple CVEs
// are grouped on one plugin, the lexically smallest id is used so two scanners
// reporting the same CVE agree regardless of the order of vulnerability.ids.
func networkVACVEKey(f *ctis.Finding) (cve, port string, ok bool) {
	v := f.Vulnerability
	if v == nil {
		return "", "", false
	}
	if strings.TrimSpace(v.PackageName) != "" {
		return "", "", false // SCA / container — keyed by package elsewhere
	}
	if f.Location != nil && strings.TrimSpace(f.Location.Path) != "" {
		return "", "", false // SAST / secret — keyed by file location elsewhere
	}

	all := findingCVEs(v)
	cves := make([]string, 0, len(all))
	for _, c := range all {
		if c := strings.ToLower(strings.TrimSpace(c)); c != "" {
			cves = append(cves, c)
		}
	}
	if len(cves) == 0 {
		return "", "", false // no CVE — not a network VA finding
	}
	sort.Strings(cves)
	cve = cves[0]

	if f.Network != nil && f.Network.Port > 0 {
		port = strconv.Itoa(f.Network.Port)
	}
	return cve, port, true
}

// buildFinding creates a Finding domain entity from a CTIS finding.
func (p *FindingProcessor) buildFinding(
	ctx context.Context,
	tenantID shared.ID,
	assetID shared.ID,
	branchID *shared.ID,
	sensorID shared.ID,
	report *ctis.Report,
	ctisFinding *ctis.Finding,
	fp string,
	base string,
	cveMap map[string]shared.ID,
) (*vulnerability.Finding, error) {
	// Map severity
	sev := vulnerability.SeverityMedium
	if ctisFinding.Severity != "" {
		parsed := severity.FromString(string(ctisFinding.Severity))
		sev = mapSDKSeverity(parsed)
	}

	// Determine source from tool.
	//
	// The initial value is External, not SAST. A report with no Tool block is
	// valid — report.json requires only version and metadata, and ValidateReport
	// checks counts — so this branch is reachable, and it used to file every
	// such finding as static code analysis. Same defect as detectFindingSource's
	// old default, one level up, and fixing only the inner one left it live.
	source := vulnerability.FindingSourceExternal
	toolName := UnknownValue
	toolVersion := ""
	if report.Tool != nil || reportCapability(report) != "" {
		source = findingTechnique(report, ctisFinding)
	}
	bounty, isBounty := uploadedBountyReport(ctx, ctisFinding)
	if isBounty {
		source = vulnerability.FindingSourceBugBounty
	}
	if report.Tool != nil {
		toolName = report.Tool.Name
		toolVersion = report.Tool.Version
	}

	// Determine message: prefer Message field, fallback to Description, then Title
	// Message is the primary human-readable text displayed for the finding
	message := ctisFinding.Title
	if ctisFinding.Message != "" {
		message = ctisFinding.Message
	} else if ctisFinding.Description != "" {
		message = ctisFinding.Description
	}

	// Create finding with proper message
	f, err := vulnerability.NewFinding(
		tenantID,
		assetID,
		source,
		toolName,
		sev,
		message,
	)
	if err != nil {
		return nil, err
	}

	// Set core identifiers
	f.SetFingerprint(fp)
	f.MarkIngestV1Key() // a version-2 identity applied later replaces it
	if isBounty {
		if err := f.SetBountyReport(bounty, time.Now()); err != nil {
			// The importer validated the object already; a value it let
			// through and the domain refuses stays source data only.
			p.logger.Warn("bounty report object refused", "error", logger.SanitizeError(err))
		}
	}
	f.SetSensorID(sensorID)
	f.SetScanID(reportIDOf(ctx))
	if tech := findingClaimedTechnique(ctisFinding); tech != "" {
		// The producer's technique, recorded apart from the source (which a
		// bound capability decides).
		f.SetMetadata(findingMetaTechnique, tech)
	}

	// Provenance. ctis.ReportMetadata.SourceType has always carried this — the
	// Nessus converter sets "integration", the sensor's reports say "scanner" —
	// and the processor read it and threw it away. An unrecognized value leaves
	// the column NULL rather than guessing, so "unrecorded" stays honest.
	if channel, ok := vulnerability.IngestChannelFromCTIS(string(report.Metadata.Channel)); ok {
		f.SetIngestChannel(channel)
	}
	if branchID != nil {
		f.SetBranchID(*branchID)
	}
	if toolVersion != "" {
		f.SetToolVersion(toolVersion)
	}

	// Set basic fields
	p.setFindingBasicFields(f, ctisFinding)
	if r := f.Remediation(); r != nil {
		r.FromRule = adviceFromRule(report, ctisFinding)
	}

	// Set location and branch info
	p.setFindingLocationFields(f, ctisFinding, report)

	// Set classification (CVE/CWE/OWASP/CVSS)
	p.setFindingClassification(f, ctisFinding)
	setFindingScannerDetails(f, ctisFinding)

	// Set tags
	if len(ctisFinding.Tags) > 0 {
		f.SetTags(ctisFinding.Tags)
	}

	// A match on an edge challenge, a throttled answer or a timing check is
	// kept and held until it is checked (match_screen.go).
	p.applyMatchScreen(f, report, ctisFinding)

	// Set SARIF 2.1.0 fields
	p.setFindingSARIFFields(f, ctisFinding)

	// Persist the pre-composite base so the composite fingerprint can be
	// recomputed for a new asset_id after an asset merge (the stored fingerprint
	// embeds the old asset_id and would otherwise never dedupe post-merge).
	// MUST run AFTER setFindingSARIFFields — that call REPLACES the whole
	// partial_fingerprints map (SARIF partialFingerprints), which would wipe the
	// base if it were stored earlier.
	if base != "" {
		f.AddPartialFingerprint(vulnerability.FingerprintBaseKey, base)
	}

	// Set CTEM fields (exposure, remediation, business impact)
	p.setFindingCTEMFields(f, ctisFinding)

	// Set finding type and specialized fields
	p.setFindingTypeAndSpecializedFields(f, ctisFinding)

	// Link to component via PURL (for SCA findings)
	p.linkFindingToComponent(ctx, f, ctisFinding)

	// Stamp VulnerabilityID from cveMap if the finding references a known CVE
	if ctisFinding.Vulnerability != nil {
		if id, ok := cveMap[vulnerability.NormalizeCVEID(primaryCVE(ctisFinding.Vulnerability))]; ok && !id.IsZero() {
			f.SetVulnerabilityID(id)
		}
	}

	return f, nil
}

// setFindingBasicFields sets basic fields like rule ID, name, description, title.
func (p *FindingProcessor) setFindingBasicFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.RuleID != "" {
		f.SetRuleID(ctisFinding.RuleID)
	}
	if ctisFinding.RuleName != "" {
		f.SetRuleName(ctisFinding.RuleName)
	}
	if ctisFinding.Description != "" {
		f.SetDescription(ctisFinding.Description)
	}
	if ctisFinding.Remediation != nil {
		// Set legacy fields for backward compatibility
		if ctisFinding.Remediation.Recommendation != "" {
			f.SetRecommendation(ctisFinding.Remediation.Recommendation)
		}
		// Set auto-fix code (from Semgrep native JSON)
		if ctisFinding.Remediation.FixCode != "" {
			f.SetFixCode(ctisFinding.Remediation.FixCode)
		}
		// Set fix regex pattern (from Semgrep native JSON)
		var fixRegex *vulnerability.FixRegex
		if ctisFinding.Remediation.FixRegex != nil {
			fixRegex = &vulnerability.FixRegex{
				Regex:       ctisFinding.Remediation.FixRegex.Regex,
				Replacement: ctisFinding.Remediation.FixRegex.Replacement,
				Count:       ctisFinding.Remediation.FixRegex.Count,
			}
			f.SetFixRegex(fixRegex)
		}

		// Create consolidated remediation JSONB object
		remediation := &vulnerability.FindingRemediation{
			Recommendation: ctisFinding.Remediation.Recommendation,
			FixCode:        ctisFinding.Remediation.FixCode,
			FixRegex:       fixRegex,
			Steps:          ctisFinding.Remediation.Steps,
			References:     ctisFinding.References,
			Effort:         string(ctisFinding.Remediation.Effort),
			FixAvailable:   ctisFinding.Remediation.FixCode != "" || fixRegex != nil,
			AutoFixable:    ctisFinding.Remediation.FixCode != "" || fixRegex != nil,
		}
		if !remediation.IsEmpty() {
			f.SetRemediation(remediation)
		}
	}

	// Set title: prefer RuleName (short identifier) over full Title
	if ctisFinding.RuleName != "" {
		f.SetTitle(ctisFinding.RuleName)
	} else if ctisFinding.Title != "" {
		f.SetTitle(ctisFinding.Title)
	}
}

// setFindingLocationFields sets location and branch info.
func (p *FindingProcessor) setFindingLocationFields(f *vulnerability.Finding, ctisFinding *ctis.Finding, report *ctis.Report) {
	// Set location
	if ctisFinding.Location != nil && ctisFinding.Location.Path != "" {
		f.SetLocation(
			vulnerability.StoredPath(ctisFinding.Location.Path),
			ctisFinding.Location.StartLine,
			ctisFinding.Location.EndLine,
			ctisFinding.Location.StartColumn,
			ctisFinding.Location.EndColumn,
		)
		if ctisFinding.Location.Snippet != "" {
			f.SetSnippet(ctisFinding.Location.Snippet)
		}
		// Set context snippet for better code understanding
		if ctisFinding.Location.ContextSnippet != "" {
			f.SetContextSnippet(ctisFinding.Location.ContextSnippet)
			f.SetContextStartLine(ctisFinding.Location.ContextStartLine)
		}
	}

	// Network location (port, transport, service). Stored for display and
	// service-level queries only; generateFindingFingerprint reads the port from the
	// CTIS finding itself, so storing it changes no fingerprint.
	if n := ctisFinding.Network; n != nil {
		f.SetNetwork(vulnerability.NetworkLocation{Port: n.Port, Transport: string(n.Transport), Service: n.AppProtocol})
	}

	// Set branch info from report metadata or finding location
	if report.Metadata.Branch != nil {
		f.SetBranchInfo(report.Metadata.Branch.Name, report.Metadata.Branch.CommitSHA)
	} else if ctisFinding.Location != nil && ctisFinding.Location.Branch != "" {
		f.SetFirstDetectedBranch(ctisFinding.Location.Branch)
		f.SetLastSeenBranch(ctisFinding.Location.Branch)
		if sha := commitSHA(ctisFinding.Location); sha != "" {
			f.SetFirstDetectedCommit(sha)
			f.SetLastSeenCommit(sha)
		}
	}
}

// setFindingClassification sets CVE/CWE/OWASP/CVSS classification.
func (p *FindingProcessor) setFindingClassification(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Vulnerability == nil {
		return
	}

	cveID := primaryCVE(ctisFinding.Vulnerability)
	// The primary CVSS score of scores[] (ctis.PrimaryCVSS).
	var cvssScore *float64
	cvssVector := ""
	if s, ok := ctis.PrimaryCVSS(ctisFinding); ok {
		if s.Value != nil && *s.Value > 0 {
			score := *s.Value
			cvssScore = &score
		}
		if utf8.RuneCountInString(s.Vector) <= maxCVSSVectorLen {
			cvssVector = s.Vector // a cut vector is a wrong one; scores[] keeps it
		}
	}

	// Collect CWE IDs
	var cweIDs []string
	if len(ctisFinding.Vulnerability.CWEIDs) > 0 {
		cweIDs = ctisFinding.Vulnerability.CWEIDs
	}

	// Collect OWASP IDs
	var owaspIDs []string
	if len(ctisFinding.Vulnerability.OWASPIDs) > 0 {
		owaspIDs = ctisFinding.Vulnerability.OWASPIDs
	}

	if cveID != "" || cvssScore != nil || len(cweIDs) > 0 || len(owaspIDs) > 0 {
		if err := f.SetClassification(cveID, cvssScore, cvssVector, cweIDs, owaspIDs); err != nil {
			p.logger.Warn("failed to set classification", "error", err)
		}
	}

	// ASVS is a compliance control in CTIS 2.0 (finding.compliance with
	// framework owasp_asvs).
	if c := ctisFinding.Compliance; c != nil && c.Framework == ctis.ComplianceFramework("owasp_asvs") {
		if c.ControlID != "" {
			f.SetASVSControlID(vulnerability.ShortenHashed(c.ControlID, maxASVSControlIDLen))
		}
		if c.ControlName != "" {
			f.SetASVSSection((&textCapper{}).str(c.ControlName, maxASVSSectionLen))
		}
	}

	// The scanner's exploit verdict is this tenant's observation: it is kept
	// on the finding, never written to the shared CVE catalog, and the
	// tenant's CVE views read it from here (global-catalog-trust.md).
	if ctis.HasThreatSignal(ctisFinding.Vulnerability, ctis.ThreatSignalPublicExploit,
		ctis.ThreatSignalWeaponized, ctis.ThreatSignalExploitedInWild) {
		f.SetMetadata(vulnerability.FindingMetaScannerExploitAvailable, true)
	}
	// The versions that fix this package, as the scanner reported them. Kept
	// on the finding for the same reason (the catalog is not written from a
	// report); the detail view picks the nearest one for the installed version.
	if fixed := vulnerability.NormalizeFixedVersions("",
		ctisFinding.Vulnerability.FixedVersions); len(fixed) > 0 {
		key := vulnerability.FindingMetaFixedVersions
		if newer, _ := vulnerability.SplitFixedVersions(ctisFinding.Vulnerability.InstalledVersion, fixed); len(newer) == 0 {
			key = vulnerability.FindingMetaOlderFixedVersions
		}
		f.SetMetadata(key, fixed)
	}
	// Direct dependency or the chain that brings the package in (bounded).
	if d := vulnerability.NewDependencyInfo(ctisFinding.Vulnerability.IsDirect,
		ctisFinding.Vulnerability.DependencyPath); d != nil {
		f.SetMetadata(vulnerability.FindingMetaDependency, d.Meta())
	}
	setAdvisoryMetadata(f, ctisFinding)
}

// setAdvisoryMetadata keeps what the scanner's advisory said on the finding
// (the catalog is not written from a report): its references (http(s) only,
// bounded), publication dates and who scored the primary CVSS.
func setAdvisoryMetadata(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	v := ctisFinding.Vulnerability
	if refs := vulnerability.NormalizeReferences(ctisFinding.References); len(refs) > 0 {
		f.SetMetadata(vulnerability.FindingMetaReferences, refs)
	}
	if v.PublishedAt != nil && !v.PublishedAt.IsZero() {
		f.SetMetadata(vulnerability.FindingMetaPublishedAt, v.PublishedAt.UTC().Format(time.RFC3339))
	}
	if v.ModifiedAt != nil && !v.ModifiedAt.IsZero() {
		f.SetMetadata(vulnerability.FindingMetaModifiedAt, v.ModifiedAt.UTC().Format(time.RFC3339))
	}
	cvssSource := ""
	if s, ok := ctis.PrimaryCVSS(ctisFinding); ok {
		cvssSource = s.Source
	}
	if src := vulnerability.NormalizeScoreSource(cvssSource); src != "" {
		f.SetMetadata(vulnerability.FindingMetaCVSSSource, src)
	}
}

// setFindingTypeAndSpecializedFields sets the finding type discriminator and specialized fields.
func (p *FindingProcessor) setFindingTypeAndSpecializedFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	// Determine finding type from CTIS type or source
	findingType := p.inferFindingType(f.Source(), ctisFinding)
	f.SetFindingType(findingType)

	// Set specialized fields based on finding type
	switch findingType {
	case vulnerability.FindingTypeSecret:
		p.setSecretFields(f, ctisFinding)
		// SECURITY: the report was hidden on arrival (redactReportSecrets), the
		// match and the lines around it by ctis.SecretLines. The match is the
		// one text a producer may send without a name around it, so it also
		// has to pass redactSecretSnippet.
		p.redactSecretSnippet(f)
	case vulnerability.FindingTypeCompliance:
		p.setComplianceFields(f, ctisFinding)
	case vulnerability.FindingTypeWeb3:
		p.setWeb3Fields(f, ctisFinding)
	case vulnerability.FindingTypeMisconfiguration:
		p.setMisconfigFields(f, ctisFinding)
	}
	keepOtherDetails(f, findingType, ctisFinding)
}

// Metadata keys of a details block that belongs to another type than the
// finding's own. The block never changes the type: the type decides the
// practice, and with it the time to fix, the CI gate and the rules that apply.
const (
	metaReportedCompliance       = "reported_compliance"
	metaReportedWeb3             = "reported_web3"
	metaReportedMisconfiguration = "reported_misconfiguration"
)

// keepOtherDetails keeps the details blocks findingType has no columns for: a
// weakness reported with the control it breaks, a misconfiguration with its
// benchmark control, a vulnerability of a contract. A finding stored without
// them gets them on its next sighting, which merges the metadata.
func keepOtherDetails(f *vulnerability.Finding, findingType vulnerability.FindingType, ctisFinding *ctis.Finding) {
	keep := func(own vulnerability.FindingType, key string, set bool, block any) {
		if set && own != findingType {
			keepDetail(f, key, block)
		}
	}
	keep(vulnerability.FindingTypeCompliance, metaReportedCompliance, hasDetails(ctisFinding.Compliance), ctisFinding.Compliance)
	keep(vulnerability.FindingTypeWeb3, metaReportedWeb3, hasDetails(ctisFinding.Web3), ctisFinding.Web3)
	keep(vulnerability.FindingTypeMisconfiguration, metaReportedMisconfiguration, hasDetails(ctisFinding.Misconfiguration), ctisFinding.Misconfiguration)
}

// keepDetail stores one detail in the finding's metadata. NUL characters are
// removed: PostgreSQL refuses them in jsonb, and the finding would be lost.
func keepDetail(f *vulnerability.Finding, key string, detail any) {
	data, err := json.Marshal(detail)
	if err != nil {
		return
	}
	if !bytes.Contains(data, []byte(`\u0000`)) {
		f.SetMetadata(key, json.RawMessage(data))
		return
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) == nil {
		f.SetMetadata(key, withoutNUL(v))
	}
}

func withoutNUL(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", "")
	case []any:
		for i := range t {
			t[i] = withoutNUL(t[i])
		}
	case map[string]any: // the keys are the format's own
		for k := range t {
			t[k] = withoutNUL(t[k])
		}
	}
	return v
}

// hasDetails reports whether a details block carries any value.
func hasDetails[T any](block *T) bool {
	return block != nil && !reflect.ValueOf(*block).IsZero()
}

// secretSnippetPlaceholder is what a secret finding shows when its match
// could not be kept.
const secretSnippetPlaceholder = "[redacted secret]"

// redactSecretSnippet keeps the match of a secret finding when a value in it
// is hidden or when it holds no secret-looking word, and replaces it with a
// placeholder otherwise. The lines around it are hidden once more, which
// changes nothing in a report that came through redactReportSecrets. Nothing
// is logged: only the stored text changes.
func (p *FindingProcessor) redactSecretSnippet(f *vulnerability.Finding) {
	if s := f.Snippet(); s != "" && vulnerability.SnippetHoldsSecret(s) {
		f.SetSnippet(secretSnippetPlaceholder)
	}
	if c := f.ContextSnippet(); c != "" {
		f.SetContextSnippet(hideSecretLines(c))
	}
}

// inferFindingType determines the FindingType based on source and CTIS finding data.
func (p *FindingProcessor) inferFindingType(source vulnerability.FindingSource, ctisFinding *ctis.Finding) vulnerability.FindingType {
	// A finding of the secret technique is a secret. The source comes from the
	// tool (betterleaks, gitleaks, trufflehog), and a secret scanner reports
	// nothing else. Its CTIS type cannot override that with "vulnerability":
	// converters write that generic value when they do not recognize the tool
	// (ctis FromSARIF does so for betterleaks), and the finding would then skip
	// the secret handling below, snippet redaction included.
	if source == vulnerability.FindingSourceSecret &&
		(ctisFinding.Type == "" || ctisFinding.Type == ctis.FindingTypeVulnerability) {
		return vulnerability.FindingTypeSecret
	}

	// First, check if CTIS finding has explicit type
	if ctisFinding.Type != "" {
		switch ctisFinding.Type {
		case ctis.FindingTypeVulnerability:
			return vulnerability.FindingTypeVulnerability
		case ctis.FindingTypeSecret:
			return vulnerability.FindingTypeSecret
		case ctis.FindingTypeMisconfiguration:
			return vulnerability.FindingTypeMisconfiguration
		case ctis.FindingTypeCompliance:
			return vulnerability.FindingTypeCompliance
		}
	}

	// Infer from source
	switch source {
	case vulnerability.FindingSourceSecret:
		return vulnerability.FindingTypeSecret
	case vulnerability.FindingSourceIaC:
		return vulnerability.FindingTypeMisconfiguration
	}

	// Check for compliance finding (has compliance details)
	if ctisFinding.Compliance != nil && ctisFinding.Compliance.Framework != "" {
		return vulnerability.FindingTypeCompliance
	}

	// Check for Web3 finding
	if ctisFinding.Web3 != nil && (ctisFinding.Web3.Chain != "" || ctisFinding.Web3.SWCID != "") {
		return vulnerability.FindingTypeWeb3
	}

	// Check for misconfiguration finding
	if ctisFinding.Misconfiguration != nil && ctisFinding.Misconfiguration.PolicyID != "" {
		return vulnerability.FindingTypeMisconfiguration
	}

	// Default to vulnerability
	return vulnerability.FindingTypeVulnerability
}

// setSecretFields sets secret-specific fields on a finding.
func (p *FindingProcessor) setSecretFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Secret == nil {
		return
	}

	if ctisFinding.Secret.Type != "" {
		f.SetSecretType(ctisFinding.Secret.Type)
	}
	if ctisFinding.Secret.Service != "" {
		f.SetSecretService(ctisFinding.Secret.Service)
	}
	// What a report says about a check (is_valid, is_revoked, verified_at) is
	// never recorded as one: any uploader, including a fork pull request,
	// could claim it. It is kept as the report's claim only; the finding's
	// validity, revocation and check time come from a check the platform
	// runs itself.
	if v := ctisFinding.Secret.IsValid; v != nil {
		f.SetMetadata("secret_reported_valid", *v)
	}
	if ctisFinding.Secret.IsRevoked {
		f.SetMetadata("secret_reported_revoked", true)
	}
	if at := ctisFinding.Secret.VerifiedAt; at != nil {
		f.SetMetadata("secret_reported_verified_at", at.UTC().Format(time.RFC3339))
	}
	if ctisFinding.Secret.Entropy > 0 {
		entropy := ctisFinding.Secret.Entropy
		f.SetSecretEntropy(&entropy)
	}
	// Extended secret fields
	if ctisFinding.Secret.ExpiresAt != nil {
		f.SetSecretExpiresAt(ctisFinding.Secret.ExpiresAt)
	}
	if ctisFinding.Secret.RotationDueAt != nil {
		f.SetSecretRotationDueAt(ctisFinding.Secret.RotationDueAt)
	}
	if ctisFinding.Secret.AgeDays > 0 {
		f.SetSecretAgeInDays(ctisFinding.Secret.AgeDays)
	}
	if len(ctisFinding.Secret.Scopes) > 0 {
		f.SetSecretScopes(ctisFinding.Secret.Scopes)
	}
	if ctisFinding.Secret.MaskedValue != "" {
		f.SetSecretMaskedValue(ctisFinding.Secret.MaskedValue)
	}
	// The rotation group key is derived from this fingerprint, so it comes
	// only from the keyed hash of the raw value, never from a mask: every
	// short secret masks to the same word. Without one the finding gets no
	// rotation group of its own making.
	if h := p.rawSecretHMAC(f.TenantID(), ctisFinding); h != "" {
		f.SetSecretFingerprint(h)
	}
	if ctisFinding.Secret.IsHistoryOnly {
		f.SetSecretInHistoryOnly(true)
	}
	if ctisFinding.Secret.CommitCount > 0 {
		f.SetSecretCommitCount(ctisFinding.Secret.CommitCount)
	}
	// Previously unmapped fields - store in metadata to prevent data loss
	if ctisFinding.Secret.RevokedAt != nil {
		f.SetMetadata("secret_revoked_at", ctisFinding.Secret.RevokedAt.Format(time.RFC3339))
	}
	facts := vulnerability.SecretFacts{Length: ctisFinding.Secret.Length}
	if s, err := ctisFinding.SecretFacts(); err == nil && s != nil {
		facts.ShortLength, facts.KeyLines, facts.Lines = s.ShortLength, s.KeyLines, s.Lines
		facts.Passphrase, facts.Placeholder = s.Passphrase, s.Placeholder
		if f.ContextSnippet() != "" {
			facts.Commit = f.LastSeenCommit()
		}
	}
	f.SetSecretFacts(facts)
	if n := f.SecretFacts().Length; n > 0 { // not the exact length of a short secret
		f.SetMetadata("secret_length", n)
	}
}

// setComplianceFields sets compliance-specific fields on a finding.
func (p *FindingProcessor) setComplianceFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Compliance == nil {
		return
	}

	if ctisFinding.Compliance.Framework != "" {
		f.SetComplianceFramework(string(ctisFinding.Compliance.Framework))
	}
	if ctisFinding.Compliance.FrameworkVersion != "" {
		f.SetComplianceFrameworkVersion(ctisFinding.Compliance.FrameworkVersion)
	}
	if ctisFinding.Compliance.ControlID != "" {
		f.SetComplianceControlID(ctisFinding.Compliance.ControlID)
	}
	if ctisFinding.Compliance.ControlName != "" {
		f.SetComplianceControlName(ctisFinding.Compliance.ControlName)
	}
	if ctisFinding.Compliance.ControlDescription != "" {
		f.SetComplianceControlDescription(ctisFinding.Compliance.ControlDescription)
	}
	// The evaluation of a control is the finding's kind in CTIS 2.0; a
	// not-applicable result the check could not evaluate is an error.
	if r, ok := complianceResultOf(ctisFinding); ok {
		f.SetComplianceResult(string(r))
	}
	f.SetComplianceLevel(complianceLevelOf(ctisFinding))
}

// setWeb3Fields sets Web3-specific fields on a finding.
func (p *FindingProcessor) setWeb3Fields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Web3 == nil {
		return
	}

	if ctisFinding.Web3.Chain != "" {
		f.SetWeb3Chain(ctisFinding.Web3.Chain)
	}
	if ctisFinding.Web3.ChainID > 0 {
		f.SetWeb3ChainID(ctisFinding.Web3.ChainID)
	}
	if ctisFinding.Web3.ContractAddress != "" {
		f.SetWeb3ContractAddress(ctisFinding.Web3.ContractAddress)
	}
	if ctisFinding.Web3.SWCID != "" {
		f.SetWeb3SWCID(ctisFinding.Web3.SWCID)
	}
	if ctisFinding.Web3.FunctionSignature != "" {
		f.SetWeb3FunctionSignature(ctisFinding.Web3.FunctionSignature)
	}
	if ctisFinding.Web3.FunctionSelector != "" {
		f.SetWeb3FunctionSelector(ctisFinding.Web3.FunctionSelector)
	}
	if ctisFinding.Web3.BytecodeOffset > 0 {
		f.SetWeb3BytecodeOffset(ctisFinding.Web3.BytecodeOffset)
	}
	// Previously unmapped fields - store in metadata to prevent data loss
	if len(ctisFinding.Web3.RelatedTxHashes) > 0 {
		f.SetMetadata("web3_related_tx_hashes", ctisFinding.Web3.RelatedTxHashes)
	}
	if ctisFinding.Web3.VulnerablePattern != "" {
		f.SetMetadata("web3_vulnerable_pattern", ctisFinding.Web3.VulnerablePattern)
	}
	if ctisFinding.Web3.IsExploitableOnMainnet {
		f.SetMetadata("web3_exploitable_on_mainnet", true)
	}
	if ctisFinding.Web3.EstimatedImpactUSD > 0 {
		f.SetMetadata("web3_estimated_impact_usd", ctisFinding.Web3.EstimatedImpactUSD)
	}
	if ctisFinding.Web3.AffectedValueUSD > 0 {
		f.SetMetadata("web3_affected_value_usd", ctisFinding.Web3.AffectedValueUSD)
	}
	if ctisFinding.Web3.AttackVector != "" {
		f.SetMetadata("web3_attack_vector", ctisFinding.Web3.AttackVector)
	}
	if len(ctisFinding.Web3.AttackerAddresses) > 0 {
		f.SetMetadata("web3_attacker_addresses", ctisFinding.Web3.AttackerAddresses)
	}
	if ctisFinding.Web3.DetectionTool != "" {
		f.SetMetadata("web3_detection_tool", ctisFinding.Web3.DetectionTool)
	}
	if ctisFinding.Web3.DetectionConfidence != "" {
		f.SetMetadata("web3_detection_confidence", ctisFinding.Web3.DetectionConfidence)
	}
	if ctisFinding.Web3.GasIssue != nil {
		if data, err := json.Marshal(ctisFinding.Web3.GasIssue); err == nil {
			f.SetMetadata("web3_gas_issue", json.RawMessage(data))
		}
	}
	if ctisFinding.Web3.AccessControl != nil {
		if data, err := json.Marshal(ctisFinding.Web3.AccessControl); err == nil {
			f.SetMetadata("web3_access_control", json.RawMessage(data))
		}
	}
	if ctisFinding.Web3.Reentrancy != nil {
		if data, err := json.Marshal(ctisFinding.Web3.Reentrancy); err == nil {
			f.SetMetadata("web3_reentrancy", json.RawMessage(data))
		}
	}
	if ctisFinding.Web3.OracleManipulation != nil {
		keepDetail(f, "web3_oracle_manipulation", ctisFinding.Web3.OracleManipulation)
	}
	if ctisFinding.Web3.FlashLoan != nil {
		keepDetail(f, "web3_flash_loan", ctisFinding.Web3.FlashLoan)
	}
	if ctisFinding.Web3.POC != nil {
		keepDetail(f, "web3_poc", ctisFinding.Web3.POC)
	}
	if ctisFinding.Web3.VulnerabilityClass != "" {
		keepDetail(f, "web3_vulnerability_class", ctisFinding.Web3.VulnerabilityClass)
	}
	// What the tool said, never a decision of the platform.
	if ctisFinding.Web3.IsFalsePositive {
		f.SetMetadata("web3_reported_false_positive", true)
	}
}

// setMisconfigFields sets misconfiguration-specific fields on a finding.
func (p *FindingProcessor) setMisconfigFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Misconfiguration == nil {
		return
	}

	if ctisFinding.Misconfiguration.PolicyID != "" {
		f.SetMisconfigPolicyID(ctisFinding.Misconfiguration.PolicyID)
	}
	if ctisFinding.Misconfiguration.PolicyName != "" {
		f.SetMisconfigPolicyName(ctisFinding.Misconfiguration.PolicyName)
	}
	if ctisFinding.Misconfiguration.ResourceType != "" {
		f.SetMisconfigResourceType(ctisFinding.Misconfiguration.ResourceType)
	}
	if ctisFinding.Misconfiguration.ResourceName != "" {
		f.SetMisconfigResourceName(ctisFinding.Misconfiguration.ResourceName)
	}
	// ResourcePath not available in CTIS types, use Location path instead
	if ctisFinding.Location != nil && ctisFinding.Location.Path != "" {
		f.SetMisconfigResourcePath(ctisFinding.Location.Path)
	}
	if ctisFinding.Misconfiguration.Expected != "" {
		f.SetMisconfigExpected(ctisFinding.Misconfiguration.Expected)
	}
	if ctisFinding.Misconfiguration.Actual != "" {
		f.SetMisconfigActual(ctisFinding.Misconfiguration.Actual)
	}
	if ctisFinding.Misconfiguration.Cause != "" {
		f.SetMisconfigCause(ctisFinding.Misconfiguration.Cause)
	}
	// No column of their own: kept in metadata.
	for key, v := range map[string]string{
		"misconfig_provider":  ctisFinding.Misconfiguration.Provider,
		"misconfig_service":   ctisFinding.Misconfiguration.Service,
		"misconfig_namespace": ctisFinding.Misconfiguration.Namespace,
		"misconfig_query":     ctisFinding.Misconfiguration.Query,
	} {
		if v != "" {
			keepDetail(f, key, v)
		}
	}
}

// setFindingSARIFFields sets SARIF 2.1.0 extended fields on a finding.
func (p *FindingProcessor) setFindingSARIFFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	// Risk assessment fields
	if ctisFinding.Confidence > 0 {
		confidence := ctisFinding.Confidence
		_ = f.SetConfidence(&confidence)
	}
	// baseline_state and kind are CHECK-constrained columns. A value outside
	// the vocabulary fails the INSERT and drops the whole finding, so each is
	// normalized (case, SARIF camelCase) and anything still unrecognized is
	// left unset rather than stored. Impact and likelihood are the
	// receiver's to derive (CTIS 2.0 carries neither).
	if len(ctisFinding.VulnerabilityClasses) > 0 {
		f.SetVulnerabilityClass(ctisFinding.VulnerabilityClasses)
	}
	if len(ctisFinding.Subcategories) > 0 {
		f.SetSubcategory(ctisFinding.Subcategories)
	}

	// SARIF core fields
	if v := normalizeEnumToken(ctisFinding.BaselineState); v != "" && vulnerability.BaselineState(v).IsValid() {
		f.SetBaselineState(v)
	}
	// SARIF spells this "notApplicable"; the column holds "not_applicable".
	if v := normalizeEnumToken(ctisFinding.Kind); v != "" && vulnerability.FindingKind(v).IsValid() {
		f.SetKind(v)
	}
	if ctisFinding.Rank > 0 {
		rank := ctisFinding.Rank
		_ = f.SetRank(&rank)
	}
	if ctisFinding.OccurrenceCount > 0 {
		f.SetOccurrenceCount(ctisFinding.OccurrenceCount)
	}
	if ctisFinding.CorrelationID != "" {
		f.SetCorrelationID(ctisFinding.CorrelationID)
	}

	// SARIF extended fields
	if pf := clientPartialFingerprints(ctisFinding.PartialFingerprints); len(pf) > 0 {
		f.SetPartialFingerprints(pf)
	}
	if len(ctisFinding.RelatedLocations) > 0 {
		relLocs := make([]vulnerability.FindingLocation, 0, len(ctisFinding.RelatedLocations))
		for _, loc := range ctisFinding.RelatedLocations {
			relLocs = append(relLocs, mapCTISLocationToDomain(loc))
		}
		f.SetRelatedLocations(relLocs)
	}
	if len(ctisFinding.Stacks) > 0 {
		stacks := make([]vulnerability.StackTrace, 0, len(ctisFinding.Stacks))
		for _, st := range ctisFinding.Stacks {
			stacks = append(stacks, mapCTISStackTraceToDomain(st))
		}
		f.SetStacks(stacks)
	}
	if len(ctisFinding.Attachments) > 0 {
		atts := make([]vulnerability.Attachment, 0, len(ctisFinding.Attachments))
		for _, att := range ctisFinding.Attachments {
			atts = append(atts, mapCTISAttachmentToDomain(att))
		}
		f.SetAttachments(atts)
	}
	// work_item_uris are the finding's ticket links, and the ticket sync acts
	// on them (moves and comments on the linked issue, and an inbound issue
	// change moves the finding). A report never sets them: only the platform
	// (create ticket) or a person links a ticket. A sensor or an imported
	// file could otherwise point a finding at any issue of the tenant's
	// tracker.
	if ctisFinding.HostedViewerURI != "" {
		f.SetHostedViewerURI(ctisFinding.HostedViewerURI)
	}

	// Data flow (taint tracking)
	if ctisFinding.DataFlow != nil {
		if domainFlow := mapCTISDataFlowToDomain(ctisFinding.DataFlow); len(domainFlow.Steps) > 0 {
			f.SetDataFlows([]vulnerability.DataFlow{domainFlow})
		}
	}
}

// setFindingCTEMFields sets CTEM-related fields on a finding.
func (p *FindingProcessor) setFindingCTEMFields(f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	// Exposure fields
	if ctisFinding.Exposure != nil {
		if ctisFinding.Exposure.Vector != "" {
			_ = f.SetExposureVector(vulnerability.ExposureVector(ctisFinding.Exposure.Vector))
		}
		if v := ctisFinding.Exposure.IsNetworkAccessible; v != nil {
			f.SetNetworkAccessible(*v)
		}
		if v := ctisFinding.Exposure.IsInternetAccessible; v != nil {
			f.SetInternetAccessible(*v)
		}
		if ctisFinding.Exposure.AttackPrerequisites != "" {
			f.SetAttackPrerequisites(ctisFinding.Exposure.AttackPrerequisites)
		}
	}

	// Remediation context (CTIS 2.0 merged it into remediation).
	if r := ctisFinding.Remediation; r != nil {
		if t := remediationTypeOf(r.SolutionType); t != "" {
			_ = f.SetRemediationType(t)
		}
		if r.EstimatedMinutes > 0 {
			estTime := r.EstimatedMinutes
			f.SetEstimatedFixTime(&estTime)
		}
		if c := fixComplexityOf(r.Effort); c != "" {
			_ = f.SetFixComplexity(c)
		}
		if r.IsFixAvailable != nil {
			f.SetRemedyAvailable(*r.IsFixAvailable)
		}
	}
}

// remediationTypeOf maps a CTIS 2.0 solution type (CSAF categories) to the
// stored remediation type; "" when there is none.
func remediationTypeOf(t ctis.SolutionType) vulnerability.RemediationType {
	switch t {
	case ctis.SolutionTypeVendorFix:
		return vulnerability.RemediationTypePatch
	case ctis.SolutionTypeUpgrade:
		return vulnerability.RemediationTypeUpgrade
	case ctis.SolutionTypeWorkaround:
		return vulnerability.RemediationTypeWorkaround
	case ctis.SolutionTypeConfigChange:
		return vulnerability.RemediationTypeConfig
	case ctis.SolutionTypeMitigation:
		return vulnerability.RemediationTypeMitigate
	}
	return ""
}

// fixComplexityOf maps a CTIS 2.0 effort to the stored fix complexity.
func fixComplexityOf(e ctis.Effort) vulnerability.FixComplexity {
	switch e {
	case ctis.EffortTrivial, ctis.EffortLow:
		return vulnerability.FixComplexitySimple
	case ctis.EffortMedium:
		return vulnerability.FixComplexityModerate
	case ctis.EffortHigh:
		return vulnerability.FixComplexityComplex
	}
	return ""
}

// commitSHA is the commit of a code location (CTIS 2.0 location.commit).
func commitSHA(loc *ctis.FindingLocation) string {
	if loc == nil || loc.Commit == nil {
		return ""
	}
	return loc.Commit.SHA
}

// mapCTISLocationToDomain converts a CTIS FindingLocation to a domain FindingLocation.
func mapCTISLocationToDomain(loc *ctis.FindingLocation) vulnerability.FindingLocation {
	if loc == nil {
		return vulnerability.FindingLocation{}
	}
	result := vulnerability.FindingLocation{
		Path:           loc.Path,
		StartLine:      loc.StartLine,
		EndLine:        loc.EndLine,
		StartColumn:    loc.StartColumn,
		EndColumn:      loc.EndColumn,
		Snippet:        loc.Snippet,
		ContextSnippet: loc.ContextSnippet,
		Branch:         loc.Branch,
		CommitSHA:      commitSHA(loc),
	}
	if loc.LogicalLocation != nil {
		result.LogicalLocation = &vulnerability.LogicalLocation{
			Name:               loc.LogicalLocation.Name,
			Kind:               loc.LogicalLocation.Kind,
			FullyQualifiedName: loc.LogicalLocation.FullyQualifiedName,
		}
	}
	return result
}

// mapCTISStackTraceToDomain converts a CTIS StackTrace to a domain StackTrace.
func mapCTISStackTraceToDomain(st *ctis.StackTrace) vulnerability.StackTrace {
	if st == nil {
		return vulnerability.StackTrace{}
	}
	result := vulnerability.StackTrace{
		Message: st.Message,
	}
	if len(st.Frames) > 0 {
		result.Frames = make([]vulnerability.StackFrame, 0, len(st.Frames))
		for _, frame := range st.Frames {
			domainFrame := vulnerability.StackFrame{
				Module:     frame.Module,
				ThreadID:   frame.ThreadID,
				Parameters: frame.Parameters,
			}
			if frame.Location != nil {
				loc := mapCTISLocationToDomain(frame.Location)
				domainFrame.Location = &loc
			}
			result.Frames = append(result.Frames, domainFrame)
		}
	}
	return result
}

// mapCTISAttachmentToDomain converts a CTIS Attachment to a domain Attachment.
func mapCTISAttachmentToDomain(att *ctis.Attachment) vulnerability.Attachment {
	if att == nil {
		return vulnerability.Attachment{}
	}
	result := vulnerability.Attachment{
		Description: att.Description,
	}
	if att.ArtifactLocation != nil {
		result.ArtifactLocation = &vulnerability.ArtifactLocation{
			URI:       att.ArtifactLocation.URI,
			URIBaseID: att.ArtifactLocation.URIBaseID,
		}
	}
	if len(att.Regions) > 0 {
		result.Regions = make([]vulnerability.FindingLocation, 0, len(att.Regions))
		for _, reg := range att.Regions {
			result.Regions = append(result.Regions, mapCTISLocationToDomain(reg))
		}
	}
	return result
}

// resolveBranches looks up or creates branch records for the repositories in the report.
// Returns a map of repositoryID -> branchID for setting findings.branch_id FK.
// If branch info is not available or branchRepo is nil, returns empty map.
// tenantRules provides per-tenant branch type detection rules (fallback chain).
// Note: Only creates branches for assets with repository type (repository, code_repo).
func (p *FindingProcessor) resolveBranches(ctx context.Context, tenantID shared.ID, report *ctis.Report, assetMap map[string]shared.ID, tenantRules branch.BranchTypeRules) map[shared.ID]shared.ID {
	branchMap := make(map[shared.ID]shared.ID)

	// Skip if no branch repo or no branch info
	if p.branchRepo == nil || report.Metadata.Branch == nil || report.Metadata.Branch.Name == "" {
		return branchMap
	}

	branchInfo := report.Metadata.Branch

	if p.assetRepo == nil {
		return branchMap
	}
	// Load the report's assets in one tenant-scoped batch, then create a
	// branch for each repository among them.
	ids := make([]shared.ID, 0, len(assetMap))
	for _, assetID := range assetMap {
		ids = append(ids, assetID)
	}
	loaded, err := asset.LoadByIDs(ctx, p.assetRepo, tenantID, ids)
	if err != nil {
		p.logger.Warn("failed to load assets for branch resolution", "error", logger.SanitizeError(err))
		return branchMap
	}
	for _, assetID := range assetMap {
		a := loaded[assetID]
		if a == nil {
			p.logger.Debug("asset for branch resolution not found", "asset_id", assetID.String())
			continue
		}

		// Only create branches for repository-type assets
		if !a.Type().IsRepository() {
			p.logger.Debug("skipping branch creation for non-repository asset",
				"asset_id", assetID.String(),
				"asset_type", a.Type(),
			)
			continue
		}

		// Load per-asset branch type rules from asset properties
		assetRules := branch.ParseRulesFromProperties(a.Properties())

		branchID, err := p.getOrCreateBranch(ctx, assetID, branchInfo, assetRules, tenantRules)
		if err != nil {
			p.logger.Warn("failed to resolve branch for repository",
				"repository_id", assetID.String(),
				"branch_name", branchInfo.Name,
				"error", err,
			)
			continue
		}
		if branchID != nil {
			branchMap[assetID] = *branchID
		}
	}

	return branchMap
}

// getOrCreateBranch looks up a branch by name, or creates it if it doesn't exist.
// Uses a retry pattern to handle race conditions when multiple concurrent scans
// try to create the same branch simultaneously.
// assetRules and tenantRules provide the configurable branch type detection fallback chain.
func (p *FindingProcessor) getOrCreateBranch(ctx context.Context, repositoryID shared.ID, branchInfo *ctis.BranchInfo, assetRules, tenantRules branch.BranchTypeRules) (*shared.ID, error) {
	// Try to find existing branch by name
	existingBranch, err := p.branchRepo.GetByName(ctx, repositoryID, branchInfo.Name)
	if err == nil && existingBranch != nil {
		// An older pipeline that reports late does not bring its commit back.
		run, _ := ciRunOf(ctx)
		if branchInfo.CommitSHA != "" && branchInfo.CommitSHA != existingBranch.LastCommitSHA() && !run.older {
			existingBranch.UpdateLastCommit(branchInfo.CommitSHA, "", "", "", time.Now().UTC())
			if err := p.branchRepo.Update(ctx, existingBranch); err != nil {
				p.logger.Warn("failed to update branch",
					"branch_id", existingBranch.ID().String(),
					"error", err,
				)
			}
		}

		// Default-branch designation is applied atomically (single-default
		// invariant) and only when the repo has no default yet — see
		// maybeSetDefaultBranch.
		if branchInfo.IsDefaultBranch && !existingBranch.IsDefault() {
			p.maybeSetDefaultBranch(ctx, repositoryID, existingBranch.ID())
		}

		id := existingBranch.ID()
		return &id, nil
	}

	// Branch doesn't exist, create it
	// Use configurable branch type detection: per-asset > per-tenant > system defaults
	branchType := branch.DetectBranchType(branchInfo.Name, assetRules, tenantRules)
	newBranch, err := branch.NewBranch(repositoryID, branchInfo.Name, branchType)
	if err != nil {
		return nil, fmt.Errorf("failed to create branch entity: %w", err)
	}

	if branchInfo.CommitSHA != "" {
		newBranch.UpdateLastCommit(branchInfo.CommitSHA, "", "", "", time.Now().UTC())
	}

	// is_default is intentionally NOT set here; it is applied atomically after
	// creation via maybeSetDefaultBranch (single-default invariant + no
	// hijacking an existing default from an untrusted scan report).
	if err := p.branchRepo.Create(ctx, newBranch); err != nil {
		// Race condition: another goroutine may have created the branch
		// between our GetByName and Create calls. Retry the lookup.
		existingBranch, retryErr := p.branchRepo.GetByName(ctx, repositoryID, branchInfo.Name)
		if retryErr == nil && existingBranch != nil {
			p.logger.Debug("branch created by concurrent request, using existing",
				"repository_id", repositoryID.String(),
				"branch_name", branchInfo.Name,
				"branch_id", existingBranch.ID().String(),
			)
			id := existingBranch.ID()
			return &id, nil
		}
		return nil, fmt.Errorf("failed to create branch: %w", err)
	}

	if branchInfo.IsDefaultBranch {
		p.maybeSetDefaultBranch(ctx, repositoryID, newBranch.ID())
	}

	p.logger.Debug("created new branch record",
		"repository_id", repositoryID.String(),
		"branch_name", branchInfo.Name,
		"branch_id", newBranch.ID().String(),
	)

	id := newBranch.ID()
	return &id, nil
}

// maybeSetDefaultBranch designates branchID as the repository's default branch,
// but ONLY when the repo has no default yet. It uses the atomic SetDefaultBranch
// (which unsets any sibling default) to preserve the single-default invariant.
//
// It deliberately does NOT flip an existing default: the default-branch flag in
// a scan report is attacker-influenceable, and silently re-pointing the default
// would re-scope default-branch auto-resolve and could be abused to mass-resolve
// a repo's real findings. Changing the default is an explicit API operation.
func (p *FindingProcessor) maybeSetDefaultBranch(ctx context.Context, repositoryID, branchID shared.ID) {
	if _, err := p.branchRepo.SetDefaultBranchIfNone(ctx, repositoryID, branchID, branch.DefaultSourceInferred); err != nil {
		p.logger.Warn("failed to set default branch on ingest",
			"repository_id", repositoryID.String(),
			"branch_id", branchID.String(),
			"error", err,
		)
	}
}

// mapCTISDataFlowToDomain converts a CTIS data flow (sources,
// intermediates, sanitizers and sinks, each step with its index) to the
// domain's single list of steps, in step order: a sanitizer between two
// propagation steps stays where the producer put it.
//
// The trace is normalized again on receipt (ctis.NormalizeDataFlow, on a
// copy): a report from any producer, an older one included, gets the same
// bounds, repository-relative paths and masked credentials in snippets.
func mapCTISDataFlowToDomain(in *ctis.DataFlow) vulnerability.DataFlow {
	if in == nil {
		return vulnerability.DataFlow{}
	}
	cp := *in
	cp.Sources = append([]ctis.DataFlowLocation(nil), in.Sources...)
	cp.Intermediates = append([]ctis.DataFlowLocation(nil), in.Intermediates...)
	cp.Sanitizers = append([]ctis.DataFlowLocation(nil), in.Sanitizers...)
	cp.Sinks = append([]ctis.DataFlowLocation(nil), in.Sinks...)
	cp.CallPath = append([]string(nil), in.CallPath...)
	df := ctis.NormalizeDataFlow(&cp)
	if df == nil {
		return vulnerability.DataFlow{}
	}
	type located struct {
		loc ctis.DataFlowLocation
		typ string
	}
	all := make([]located, 0, len(df.Sources)+len(df.Intermediates)+len(df.Sanitizers)+len(df.Sinks))
	for _, l := range df.Sources {
		all = append(all, located{l, vulnerability.LocationTypeSource})
	}
	for _, l := range df.Intermediates {
		all = append(all, located{l, vulnerability.LocationTypeIntermediate})
	}
	for _, l := range df.Sanitizers {
		all = append(all, located{l, vulnerability.LocationTypeSanitizer})
	}
	for _, l := range df.Sinks {
		all = append(all, located{l, vulnerability.LocationTypeSink})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].loc.Index < all[j].loc.Index })

	steps := make([]vulnerability.DataFlowStep, 0, len(all))
	for i, a := range all {
		steps = append(steps, mapCTISDataFlowLocationToStep(a.loc, a.typ, i))
	}
	return vulnerability.DataFlow{
		Index:           0,
		Message:         df.Summary,
		Importance:      "essential",
		Steps:           steps,
		Tainted:         df.IsTainted,
		TaintType:       df.TaintType,
		Confidence:      df.Confidence,
		Interprocedural: df.IsInterprocedural,
		CrossFile:       df.IsCrossFile,
		CallPath:        df.CallPath,
	}
}

// mapCTISDataFlowLocationToStep converts a CTIS DataFlowLocation to a domain DataFlowStep.
func mapCTISDataFlowLocationToStep(loc ctis.DataFlowLocation, locationType string, stepIndex int) vulnerability.DataFlowStep {
	return vulnerability.DataFlowStep{
		Index:        stepIndex,
		LocationType: locationType,
		Location: &vulnerability.FindingLocation{
			Path:        loc.Path,
			StartLine:   loc.Line,
			EndLine:     loc.EndLine,
			StartColumn: loc.Column,
			EndColumn:   loc.EndColumn,
			Snippet:     loc.Content,
			// The lines around the step, read by the producer from the
			// scanned tree (ctis codesnippet); NormalizeDataFlow bounded
			// and masked them.
			ContextSnippet:   loc.ContextSnippet,
			ContextStartLine: loc.ContextStartLine,
		},
		Label:          loc.Label,
		Message:        loc.Notes,
		Importance:     "essential",
		FunctionName:   loc.Function,
		ClassName:      loc.ClassName,
		ModuleName:     loc.Module,
		Operation:      loc.Operation,
		CalledFunction: loc.CalledFunction,
		ParameterIndex: loc.ParameterIndex,
		TaintState:     loc.TaintState,
		Transformation: loc.Transformation,
	}
}

// quietClassifier classifies a batch and leaves the announcements of the new
// priorities to the caller
// (*finding.PriorityClassificationService.EnrichAndClassifyQuietly).
type quietClassifier interface {
	EnrichAndClassifyQuietly(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, assets map[shared.ID]*asset.Asset) (
		announce func(context.Context, func(*vulnerability.Finding) bool), err error)
}

// classifyAndDecide does what a new finding gets before it is written, so the
// batch INSERT carries it instead of one UPDATE per finding:
//
//  1. EPSS, KEV and the priority class (RFC-004);
//  2. the disposition of an approved suppression rule, judged on 1: a rule
//     closes a finding only when enough people approved it for a finding this
//     serious;
//  3. for the findings still open, the announcement of their priority and the
//     SLA deadline. A finding a rule closed has nothing to remediate and
//     tells nobody.
//
// Classification and deadlines are best effort: on failure the findings
// persist without the enriched fields, and a rule judges them as serious as a
// finding can be. It returns which rule closed which finding (by index).
func (p *FindingProcessor) classifyAndDecide(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, snap *PolicySnapshot) map[int]shared.ID {
	if len(findings) == 0 {
		return nil
	}
	c := p.enrichAndClassify(ctx, tenantID, findings)
	decisions := p.applySuppressions(ctx, tenantID, findings, snap, c.facts)
	if !c.done {
		return decisions
	}
	if c.announce != nil {
		c.announce(ctx, isUndecided)
	}
	if p.slaApplier != nil {
		if open := withoutDecided(findings); len(open) > 0 {
			if err := p.slaApplier.ApplyBatch(ctx, tenantID, open); err != nil {
				p.logger.Warn("sla deadline apply failed", "error", err)
			}
		}
	}
	return decisions
}

// classified is what classification found out about a batch.
type classified struct {
	assets map[shared.ID]*asset.Asset
	// done: the findings carry their priority class. incomplete: one that may
	// be too low (vulnerability.ErrPriorityIncomplete).
	done, incomplete bool
	announce         func(context.Context, func(*vulnerability.Finding) bool)
}

// facts are the approval-policy facts of a new finding; the most serious ones
// when they are not all known.
func (c classified) facts(f *vulnerability.Finding) approvalpolicy.Facts {
	a := c.assets[f.AssetID()]
	if !c.done || c.incomplete || a == nil {
		return approvalpolicy.UnknownFacts()
	}
	out := approvalpolicy.Facts{Severity: string(f.Severity()), KEV: f.IsInKEV(), EPSS: f.EPSSScore(),
		ExploitValidated: f.ValidationOutcome() == vulnerability.ValidationOutcomeReproducible, CrownJewel: a.IsCrownJewel(), InternetExposed: a.IsInternetFacing()}
	if pc := f.PriorityClass(); pc != nil {
		out.PriorityClass = string(*pc)
	}
	return out
}

// enrichAndClassify enriches findings in-memory with EPSS/KEV and classifies
// their priority.
func (p *FindingProcessor) enrichAndClassify(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) classified {
	var c classified
	if p.priorityClassifier == nil || len(findings) == 0 {
		return c
	}

	// The assets of the findings, for classification context, in one
	// tenant-scoped batch. A finding whose asset cannot be read gets unknown
	// facts (classified.facts).
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.AssetID())
	}
	assets, err := asset.LoadByIDs(ctx, p.assetRepo, tenantID, ids)
	if err != nil {
		p.logger.Warn("failed to load assets for priority classification", "error", logger.SanitizeError(err))
		assets = map[shared.ID]*asset.Asset{}
	}
	c.assets = assets

	if q, ok := p.priorityClassifier.(quietClassifier); ok {
		c.announce, err = q.EnrichAndClassifyQuietly(ctx, tenantID, findings, c.assets)
		c.incomplete = errors.Is(err, vulnerability.ErrPriorityIncomplete)
	} else {
		err = p.priorityClassifier.EnrichAndClassifyBatch(ctx, tenantID, findings, c.assets)
	}
	if err != nil {
		p.logger.Warn("priority classification failed", "error", err, "classified", c.incomplete)
	}
	c.done = err == nil || c.incomplete
	return c
}

// withoutDecided leaves out the findings that are born decided: an approved
// suppression rule set them to false positive or accepted before insert.
// They raise no created event (notifications, tickets), get no SLA deadline
// and are not promoted into the exposure store.
// withoutOutsideTargets leaves out the findings on assets the report
// recorded outside its command's targets (job_bound.go): what a scan saw
// beyond its job is kept, but it notifies nobody, opens no ticket and is
// routed to no group until a person looks at it.
func withoutOutsideTargets(findings []*vulnerability.Finding, output *Output) []*vulnerability.Finding {
	if output == nil || len(output.OutsideTargetAssetIDs) == 0 {
		return findings
	}
	out := make([]*vulnerability.Finding, 0, len(findings))
	for _, f := range findings {
		if output.OutsideTargetAssetIDs[f.AssetID()] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func withoutDecided(findings []*vulnerability.Finding) []*vulnerability.Finding {
	out := make([]*vulnerability.Finding, 0, len(findings))
	for _, f := range findings {
		if isUndecided(f) {
			out = append(out, f)
		}
	}
	return out
}

// isUndecided reports whether no suppression rule closed the new finding.
func isUndecided(f *vulnerability.Finding) bool {
	return f.Status() != vulnerability.FindingStatusFalsePositive && f.Status() != vulnerability.FindingStatusAccepted
}

// taintSourceSuspender suspends decisions whose taint source changed (the
// postgres data flow repository).
type taintSourceSuspender interface {
	ReviewOnTaintSourceChange(ctx context.Context, tenantID shared.ID, traces []vulnerability.FindingTrace) ([]shared.ID, error)
}

// persistDataFlows stores each trace on the tenant's finding with its
// fingerprint. The repository
// replaces a finding's stored flows in one transaction, only when the trace
// hash differs, within the per-finding caps (vulnerability.NormalizeDataFlows).
func (p *FindingProcessor) persistDataFlows(ctx context.Context, tenantID shared.ID, traces []vulnerability.FindingTrace) {
	if p.dataFlowRepo == nil || len(traces) == 0 {
		return
	}
	// A decision on a taint finding is flagged for review when its source
	// changed (checked against the stored trace before it is replaced); the
	// decision itself stands.
	if sus, ok := p.dataFlowRepo.(taintSourceSuspender); ok {
		if ids, err := sus.ReviewOnTaintSourceChange(ctx, tenantID, traces); err != nil {
			p.logger.Warn("taint source check failed", "error", err)
		} else if len(ids) > 0 {
			p.logger.Info("decisions flagged for review: taint source changed", "count", len(ids))
		}
	}
	n, err := p.dataFlowRepo.ReplaceDataFlows(ctx, tenantID, traces)
	if err != nil {
		p.logger.Warn("failed to store data flows", "error", err, "count", len(traces))
		return
	}
	if n > 0 {
		p.logger.Debug("stored data flows", "findings", n)
	}
}

// reportTrace is the trace a report has for one of its findings.
func reportTrace(report *ctis.Report, fingerprint string, f *ctis.Finding) (vulnerability.FindingTrace, bool) {
	return findingTrace(fingerprint, traceCommit(report, f), f.DataFlow)
}

// findingTrace is the stored form of a report finding's data flow; ok is
// false when it has none.
func findingTrace(fingerprint, commit string, df *ctis.DataFlow) (vulnerability.FindingTrace, bool) {
	if df == nil {
		return vulnerability.FindingTrace{}, false
	}
	return vulnerability.NewFindingTrace(fingerprint, commit, []vulnerability.DataFlow{mapCTISDataFlowToDomain(df)})
}

// traceCommit is the commit a finding's trace was reported for: the one of the
// report's branch, which is also where the finding was last seen, else the one of
// the finding's own location.
func traceCommit(report *ctis.Report, f *ctis.Finding) string {
	if report != nil && report.Metadata.Branch != nil && report.Metadata.Branch.CommitSHA != "" {
		return report.Metadata.Branch.CommitSHA
	}
	return commitSHA(f.Location)
}

// isValidFingerprint checks if a fingerprint is a valid hash-like string.
// Some tools (e.g., Semgrep) may return invalid values like "requires login"
// when pro features are unavailable. This function validates that the fingerprint
// looks like a hex hash (at least 16 chars, alphanumeric hex characters only).
func isValidFingerprint(fp string) bool {
	// Fingerprint should be at least 16 chars (e.g., short hash) and alphanumeric hex
	if len(fp) < 16 {
		return false
	}
	// Check if it looks like a hex hash (alphanumeric, no spaces)
	for _, c := range fp {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// linkFindingToComponent sets the finding's package version from the package
// URL of an SCA finding (the tenant's version, created tenant-private when the
// package is new).
func (p *FindingProcessor) linkFindingToComponent(ctx context.Context, f *vulnerability.Finding, ctisFinding *ctis.Finding) {
	if ctisFinding.Vulnerability == nil || ctisFinding.Vulnerability.PURL == "" {
		return
	}
	if id, versionKnown := p.packageVersion(ctx, f.TenantID(), ctisFinding.Vulnerability.PURL); !id.IsZero() {
		f.LinkPackage(id, versionKnown)
	}
}

// packageVersion is the tenant's version of a package URL, zero when it
// cannot be told; versionKnown is false when the URL names the package only.
func (p *FindingProcessor) packageVersion(ctx context.Context, tenantID shared.ID, packageURL string) (id shared.ID, versionKnown bool) {
	if p.compRepo == nil {
		return shared.ID{}, false
	}
	purl, err := software.ParsePURL(packageURL)
	if err != nil {
		p.logger.Debug("finding package URL does not parse", "error", err)
		return shared.ID{}, false
	}
	id, err = p.compRepo.EnsurePackageVersion(ctx, tenantID, purl)
	if err != nil {
		p.logger.Debug("finding package version not resolved", "purl", sanitizeIngestLogField(purl.String()), "error", sanitizeIngestLogField(err.Error()))
		return shared.ID{}, false
	}
	return id, purl.Version != ""
}

// normalizeEnumToken maps a producer-supplied enum label onto the stored
// vocabulary's spelling: trimmed, lower snake_case. SARIF uses camelCase
// ("notApplicable"), CTIS producers vary in case ("High"), and the database
// stores lower snake_case ("not_applicable", "high"). The caller still
// validates the result; this only fixes spelling.
func normalizeEnumToken(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 && s[i-1] >= 'a' && s[i-1] <= 'z' {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		if r == '-' || r == ' ' {
			r = '_'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// humanResolvedLookup finds which fingerprints belong to findings a person
// closed (resolved or verified by any method but scan_verified).
// Implemented by *postgres.FindingRepository.
type humanResolvedLookup interface {
	HumanResolvedFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error)
}

// withoutHumanResolved drops from fingerprints the guarded ones whose finding
// a person resolved: the report may not reopen them (RFC-040 §5.3). Findings
// the scanner itself auto-resolved still reopen when they are seen again.
// Fails closed: when the lookup is unavailable or fails, no guarded
// fingerprint is reopened.
func (p *FindingProcessor) withoutHumanResolved(ctx context.Context, tenantID shared.ID, fingerprints, guarded []string, output *Output) []string {
	if len(guarded) == 0 {
		return fingerprints
	}
	var human map[string]bool
	if lookup, ok := p.repo.(humanResolvedLookup); ok {
		h, err := lookup.HumanResolvedFingerprints(ctx, tenantID, guarded)
		if err != nil {
			p.logger.Warn("could not tell human-resolved findings apart; none of the guarded findings is reopened", "error", err)
		} else {
			human = h
		}
	}
	if human == nil {
		human = make(map[string]bool, len(guarded))
		for _, fp := range guarded {
			human[fp] = true
		}
	}
	kept := make([]string, 0, len(fingerprints))
	for _, fp := range fingerprints {
		if human[fp] {
			output.ReopensWithheld++
			continue
		}
		kept = append(kept, fp)
	}
	return kept
}

// genericNetworkPort returns "port/transport" when a finding is keyed by the
// generic fingerprint recipe (no CVE, package, secret, resource, contract or
// file location) and names a port; "" otherwise. Only those findings take the
// port into their key: every other recipe already decides what identifies it.
func genericNetworkPort(f *ctis.Finding, input fingerprint.Input) string {
	if f.Network == nil || f.Network.Port <= 0 {
		return ""
	}
	if fingerprint.DetectType(input) != fingerprint.TypeGeneric {
		return ""
	}
	proto := strings.ToLower(strings.TrimSpace(string(f.Network.Transport)))
	if proto == "" {
		proto = "tcp"
	}
	return strconv.Itoa(f.Network.Port) + "/" + proto
}

// legacyPortlessFingerprint returns the composite fingerprint a port-specific
// generic network finding had before the port joined its key, or "" when the
// finding's key did not change.
func legacyPortlessFingerprint(assetID shared.ID, f *ctis.Finding) string {
	if f.Network == nil || f.Network.Port <= 0 {
		return ""
	}
	// Only the generic recipe changed. A sensor-supplied fingerprint and the
	// network-VA (CVE) key were port-aware already; removing the port there
	// would point at a different, legitimate finding.
	if f.Fingerprint != "" && isValidFingerprint(f.Fingerprint) {
		return ""
	}
	if _, _, ok := networkVACVEKey(f); ok {
		return ""
	}
	portless := *f
	portless.Network = nil
	composite, _ := generateFindingFingerprint(assetID, &portless, nil)
	current, _ := generateFindingFingerprint(assetID, f, nil)
	if composite == current {
		return ""
	}
	return composite
}

// fingerprintAliasResolver is implemented by the postgres finding repository.
// Optional: a repository without it (tests, mocks) resolves nothing.
type fingerprintAliasResolver interface {
	ResolveFingerprintAliases(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]string, error)
}

// resolveFingerprintAliases maps the keys of items that are former keys of a
// finding of the tenant to that finding's current key. A failed lookup is
// logged and resolves nothing: the report is still ingested, and a former key
// at worst creates a finding the next merge folds back.
func resolveFingerprintAliasesOf[T any](ctx context.Context, p *FindingProcessor, tenantID shared.ID, items []T, key func(T) string) map[string]string {
	resolver, ok := p.repo.(fingerprintAliasResolver)
	if !ok || len(items) == 0 {
		return nil
	}
	keys := make([]string, 0, len(items))
	for _, it := range items {
		if k := key(it); k != "" {
			keys = append(keys, k)
		}
	}
	aliases, err := resolver.ResolveFingerprintAliases(ctx, tenantID, keys)
	if err != nil {
		p.logger.Warn("failed to resolve finding fingerprint aliases", "error", err)
		return nil
	}
	if len(aliases) > 0 {
		p.logger.Debug("resolved former finding keys", "count", len(aliases))
	}
	return aliases
}

// legacyKey pairs an old fingerprint with the one that replaces it.
type legacyKey struct {
	legacy, current, base string
}

// validFindingsLegacy returns, for each legacy fingerprint, the FIRST finding
// of the batch that maps to it: only one port may take over an old row.
func validFindingsLegacy[T any](items []T, keys func(T) (legacy, current, base string)) []legacyKey {
	seen := map[string]bool{}
	out := make([]legacyKey, 0, len(items))
	for _, it := range items {
		legacy, current, base := keys(it)
		if legacy == "" || seen[legacy] {
			continue
		}
		seen[legacy] = true
		out = append(out, legacyKey{legacy: legacy, current: current, base: base})
	}
	return out
}

// legacyFingerprintAdopter is implemented by the postgres finding repository.
// Optional: a repository without it (tests, mocks) skips the re-key.
type legacyFingerprintAdopter interface {
	AdoptLegacyFingerprint(ctx context.Context, tenantID shared.ID, legacy, current, base string) (bool, error)
}

func (p *FindingProcessor) adoptLegacyPortlessFingerprints(ctx context.Context, tenantID shared.ID, keys []legacyKey) {
	if len(keys) == 0 {
		return
	}
	adopter, ok := p.repo.(legacyFingerprintAdopter)
	if !ok {
		return
	}
	adopted := 0
	for _, k := range keys {
		moved, err := adopter.AdoptLegacyFingerprint(ctx, tenantID, k.legacy, k.current, k.base)
		if err != nil {
			p.logger.Warn("failed to re-key a port-less network finding", "error", err)
			continue
		}
		if moved {
			adopted++
		}
	}
	if adopted > 0 {
		p.logger.Info("re-keyed port-less network findings onto their port", "count", adopted)
	}
}

// afterCreate runs the post-insert steps for the findings this batch newly
// inserted: data flows, the ingest suppression audit link, remediation keys,
// the created callback (workflows, notifications), assignment rules and the
// secret-to-exposure bridge. created holds only inserted findings with their
// persisted ids; createdIndex maps the same set back to newFindings indexes
// for the index-keyed suppression decisions. A row that met an existing
// finding never gets here, so its side effects do not run twice and never run
// with an id that does not exist (RFC-043 B2).
func (p *FindingProcessor) afterCreate(
	ctx context.Context,
	tenantID shared.ID,
	output *Output,
	newFindings, created []*vulnerability.Finding,
	createdIndex map[int]struct{},
	suppressionDecisions map[int]shared.ID,
) {
	// Record which approved rule suppressed each newly-created finding
	// (finding_suppressions) so the ingest suppression is traceable and can be
	// un-suppressed if the rule is later removed. The disposition
	// (resolved+suppressed) was already applied pre-insert; this only records
	// the audit link. Best-effort.
	if len(suppressionDecisions) > 0 {
		decisions := make(map[int]shared.ID, len(suppressionDecisions))
		for idx, ruleID := range suppressionDecisions {
			if _, ok := createdIndex[idx]; ok {
				decisions[idx] = ruleID
			}
		}
		if n := p.recordSuppressions(ctx, newFindings, decisions, nil); n > 0 {
			output.FindingsSuppressed += n
			p.logger.Info("suppressed findings at ingest via approved rules", "count", n)
		}
		// The receipt records each as suppressed, with the rule and the
		// policy version that decided it.
		var version int64
		if output.policy != nil {
			version = output.policy.Version
		}
		for idx, ruleID := range decisions {
			rid := ruleID
			output.Decided = append(output.Decided, ingestreceipt.PolicyAction{FindingID: newFindings[idx].ID(),
				Action: ingestreceipt.ActionSuppressed, Policy: ingestreceipt.PolicySuppressionRule, PolicyID: &rid,
				PolicyVersion: version})
		}
	}

	// Derive remediation-group keys (RFC-015). Best-effort; grouping is a
	// convenience layer, never blocks ingest.
	if p.remediationKeyApplier != nil {
		if err := p.remediationKeyApplier.ApplyBatch(ctx, tenantID, created); err != nil {
			p.logger.Warn("failed to derive remediation keys", "error", err)
		}
	}

	// Enrichment (EPSS/KEV/priority/SLA) is applied before the insert, so the
	// created rows already carry those fields.

	// Trigger workflow events (notifications, ticket rules) for newly
	// created findings. A branch-only finding is not exposure yet: its
	// workflows run when a counting branch sees it (promoteBranchOnly).
	//
	// The findings of a throttled run are held first (held.go), and the
	// match screen held some at build (match_screen.go): a held finding
	// sends no created event until it is checked.
	applyRunHold(ctx, tenantID, created)
	noticeScreenHeld(ctx, tenantID, withoutDecided(created))
	if p.findingCreatedCallback != nil || p.sideEffects != nil {
		if counting := p.withoutReported(ctx, tenantID, p.withoutBranchOnly(ctx, tenantID, withoutHeld(withoutDecided(withoutOutsideTargets(created, output))))); len(counting) > 0 {
			switch {
			case p.sideEffects != nil:
				p.enqueueCreated(ctx, tenantID, counting)
			default:
				p.findingCreatedCallback(ctx, tenantID, counting)
			}
		}
	}

	// Route newly-created findings to groups via assignment rules
	// (post-insert: FGA records need persisted finding IDs). Best-effort.
	if p.assignmentApplier != nil {
		if assigned, err := p.assignmentApplier.ApplyBatch(ctx, tenantID, withoutOutsideTargets(created, output)); err != nil {
			p.logger.Warn("failed to auto-route findings to groups", "error", err, "count", len(created))
		} else if assigned > 0 {
			p.logger.Info("auto-routed findings to groups", "assignments", assigned)
		}
	}

	// Promote secret-scan findings into the exposure/credential store so
	// hardcoded secrets show up in the Credentials/Exposures view
	// (discovery_source=secret_scan). Best-effort.
	if open := withoutDecided(created); p.exposureBridge != nil && len(open) > 0 {
		if err := p.exposureBridge.ApplyBatch(ctx, tenantID, open); err != nil {
			p.logger.Warn("failed to bridge secret findings into exposure store", "error", err, "count", len(open))
		}
	}
}

// applyVEXStatements applies the organization's VEX statements to the
// package findings of the batch.
func (p *FindingProcessor) applyVEXStatements(ctx context.Context, tenantID shared.ID, fps []string) {
	if p.vexStatements == nil || len(fps) == 0 {
		return
	}
	if _, err := p.vexStatements.ApplyToFingerprints(ctx, tenantID, fps); err != nil {
		p.logger.Warn("applying vex statements failed", "tenant_id", tenantID.String(), "error", err)
	}
}

// addItem records a reported item that did not become a finding, with the
// policy (and its version) that decided it. Only an identity key, the tool,
// a title and the severity are kept: no evidence. Capped with the receipt.
func addItem(output *Output, report *ctis.Report, f *ctis.Finding, disp ingestreceipt.Disposition, reason, policy string,
	assetID *shared.ID) {
	if len(output.Items) >= ingestreceipt.MaxActionsPerReceipt {
		return
	}
	var version int64
	if output.policy != nil {
		version = output.policy.Version
	}
	output.Items = append(output.Items, receiptItem(report, f, disp, reason, policy, assetID, version))
}

// receiptItem is the receipt item of one reported finding that did not
// become a finding: an identity key, the tool, a title and the severity.
func receiptItem(report *ctis.Report, f *ctis.Finding, disp ingestreceipt.Disposition, reason, policy string,
	assetID *shared.ID, policyVersion int64) ingestreceipt.Item {
	tool := ""
	if report != nil && report.Tool != nil {
		tool = report.Tool.Name
	}
	path, line := "", 0
	if f.Location != nil {
		path, line = f.Location.Path, f.Location.StartLine
	}
	return ingestreceipt.Item{
		Key:         ingestreceipt.ItemKey(tool, f.RuleID, f.Title, f.AssetRef, "", path, strconv.Itoa(line)),
		Disposition: disp, ReasonCode: reason, AssetID: assetID, Tool: tool, Title: f.Title,
		Severity: string(f.Severity), Policy: policy, PolicyVersion: policyVersion,
	}
}

// duplicateTargetMarker is the repository's way to mark what duplicates were
// folded into as seen (optional: a repository without it has no such sightings).
type duplicateTargetMarker interface {
	MarkDuplicateTargetsSeen(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID, tool string) (int64, error)
}

// sightDuplicateTargets records the scan as the latest sighting of the
// findings that fingerprints (duplicates seen again) were folded into. Best
// effort: a failure only means the target is not touched by this scan.
func (p *FindingProcessor) sightDuplicateTargets(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID, tool string) {
	marker, ok := p.repo.(duplicateTargetMarker)
	if !ok {
		return
	}
	if _, err := marker.MarkDuplicateTargetsSeen(ctx, tenantID, fingerprints, scanID, tool); err != nil {
		p.logger.Warn("duplicate targets not marked seen", "error", err)
	}
}

// defaultBranchResolvedLookup finds which fingerprints belong to findings
// closed as fixed that count on the default branch (not branch-only).
type defaultBranchResolvedLookup interface {
	DefaultBranchResolvedFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error)
}

// branchSighting is one finding of a report with the branch it was sighted on.
type branchSighting struct {
	fingerprint string
	assetID     shared.ID
	branchID    *shared.ID
}

// offDefaultBranchFingerprints returns the fingerprints this report sighted on
// a branch that is not its repository's default branch. The default is the
// stored one (a report cannot re-point it, see maybeSetDefaultBranch); when
// it is not known (not found), a branch that could be the default counts as it:
// in doubt a finding that is seen again is open. A pull request, a fork and a
// tag are never the default branch. Any other lookup error treats the branch
// as off-default. A report without branch information is not a branch sighting.
func (p *FindingProcessor) offDefaultBranchFingerprints(ctx context.Context, report *ctis.Report, findings []branchSighting) map[string]bool {
	if p.branchRepo == nil || report.Metadata.Branch == nil {
		return nil
	}
	off := make(map[string]bool)
	isOff := make(map[shared.ID]bool)
	for _, fm := range findings {
		if fm.branchID == nil {
			continue
		}
		v, ok := isOff[fm.assetID]
		if !ok {
			def, err := p.branchRepo.GetDefaultBranch(ctx, fm.assetID)
			switch {
			case err == nil && def != nil:
				v = def.ID() != *fm.branchID
			case err == nil || errors.Is(err, shared.ErrNotFound):
				v = neverDefaultBranch(report.Metadata.Branch)
			default:
				// The lookup failed: do not trust the report's claim (it is
				// what a hostile upload would forge); treat the branch as
				// off-default, which only withholds reopens.
				p.logger.Warn("could not read the default branch; treating the sighted branch as off-default", "error", err)
				v = true
			}
			isOff[fm.assetID] = v
		}
		if v {
			off[fm.fingerprint] = true
		}
	}
	return off
}

// neverDefaultBranch reports whether results are recorded on something that
// cannot be a repository's default branch: a pull or merge request, a fork
// or a tag (cirun.Run.ReportBranch).
func neverDefaultBranch(b *ctis.BranchInfo) bool {
	return b.PullRequestNumber > 0 || branch.NeverDefault(b.Name)
}

// withoutDefaultBranchResolved drops from fingerprints the ones sighted only
// off the default branch (offDefault) whose finding is closed as fixed on the
// default branch. A finding that exists only on branches (branch-only) still
// reopens on its branch. A sighting on a protected branch (protected, a
// subset of offDefault) reopens a finding a scan closed as fixed: the
// release line still has it. When a lookup is unavailable or fails, every
// off-default fingerprint is withheld: a missed reopen is repaired by the next
// default-branch run, a wrongful one flips a person's decision.
func (p *FindingProcessor) withoutDefaultBranchResolved(ctx context.Context, tenantID shared.ID, fingerprints []string, offDefault, protected map[string]bool, output *Output) []string {
	if len(offDefault) == 0 {
		return fingerprints
	}
	candidates := make([]string, 0, len(offDefault))
	for _, fp := range fingerprints {
		if offDefault[fp] {
			candidates = append(candidates, fp)
		}
	}
	if len(candidates) == 0 {
		return fingerprints
	}
	var resolved map[string]bool
	if lookup, ok := p.repo.(defaultBranchResolvedLookup); ok {
		r, err := lookup.DefaultBranchResolvedFingerprints(ctx, tenantID, candidates)
		if err != nil {
			p.logger.Warn("could not tell default-branch findings apart; off-default sightings reopen none", "error", err)
		} else {
			resolved = r
		}
	}
	if resolved == nil {
		resolved = make(map[string]bool, len(candidates))
		for _, fp := range candidates {
			resolved[fp] = true
		}
	}
	var onProtected []string
	for _, fp := range candidates {
		if protected[fp] && resolved[fp] {
			onProtected = append(onProtected, fp)
		}
	}
	scanFixed := p.scanFixedAmong(ctx, tenantID, onProtected)
	kept := make([]string, 0, len(fingerprints))
	for _, fp := range fingerprints {
		if offDefault[fp] && resolved[fp] && (!protected[fp] || !scanFixed[fp]) {
			output.ReopensWithheld++
			continue
		}
		kept = append(kept, fp)
	}
	return kept
}
