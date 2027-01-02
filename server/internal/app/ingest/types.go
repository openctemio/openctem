// Package ingest provides unified ingestion of assets and findings from various formats.
package ingest

import (
	"context"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// =============================================================================
// Constants & Limits
// =============================================================================

const (
	// MaxAssetsPerReport is the maximum number of assets allowed in a single report.
	MaxAssetsPerReport = 100000

	// MaxFindingsPerReport is the maximum number of findings allowed in a single report.
	MaxFindingsPerReport = 100000

	// MaxPropertySize is the maximum size of a single property value in bytes.
	MaxPropertySize = 1024 * 1024 // 1MB

	// MaxPropertiesPerAsset is the maximum number of properties per asset.
	MaxPropertiesPerAsset = 100

	// MaxTagsPerAsset is the maximum number of tags per asset: the one limit
	// the domain, the API and the web share.
	MaxTagsPerAsset = asset.MaxTagsPerAsset

	// MaxErrorsToReturn limits the number of errors returned in the response.
	MaxErrorsToReturn = 100

	// BatchSize for database operations.
	BatchSize = 500

	// UnknownValue is used as a fallback when a required field is empty.
	UnknownValue = "unknown"
)

// =============================================================================
// Input/Output Types
// =============================================================================

// CoverageType indicates the scan coverage level.
type CoverageType string

const (
	// CoverageTypeFull indicates a full scan that covers the entire codebase.
	// Auto-resolve is only enabled for full scans.
	CoverageTypeFull CoverageType = "full"

	// CoverageTypeIncremental indicates an incremental/diff scan covering only changed files.
	// Auto-resolve is disabled for incremental scans to prevent false auto-resolution.
	CoverageTypeIncremental CoverageType = "incremental"

	// CoverageTypePartial indicates a partial scan (e.g., specific directories).
	// Auto-resolve is disabled for partial scans.
	CoverageTypePartial CoverageType = "partial"
)

// Input represents the unified input for ingestion.
// All formats (CTIS, SARIF, Recon, etc.) are converted to this via adapters.
type Input struct {
	Report *ctis.Report

	// ReportID is the receiver's own id of this delivery, from the
	// transport: the protocol v2 report id of the URL path, an import
	// receipt, a CI upload. It is the scan identity of the findings the
	// report writes. Empty means a new id for this ingest. It is never read
	// from the document: metadata.id is the producer's idempotency key
	// (docs/profiles/openctem.md of the CTIS module).
	ReportID string

	// CoverageType indicates the scan coverage level.
	// Auto-resolve is only enabled for full scans on default branch.
	// Default is empty, which disables auto-resolve for safety.
	CoverageType CoverageType

	// BranchInfo provides git branch context for branch-aware lifecycle.
	// Auto-resolve only applies when IsDefaultBranch=true and CoverageType=full.
	// If nil, branch info is read from Report.Metadata.Branch.
	BranchInfo *ctis.BranchInfo

	// Options are the protocol v2 ingest rules (RFC-026 §5). The zero value
	// is protocol v1 behavior.
	Options Options
}

// Options are the protocol v2 ingest rules (RFC-026 §5,
// docs/rfcs/RFC-026-sensor-results-ingest.md). Each is off in the zero value,
// so v1 ingest is unchanged.
type Options struct {
	// FindingsRefusedBeforeIngest counts the producer's findings a caller
	// refused before calling Ingest (protocol v2: a finding that names no
	// asset of its segment). They count as received, with the outcome
	// unresolved_ref, so the receipt reconciles with what the producer sent.
	FindingsRefusedBeforeIngest int
	// SentPlaces is, for each finding of the report, its index in the segment
	// as it was sent, when the caller refused some before; nil when it did
	// not. The receipt names a finding by it.
	SentPlaces []int
	// RefusedItems are findings the caller refused before ingest (protocol
	// v2: a finding that names no asset of its segment). They are booked on
	// the receipt's item log with the rest of the report.
	RefusedItems []ingestreceipt.Item
	// RequireAssetForFindings: no fallback asset. A report with findings but
	// no assets gets no asset made up from its metadata, and a finding is
	// attached only to the asset its asset_ref names, never to "the only
	// asset in the report" when that reference did not resolve.
	RequireAssetForFindings bool
	// NoCatalogWrites: the global vulnerability catalog is read, never
	// written. Findings link to catalog entries that exist; the sensor's CVE
	// text stays on the tenant's finding.
	NoCatalogWrites bool
	// DeferAutoResolve: no auto-resolve during ingest. A v2 report resolves
	// stale findings once, when it is committed (Service.CommitV2Report).
	DeferAutoResolve bool
	// DeferSensorStats: the sensor's totals are not updated per ingest. A v2
	// report counts once, as one scan, when it completes (it may arrive in
	// many segments).
	DeferSensorStats bool
	// AddPackagesOnly: the report's packages are added to the package lists
	// of its assets and refreshed; none is removed.
	AddPackagesOnly bool
	// RanAgain: the report failed once and runs again later
	// (run_again.go). Its sightings are dated by the report, what a newer
	// scan recorded stays, and no package is removed.
	RanAgain bool
	// Binding is the authority behind the report (RFC-040 §5.3). The zero
	// value is an unsolicited sensor report: it never changes an existing
	// asset and never reopens a finding a person resolved.
	Binding Binding
	// Admitted: the accept side already ran the unsolicited-results gate
	// (quarantine or warn) for this report, so Ingest does not run it again.
	Admitted bool
	// Route names the ingest route for a quarantined report (ctis, sarif,
	// recon, scan, chunk).
	Route string
	// Actor, when set, limits an ingest a person started (an upload) to the
	// assets that person may change: an existing asset outside it is not
	// touched at all (not even marked seen), a host the report names that
	// is not an existing in-scope asset is not created, and the findings of
	// both are skipped. Both cases count as AssetsSkippedOutOfScope, so the
	// response does not tell a hidden asset from a missing one. Nil means
	// unrestricted.
	Actor ActorScope
	// SourceKind and SourceName say what a server-side ingest is (an
	// import, an integration) for attribute reconciliation (RFC-069). Only
	// a trusted binding may set them; every sensor and CI report is a scan.
	SourceKind asset.SourceKind
	SourceName string
	// SourceRun is the import, sync run or feed sequence of a server-side
	// ingest (trusted binding only; informational).
	SourceRun string
	// Receipt is the receipt this ingest counts toward (an upload sets its
	// own). Nil derives it from the binding: the command's scan run or the
	// command, the CI run, the connector run, or the sensor's report.
	Receipt *ingestreceipt.Source
	// ReleasedFromQuarantine: the report was held in the results quarantine
	// and is applied now (by the platform or a person). The ingest keeps its
	// trusted binding; only the receipt differs: it names the original
	// sensor as sender, not a connector, and carries the release marker.
	ReleasedFromQuarantine bool
	// SenderName is the display name of the sender sensor for the receipt
	// (the applying path has only the stored item, not a live session).
	SenderName string
	// NoExposureProjection: the report lists targets someone published, not
	// what was observed (program targets, RFC-065 §16.8), so its service
	// assets open no exposure.
	NoExposureProjection bool
	// ServerBuilt: the platform built this document itself from its own
	// data (a certificate promotion), so the properties it set are its own
	// and are kept. Every other report, a person's upload and a connector's
	// conversion included, loses the property keys the receiver interprets
	// (adoptCTIS2Members). Honored only for a server-side ingest: no
	// sensor, no CI run, no uploader.
	ServerBuilt bool
	// BountyReports files the report's findings that carry a bug-bounty
	// report object (extensions["io.openctem"].bounty_report) as bug_bounty
	// findings with that object. Set only for a person's upload of a
	// bounty_report file; a sensor or connector report never sets it, so a
	// producer cannot plant a person-owned finding.
	BountyReports BountyReportMode
}

// BountyReportMode is how an upload's bug-bounty report objects are kept.
type BountyReportMode int

const (
	// BountyReportsOff: the extension is source data only (the default).
	BountyReportsOff BountyReportMode = iota
	// BountyReportsCore: bug_bounty with the report object, without reward
	// and disclosure (the uploader lacks findings:triage).
	BountyReportsCore
	// BountyReportsFull: the whole report object, reward and disclosure
	// included (the uploader holds findings:triage).
	BountyReportsFull
)

// bountyModeKey carries the ingest's BountyReportMode.
type bountyModeKey struct{}

func withBountyMode(ctx context.Context, m BountyReportMode) context.Context {
	if m == BountyReportsOff {
		return ctx
	}
	return context.WithValue(ctx, bountyModeKey{}, m)
}

func bountyModeOf(ctx context.Context) BountyReportMode {
	m, _ := ctx.Value(bountyModeKey{}).(BountyReportMode)
	return m
}

// ActorScope is the data scope of the person behind an upload.
type ActorScope interface {
	// AssetsInScope returns the subset of assetIDs the actor may change.
	AssetsInScope(ctx context.Context, assetIDs []shared.ID) ([]shared.ID, error)
}

// GetBranchInfo returns branch info from Input or Report metadata.
// Input.BranchInfo takes precedence over Report.Metadata.Branch.
func (i Input) GetBranchInfo() *ctis.BranchInfo {
	if i.BranchInfo != nil {
		return i.BranchInfo
	}
	if i.Report != nil && i.Report.Metadata.Branch != nil {
		return i.Report.Metadata.Branch
	}
	return nil
}

// IsDefaultBranchScan returns true if this is a scan on the default branch.
func (i Input) IsDefaultBranchScan() bool {
	branch := i.GetBranchInfo()
	return branch != nil && branch.IsDefaultBranch
}

// ShouldAutoResolve returns true if auto-resolve should be enabled for this scan.
// Conditions: CoverageType=full AND scanning default branch.
func (i Input) ShouldAutoResolve() bool {
	coverageType := i.CoverageType
	if coverageType == "" && i.Report != nil && i.Report.Metadata.CoverageType != "" {
		coverageType = CoverageType(i.Report.Metadata.CoverageType)
	}
	return coverageType == CoverageTypeFull && i.IsDefaultBranchScan()
}

// IsFullCoverage reports whether this is a full scan (covers the whole codebase),
// regardless of which branch it ran on. Used to gate per-branch occurrence
// auto-resolve: only a full scan can conclude that a no-longer-reported finding
// is actually gone from that branch (an incremental/partial scan cannot).
func (i Input) IsFullCoverage() bool {
	coverageType := i.CoverageType
	if coverageType == "" && i.Report != nil && i.Report.Metadata.CoverageType != "" {
		coverageType = CoverageType(i.Report.Metadata.CoverageType)
	}
	return coverageType == CoverageTypeFull
}

// DroppedItems reports whether the ingest left out, held or failed any item
// of the report: such a report proves nothing about what it did not report.
func (o *Output) DroppedItems() bool {
	return o.FindingsSkipped > 0 || o.FindingsHeld > 0 || o.FindingsLost > 0 || o.FindingsOverCap > 0 ||
		o.AssetsOverCap > 0 || o.AssetsOverLimit > 0 || o.DerivedOverLimit > 0 || len(o.Errors) > 0 || o.ReceiptFailed || o.BranchOccurrencesFailed
}

// KeptPackages are the packages of a CI upload that stay on its run because
// the run may not write the repository's package list.
type KeptPackages struct {
	// Total counts them; PURLs lists them without duplicates, capped.
	Total int
	PURLs []string
	// Note says why, in plain words.
	Note string
}

// Output represents the result of ingestion.
type Output struct {
	ReportID string `json:"report_id"`
	// KeptPackages is set by the CI upload path (cirun), never by Ingest.
	KeptPackages KeptPackages `json:"-"`
	// PackagesNotRecorded counts the packages of a sensor's report left out
	// of a repository's package list; PackagesNote says how the list was
	// treated when the report is not a scan of the known default branch, or
	// is older than what is already known.
	PackagesNotRecorded int    `json:"packages_not_recorded,omitempty"`
	PackagesNote        string `json:"packages_note,omitempty"`
	// ReceiptID is the receipt the ingest was recorded on ("" when the
	// receipt could not be written; the ingest itself stands).
	ReceiptID string `json:"receipt_id,omitempty"`
	// ReceiptFailed is set when receipts are on and this ingest could not
	// be recorded on its receipt. The receipt's action rows decide what a
	// covered run did not report, so a command-bound segment fails (and is
	// retried) rather than leave its findings off the receipt.
	ReceiptFailed bool `json:"-"`
	// BranchOccurrencesFailed is set when this ingest could not record the
	// branch occurrences of its findings. The occurrence sweep of the scanned
	// branch is then skipped: it would mark the findings this scan did see as
	// no longer on the branch.
	BranchOccurrencesFailed bool `json:"-"`
	// SourceRetired is set when the report came from a source the
	// organization stopped using: nothing of it was applied, and its
	// receipt counts its findings as source_retired.
	SourceRetired bool `json:"source_retired,omitempty"`
	AssetsCreated int  `json:"assets_created"`
	AssetsUpdated int  `json:"assets_updated"`
	// AddressesOnName counts the (name, address) pairs of DNS answers whose
	// address lies inside a provider's published shared range: recorded on
	// the name's address history, not as address assets (research/531 D1).
	AddressesOnName int `json:"addresses_recorded_on_name,omitempty"`
	// providerAnswers are those pairs while the name's set write is
	// pending (Service.settleProviderAnswers).
	providerAnswers []providerAnswer
	// AssetsSkippedExcluded counts new assets not added because they match
	// an active scope exclusion (RFC-042 F16).
	AssetsSkippedExcluded int `json:"assets_skipped_excluded,omitempty"`
	// AssetsSkippedOutOfScope counts report assets an upload's actor may not
	// change (Options.Actor): existing assets outside their data scope and
	// hosts that would have been new. Their findings are skipped.
	AssetsSkippedOutOfScope int `json:"assets_skipped_out_of_scope,omitempty"`
	// AssetsOutsideChunk counts report assets recorded although they name
	// only addresses outside the addresses and ranges their command was
	// given (RFC-088 output binding; research 436: recorded, never dropped).
	AssetsOutsideChunk int `json:"assets_outside_chunk,omitempty"`
	// AssetsOutsideJob counts report assets recorded although they lie
	// outside the targets of the hostname-scoped command the report is bound
	// to (job_bound.go); FindingsOutsideJob counts the findings stored on
	// assets of either rule. OutsideJobAssetRefs are the report refs of
	// both: their findings run no new-finding automations.
	AssetsOutsideJob    int             `json:"assets_outside_job,omitempty"`
	FindingsOutsideJob  int             `json:"findings_outside_job,omitempty"`
	OutsideJobAssetRefs map[string]bool `json:"-"`
	// AssetsOverCap counts report assets outside the targets refused because
	// the report already recorded maxOutsideTargetAssets of them;
	// FindingsOverCap the findings refused with them. OverCapAssetRefs are
	// their report refs.
	AssetsOverCap    int             `json:"assets_over_cap,omitempty"`
	FindingsOverCap  int             `json:"findings_over_cap,omitempty"`
	OverCapAssetRefs map[string]bool `json:"-"`
	// AssetsOverLimit counts the report's new assets the organization's asset
	// limit refused (asset_limit.go), OverLimitAssetRefs are their report
	// refs; their findings are refused with them. DerivedOverLimit counts the
	// parent domains and resolved addresses it refused, which no producer sent.
	AssetsOverLimit    int             `json:"assets_over_limit,omitempty"`
	DerivedOverLimit   int             `json:"derived_over_limit,omitempty"`
	OverLimitAssetRefs map[string]bool `json:"-"`
	// OutsideTargetAssetIDs are the persisted assets of OutsideJobAssetRefs.
	OutsideTargetAssetIDs map[shared.ID]bool `json:"-"`
	// practiceFacts are the practice facts of the assets this ingest
	// persisted, by id (practice_facts.go). The finding insert derives the
	// practice from them instead of reading the assets again.
	practiceFacts map[shared.ID]vulnerability.PracticeAssetFacts
	// ContractMismatchTypes are the types a verified first-party tool
	// reported without declaring them (ingested and flagged);
	// ContractMismatchRefs are the report refs of those assets
	// (contract_mismatch.go).
	ContractMismatchTypes []string        `json:"contract_mismatch_types,omitempty"`
	ContractMismatchRefs  map[string]bool `json:"-"`
	FindingsCreated       int             `json:"findings_created"`
	FindingsUpdated       int             `json:"findings_updated"`
	FindingsSkipped       int             `json:"findings_skipped"`
	// InfoObservations counts the template scanner info matches filed as
	// exposures instead of findings (info_matches.go).
	InfoObservations int `json:"info_observations,omitempty"`
	// InfoFacts counts the info matches of InfoObservations the template
	// facts mapping stored as asset facts or discarded, not as exposures
	// (docs/architecture/template-facts.md).
	InfoFacts int `json:"info_facts,omitempty"`
	// InfoUnmapped counts the info matches the mapping does not name, filed
	// as generic exposures so the templates get reviewed.
	InfoUnmapped int `json:"info_unmapped,omitempty"`
	// FindingsHeld counts findings held for review in the results quarantine
	// (output_binding.go), not applied.
	FindingsHeld int `json:"findings_held,omitempty"`
	// FindingsLost counts findings of out-of-contract assets the full
	// quarantine could not keep: neither applied nor held.
	FindingsLost         int `json:"findings_lost,omitempty"`
	FindingsAutoResolved int `json:"findings_auto_resolved,omitempty"`
	FindingsAutoReopened int `json:"findings_auto_reopened,omitempty"`
	// FindingsSourceResolved counts open findings resolved because their
	// source reported them mitigated (Tenable.sc, RFC-047); in dry_run mode
	// FindingsSourceWouldResolve counts them instead.
	FindingsSourceResolved     int `json:"findings_source_resolved,omitempty"`
	FindingsSourceWouldResolve int `json:"findings_source_would_resolve,omitempty"`
	// FindingsSourceProposed counts the ones the organization's closing
	// mode sent to a person (Ready to close) instead of closing.
	FindingsSourceProposed int `json:"findings_source_proposed,omitempty"`
	// FindingsSourceMitigated counts the report's findings its source said
	// are mitigated; they are never created or updated as sightings.
	FindingsSourceMitigated int `json:"findings_source_mitigated,omitempty"`
	// FindingsSourceRotationSkipped counts the mitigated rows that came from
	// a repository the connector's license rotation empties: never resolved.
	FindingsSourceRotationSkipped int `json:"findings_source_rotation_skipped,omitempty"`
	// SourceResolveIDs are the findings source-asserted resolve closed (or,
	// in dry_run, would close); SourceResolveMode is the mode it ran in.
	SourceResolveIDs  []shared.ID       `json:"-"`
	SourceResolveMode SourceResolveMode `json:"-"`
	// FindingsVEXNotAffected counts the report's findings with a VEX
	// not_affected statement; FindingsVEXRequested counts the open findings it
	// requested a false positive for (enforce: a pending four-eyes request),
	// FindingsVEXWouldClose those it would request (dry_run). VEXIDs and VEXMode feed the audit record.
	FindingsVEXNotAffected int         `json:"findings_vex_not_affected,omitempty"`
	FindingsVEXRequested   int         `json:"findings_vex_requested,omitempty"`
	FindingsVEXWouldClose  int         `json:"findings_vex_would_close,omitempty"`
	VEXIDs                 []shared.ID `json:"-"`
	// sourceResolveAudited and vexAudited: the closing queued its entry in its
	// own transaction.
	sourceResolveAudited, vexAudited bool
	VEXMode                          VEXMode `json:"-"`
	FindingsSuppressed               int     `json:"findings_suppressed,omitempty"`
	ComponentsCreated                int     `json:"components_created,omitempty"`
	ComponentsUpdated                int     `json:"components_updated,omitempty"`
	DependenciesLinked               int     `json:"dependencies_linked,omitempty"`
	LicensesDiscovered               int     `json:"licenses_discovered,omitempty"`
	LicensesLinked                   int     `json:"licenses_linked,omitempty"`
	CVEsCreated                      int     `json:"cves_created,omitempty"`
	CVEsUpdated                      int     `json:"cves_updated,omitempty"`
	// EndpointsCreated and EndpointsUpdated count web endpoints written to
	// the sub-inventory; EndpointsRefused those dropped (unparseable, an
	// origin the report may not write to); EndpointsStatic static files
	// counted and not stored; EndpointsOverCap new endpoints or parameters
	// beyond the per-origin caps; EndpointsNoEvidence the path discovery
	// endpoints refused for missing response evidence (also counted in
	// EndpointsRefused).
	EndpointsCreated    int `json:"endpoints_created,omitempty"`
	EndpointsUpdated    int `json:"endpoints_updated,omitempty"`
	EndpointsRefused    int `json:"endpoints_refused,omitempty"`
	EndpointsNoEvidence int `json:"endpoints_no_evidence,omitempty"`
	EndpointsStatic     int `json:"endpoints_static,omitempty"`
	EndpointsOverCap    int `json:"endpoints_over_cap,omitempty"`
	// EndpointsFromFindings: endpoints taken from findings' URLs, planned
	// for recording (counted again in EndpointsCreated when new).
	EndpointsFromFindings int      `json:"endpoints_from_findings,omitempty"`
	Errors                []string `json:"errors,omitempty"`
	Warnings              []string `json:"warnings,omitempty"`

	// Binding is the authority the report was applied under: command,
	// unsolicited or trusted (RFC-040 §5.3).
	Binding string `json:"binding,omitempty"`
	// AssetsLimited counts existing assets the report matched but was not
	// allowed to change (no command covering them): they were only marked
	// seen, and only while active.
	AssetsLimited int `json:"assets_limited,omitempty"`
	// ReopensWithheld counts re-detected findings a person had resolved that
	// were left resolved because no command covering their asset stood
	// behind the report.
	ReopensWithheld int `json:"reopens_withheld,omitempty"`
	// UnsolicitedWarned: an unsolicited report from a sensor whose role may
	// not push results on its own, applied because the tenant's mode is
	// "warn"; in "quarantine" mode it would have been held for review.
	UnsolicitedWarned bool `json:"unsolicited_warned,omitempty"`

	// FailedFindings contains detailed info about findings that failed to save.
	// This is used for audit logging and debugging purposes.
	FailedFindings []FailedFinding `json:"-"` // Not exposed in API response
	// findingAt is, for each finding still in the report, its index in the
	// report as it was sent; nil while none has left it (finding_index.go).
	findingAt []int

	// AssetMap maps each CTIS asset id of the report to the persisted asset
	// it was merged into. Not exposed; v2 derives per-item outcomes from it.
	AssetMap map[string]shared.ID `json:"-"`

	// CreatedIDs and ReopenedIDs are the findings this report created and
	// reopened (for the receipt's action log).
	CreatedIDs  []shared.ID `json:"-"`
	ReopenedIDs []shared.ID `json:"-"`

	// SightedFingerprints are the stored fingerprints of the findings this
	// report sighted (after alias resolution). Not exposed; the CI gate
	// records them for its run (RFC-051).
	SightedFingerprints []string `json:"-"`
	// CompliancePassed are the compliance results the report says passed,
	// on an existing finding of the same check (observation.go): not a
	// sighting of it. A finding import resolves the open one with them.
	CompliancePassed []CompliancePass `json:"-"`
	// fileObserved: the findings carry when the file saw them
	// (last_seen_at), and that time, not the ingest's, is their sighting
	// time (an upload; observation.go).
	fileObserved bool
	// retryErr is the first transient store error of this ingest (a lost
	// connection, a lock or statement timeout, a write conflict): the
	// report is not finished, so Ingest returns ErrRetryLater instead of
	// recording what that error kept out as rejected.
	retryErr error
	// FingerprintsByIndex maps the index of a finding in the report as it was
	// sent (finding_index.go) to the stored fingerprints it became (one, or
	// one per CVE of a split network finding). A CI job uses it to learn which
	// of its own results carry a decision; findings that were skipped have no
	// entry.
	FingerprintsByIndex map[int][]string `json:"-"`

	// ExcludedAssetRefs are the CTIS asset ids of the report that were not
	// added because they match a scope exclusion. Their findings are skipped,
	// never attached to another asset of the report.
	ExcludedAssetRefs map[string]bool `json:"-"`

	// OutOfScopeAssetRefs are the CTIS asset ids of the report skipped
	// because the upload's actor may not change them (Options.Actor). Their
	// findings are skipped, never attached to another asset of the report.
	OutOfScopeAssetRefs map[string]bool `json:"-"`

	// HeldAssetRefs are the CTIS asset ids, and HeldFindings the indices of
	// the input findings, that the output-type binding took out of the
	// report (output_binding.go). HoldLost says the quarantine could not
	// keep them: they were neither applied nor held.
	HeldAssetRefs map[string]bool `json:"-"`
	HeldFindings  map[int]bool    `json:"-"`
	HoldLost      bool            `json:"-"`

	// Decided are the new findings a policy decided (suppressed, held),
	// and Items the reported items that did not become findings, with the
	// policy and version that decided them: the receipt records both.
	Decided []ingestreceipt.PolicyAction `json:"-"`
	Items   []ingestreceipt.Item         `json:"-"`
	// FindingsReceived is what the producer sent (before any filter, with
	// Options.FindingsRefusedBeforeIngest); Outcomes counts where the
	// findings went beyond the action counts (ingestreceipt.Outcome*).
	FindingsReceived int            `json:"-"`
	Outcomes         map[string]int `json:"-"`

	// policy is the snapshot this ingest applies.
	policy *PolicySnapshot
}

// FailedFinding contains details about a finding that failed during ingestion.
// This provides debugging context for audit logs.
type FailedFinding struct {
	Index       int    `json:"index"`       // Index in the original report
	Fingerprint string `json:"fingerprint"` // Finding fingerprint
	RuleID      string `json:"rule_id"`     // Rule/check ID
	FilePath    string `json:"file_path"`   // File path if available
	Line        int    `json:"line"`        // Line number if available
	Error       string `json:"error"`       // Error message
}

// CheckFingerprintsInput is the input for fingerprint checking.
type CheckFingerprintsInput struct {
	Fingerprints []string `json:"fingerprints"`
}

// CheckFingerprintsOutput is the result of fingerprint checking.
type CheckFingerprintsOutput struct {
	Existing []string `json:"existing"`
	Missing  []string `json:"missing"`
}

// BaselineDiffInput asks which of the given fingerprints are NEW relative to a PR's
// base/target branch — i.e. not already present (open) on that branch.
type BaselineDiffInput struct {
	// Repository is the repository asset name (e.g. "owner/repo").
	Repository string `json:"repository"`
	// BaseBranch is the PR/MR target branch (e.g. "main").
	BaseBranch string `json:"base_branch"`
	// Fingerprints are the findings from the current (source-branch) scan.
	Fingerprints []string `json:"fingerprints"`
}

// BaselineDiffOutput reports which fingerprints are new vs the base branch.
type BaselineDiffOutput struct {
	// New are fingerprints NOT already open on the base branch (introduced by the PR).
	New []string `json:"new_fingerprints"`
	// PreExisting are fingerprints already open on the base branch (tech debt).
	PreExisting []string `json:"pre_existing_fingerprints"`
	// BaseBranchKnown is false when the base branch has no scan history yet
	// (then everything is treated as new).
	BaseBranchKnown bool `json:"base_branch_scanned"`
}

// reportIDKey carries the receiver's report id of the ingest in progress.
type reportIDKey struct{}

// withReportID returns ctx carrying the receiver's report id of an ingest.
func withReportID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, reportIDKey{}, id)
}

// reportIDOf is the receiver's report id of the ingest ctx belongs to, or ""
// outside an ingest.
func reportIDOf(ctx context.Context) string {
	id, _ := ctx.Value(reportIDKey{}).(string)
	return id
}

// addOutcome counts n received findings under an outcome code.
func (o *Output) addOutcome(code string, n int) {
	if o == nil || n <= 0 {
		return
	}
	if o.Outcomes == nil {
		o.Outcomes = map[string]int{}
	}
	o.Outcomes[code] += n
}
