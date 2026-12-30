package ingest

// Ingest semantics of sensor protocol v2 results (RFC-026 §5,
// docs/rfcs/RFC-026-sensor-results-ingest.md).
//
// A v2 segment runs through the same ingest path as v1 (Service.Ingest) with the
// v2 Options on: no fallback asset, no writes to the global vulnerability
// catalog, no auto-resolve. Findings whose asset cannot be resolved inside
// their own segment are rejected per item before the scan runs, and every
// finding and asset ends up either accepted or rejected with a pointer and a
// fixed reason. Auto-resolve runs once, at commit, over the union of the
// assets the report's segments touched, behind the blinding guard.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// V2Options are the ingest rules every v2 segment runs with.
func V2Options() Options {
	return Options{RequireAssetForFindings: true, NoCatalogWrites: true, DeferAutoResolve: true, DeferSensorStats: true}
}

// Provenance is what the server stamps on a v2 segment (RFC-026 §5.1). None
// of it is read from the CTIS body.
type Provenance struct {
	TenantID   shared.ID
	SensorID   shared.ID
	SensorType string
	// SharedSensor: the report came from a shared sensor (scope instance)
	// for a shared job it held; TenantID is the command's tenant.
	SharedSensor  bool
	CommandID     *shared.ID
	ScanZoneID    *shared.ID
	ReportRef     shared.ID
	ReportID      string
	SegmentSeq    int
	ContentDigest string
	MediaType     string
	// Late is the binding of a late report (BindingLate, late_apply.go):
	// the targets and tool of the run that lost its lease. nil otherwise.
	Late *Binding
	// RanAgain: the report failed once and runs again; the server received it
	// at ReceivedAt (run_again.go).
	RanAgain   bool
	ReceivedAt time.Time
}

// V2Header is the part every segment of a report repeats: the tool and the
// report metadata. Its canonical JSON is stored on the report and its digest
// is how segments are checked to belong together.
type V2Header struct {
	Tool     *ctis.Tool          `json:"tool"`
	Metadata ctis.ReportMetadata `json:"metadata"`
}

// MaxV2HeaderBytes caps the header of a report (its tool and metadata,
// without the items), which is stored with the report.
const MaxV2HeaderBytes = 64 << 10

// V2HeaderOf returns the canonical header JSON of a segment and its digest.
// The report id is not part of it: metadata.id is either empty or the report
// id, and both spellings describe the same report.
//
// The header is stored with the report and kept as long as the report, so
// it is capped (MaxV2HeaderBytes): over it the segment is report-too-large.
func V2HeaderOf(r *ctis.Report) (canonical []byte, digest string, err error) {
	md := r.Metadata
	md.ID = ""
	canonical, err = json.Marshal(V2Header{Tool: r.Tool, Metadata: md})
	if err != nil {
		return nil, "", fmt.Errorf("encode v2 header: %w", err)
	}
	if len(canonical) > MaxV2HeaderBytes {
		return nil, "", &V2ReportError{Problem: protov2.ProblemReportTooLarge, Errors: []protov2.ItemError{
			item("/metadata", protov2.CodeTooMany, protov2.DetailTooMany)}}
	}
	sum := sha256.Sum256(canonical)
	return canonical, protov2.FormatSHA256(sum[:]), nil
}

// SegmentResult is what ingesting one v2 segment produced.
type SegmentResult struct {
	Outcome ingestreport.SegmentOutcome
	// Touched are the persisted assets the segment upserted: the scope of
	// the report's commit-time auto-resolve.
	Touched []shared.ID
}

// IngestV2Segment ingests one validated v2 segment under the server-stamped
// provenance. Item problems are returned in the outcome, never as an error;
// an error means the segment could not be processed and is retried.
func (s *Service) IngestV2Segment(ctx context.Context, prov Provenance, report *ctis.Report) (*SegmentResult, error) {
	if report == nil {
		return nil, shared.NewDomainError("INVALID_INPUT", "report is required", nil)
	}

	kept, keptIdx, assetIdx, itemErrs := resolveV2Assets(report)
	filtered := *report
	filtered.Findings = kept

	agt := &sensor.Sensor{ID: prov.SensorID, TenantID: &prov.TenantID, Type: sensor.SensorType(prov.SensorType), Status: sensor.SensorStatusActive}
	if prov.SharedSensor {
		// Written into the command's tenant (prov.TenantID) for this one
		// report; the sensor stays a shared one, so nothing records it as
		// the tenant's (evidence says sensor:platform) and it is never a
		// trusted collector.
		agt.Scope = sensor.ScopeInstance
	}
	opts := V2Options()
	// The job processor ran the unsolicited gate for a report without a
	// command (V2JobProcessor.processSegment); a bound one changes only what
	// its command covers.
	opts.Binding = s.bindingFromCommandID(ctx, prov.TenantID, prov.CommandID)
	if prov.Late != nil && prov.CommandID == nil {
		opts.Binding = *prov.Late
	}
	opts.Admitted = true
	if prov.RanAgain {
		opts.RanAgain = true
		asOldReport(&filtered, prov.ReceivedAt)
	}
	// A finding that names no asset of its segment was refused above; it
	// still counts as received on the receipt (outcome unresolved_ref).
	opts.FindingsRefusedBeforeIngest = len(report.Findings) - len(kept)
	// is still booked on the run's receipt item log.
	opts.RefusedItems = refusedV2Items(report, keptIdx)
	opts.SentPlaces = keptIdx
	// The report id of the URL path is the scan identity of every finding
	// of every segment, which is what lets the commit tell seen from stale.
	// metadata.id stays the producer's idempotency key.
	out, err := s.Ingest(ctx, agt, Input{Report: &filtered, ReportID: prov.ReportID, Options: opts})
	if err != nil {
		return nil, err
	}
	// The findings of a command's run must all be on the run's receipt: its
	// action rows decide which open findings the run did not report. A
	// segment whose receipt write failed is retried (re-ingesting it is
	// idempotent) instead of leaving its findings looking unreported.
	if out.ReceiptFailed && opts.Binding.Kind == BindingCommand {
		return nil, fmt.Errorf("segment of report %s: receipt not recorded", prov.ReportID)
	}

	res := &SegmentResult{}
	o := &res.Outcome
	o.RejectedFindings = len(report.Findings) - len(kept)
	o.Errors = itemErrs

	why := notStoredReasonsOf(out)
	res.Touched = assetOutcomes(o, filtered.Assets, assetIdx, out.AssetMap, why, out.OutsideTargetAssetIDs)

	findingOutcomes(o, kept, keptIdx, out, why)

	// The step run of a command shows what became of the findings its
	// sensor reported: the held ones are in the quarantine, the rejected
	// ones were not stored (their item errors say why).
	s.recordStepDispositions(ctx, prov.TenantID, opts.Binding, o.QuarantinedFindings, o.RejectedFindings)
	return res, nil
}

// findingOutcomes counts the segment's ingested findings. A finding is held
// for review when the output-type binding held it or its asset (quarantined,
// not rejected); rejected when its asset was not stored or its store failed.
// Every one that is not applied gets an item error that says why: none is
// lost silently.
func findingOutcomes(o *ingestreport.SegmentOutcome, kept []ctis.Finding, keptIdx []int, out *Output, why notStoredReasons) {
	failed := map[int]bool{}
	held := 0
	for i := range kept {
		ref := kept[i].AssetRef
		if why.heldFinding(i, ref) {
			failed[i] = true
			if why.holdLost {
				addItemError(o, protov2.ItemError{Pointer: "/findings/" + strconv.Itoa(keptIdx[i]),
					Code: protov2.CodeQuarantineFull, Detail: protov2.DetailHeldNotKept})
				continue
			}
			held++
			addItemError(o, protov2.ItemError{Pointer: "/findings/" + strconv.Itoa(keptIdx[i]),
				Code: protov2.CodeHeldForReview, Detail: protov2.DetailHeldForReview})
			continue
		}
		if id, ok := out.AssetMap[ref]; !ok || id.IsZero() {
			failed[i] = true
			code, detail := why.findingCode(ref)
			addItemError(o, protov2.ItemError{Pointer: "/findings/" + strconv.Itoa(keptIdx[i]) + "/asset_ref",
				Code: code, Detail: detail})
		}
	}
	for _, ff := range out.FailedFindings {
		if ff.Index < 0 || ff.Index >= len(kept) || failed[ff.Index] {
			continue
		}
		failed[ff.Index] = true
		addItemError(o, protov2.ItemError{Pointer: "/findings/" + strconv.Itoa(keptIdx[ff.Index]),
			Code: protov2.CodeFindingNotStored, Detail: protov2.DetailFindingNotStored})
	}
	o.QuarantinedFindings += held
	o.RejectedFindings += len(failed) - held
	o.AcceptedFindings = len(kept) - len(failed)
}

// notStoredReasons says why an item of a segment was not applied, from what
// the ingest recorded about it (Output).
type notStoredReasons struct {
	excluded, held, overCap, outOfScope map[string]bool
	overLimit                           map[string]bool
	heldFindings                        map[int]bool
	holdLost                            bool
}

func notStoredReasonsOf(out *Output) notStoredReasons {
	if out == nil {
		return notStoredReasons{}
	}
	return notStoredReasons{
		excluded: out.ExcludedAssetRefs, held: out.HeldAssetRefs, overCap: out.OverCapAssetRefs,
		outOfScope:   out.OutOfScopeAssetRefs,
		overLimit:    out.OverLimitAssetRefs,
		heldFindings: out.HeldFindings, holdLost: out.HoldLost,
	}
}

// heldFinding reports whether the output-type binding held the finding at
// index i of the ingested findings, or the asset it names.
func (r notStoredReasons) heldFinding(i int, assetRef string) bool {
	return r.heldFindings[i] || (assetRef != "" && r.held[assetRef])
}

// assetCode is the item error of an asset that was not stored.
func (r notStoredReasons) assetCode(ref string) (code, detail string) {
	switch {
	case r.excluded[ref]:
		return protov2.CodeAssetExcluded, protov2.DetailAssetExcluded
	case r.held[ref] && r.holdLost:
		return protov2.CodeQuarantineFull, protov2.DetailHeldNotKept
	case r.held[ref]:
		return protov2.CodeHeldForReview, protov2.DetailHeldForReview
	case r.overCap[ref]:
		return protov2.CodeTooMany, protov2.DetailOutsideTargetsOverCap
	case r.outOfScope[ref]:
		return protov2.CodeOutOfScope, protov2.DetailOutOfScope
	case r.overLimit[ref]:
		return protov2.CodeOverLimit, protov2.DetailOverLimit
	}
	return protov2.CodeAssetInvalid, protov2.DetailAssetInvalid
}

// findingCode is the item error of a finding whose asset was not stored.
func (r notStoredReasons) findingCode(assetRef string) (code, detail string) {
	switch c, d := r.assetCode(assetRef); c {
	case protov2.CodeTooMany, protov2.CodeOutOfScope, protov2.CodeOverLimit:
		return c, d
	}
	return protov2.CodeAssetUnresolved, protov2.DetailAssetNotStored
}

// assetOutcomes counts the segment's assets and returns the persisted ones
// (each once). An asset is accepted when it was persisted. One a scope
// exclusion of the organization kept out is neither accepted nor rejected:
// the organization chose not to track it, the sensor did nothing wrong, and
// counting it as rejected made every complete collector report look like it
// lost assets, so its source's not-seen sweep never ran. One refused because
// the report recorded as many assets outside its command's targets as one
// report may is rejected with too_many. Anything else that was not persisted
// is rejected. An asset recorded outside the command's targets is accepted
// but not returned as touched: the command did not cover it, so its run
// proves nothing about the asset's other findings.
func assetOutcomes(o *ingestreport.SegmentOutcome, assets []ctis.Asset, assetIdx []int,
	stored map[string]shared.ID, why notStoredReasons, outside map[shared.ID]bool) []shared.ID {
	var touched []shared.ID
	seen := map[shared.ID]bool{}
	skipped := 0
	for i := range assets {
		id, ok := stored[assets[i].ID]
		if !ok || id.IsZero() {
			if i >= len(assetIdx) {
				// An asset the platform derived during ingest (a web origin of
				// an endpoint, appended after the producer's assets): it has no
				// position in the producer's document, so it is neither the
				// producer's error nor counted against its assets.
				continue
			}
			code, detail := why.assetCode(assets[i].ID)
			switch code {
			case protov2.CodeAssetExcluded:
				skipped++
			case protov2.CodeHeldForReview:
				o.QuarantinedAssets++
			case protov2.CodeTooMany:
				o.RejectedAssets++
			default:
				o.RejectedAssets++
			}
			addItemError(o, protov2.ItemError{Pointer: "/assets/" + strconv.Itoa(assetIdx[i]), Code: code, Detail: detail})
			continue
		}
		if !seen[id] && !outside[id] {
			seen[id] = true
			touched = append(touched, id)
		}
	}
	o.AcceptedAssets = min(len(assets), len(assetIdx)) - o.RejectedAssets - o.QuarantinedAssets - skipped
	return touched
}

// addItemError appends an item error, capped at protov2.MaxItemErrors.
func addItemError(o *ingestreport.SegmentOutcome, e protov2.ItemError) {
	if len(o.Errors) >= protov2.MaxItemErrors {
		o.ErrorsTruncated = true
		return
	}
	o.Errors = append(o.Errors, e)
}

// resolveV2Assets binds every finding to an asset of its own segment
// (RFC-026 §5.2) before the scan runs. A finding with an asset_ref keeps
// it when the segment has that asset; a finding without one is bound to the
// segment's asset when there is exactly one. Anything else is rejected:
// v2 never falls back to a made-up or shared asset. Assets without an id get
// a server-generated one so the binding is exact. It returns the kept
// findings, their original indices, each asset's original index and the
// item errors of the rejected findings.
func resolveV2Assets(r *ctis.Report) (kept []ctis.Finding, keptIdx, assetIdx []int, errs []protov2.ItemError) {
	ids := make(map[string]bool, len(r.Assets))
	for i := range r.Assets {
		if r.Assets[i].ID != "" {
			ids[r.Assets[i].ID] = true
		}
	}
	assetIdx = make([]int, len(r.Assets))
	for i := range r.Assets {
		assetIdx[i] = i
		if r.Assets[i].ID == "" {
			gen := "_server_asset_" + strconv.Itoa(i)
			for ids[gen] {
				gen += "_"
			}
			ids[gen] = true
			r.Assets[i].ID = gen
		}
	}

	kept = make([]ctis.Finding, 0, len(r.Findings))
	keptIdx = make([]int, 0, len(r.Findings))
	for i := range r.Findings {
		f := r.Findings[i]
		switch {
		case f.AssetRef != "" && ids[f.AssetRef]:
		case f.AssetRef == "" && len(r.Assets) == 1:
			f.AssetRef = r.Assets[0].ID
		default:
			detail := protov2.DetailAssetUnresolved
			if f.AssetRef == "" && len(r.Assets) > 1 {
				detail = protov2.DetailAssetAmbiguous
			}
			if len(errs) < protov2.MaxItemErrors {
				errs = append(errs, protov2.ItemError{Pointer: "/findings/" + strconv.Itoa(i) + "/asset_ref",
					Code: protov2.CodeAssetUnresolved, Detail: detail})
			}
			continue
		}
		kept = append(kept, f)
		keptIdx = append(keptIdx, i)
	}
	return kept, keptIdx, assetIdx, errs
}

// BlindingGuard holds back a commit-time auto-resolve that would close too
// much at once (RFC-023 C-4, RFC-026 §5.4): more than MinFindings findings
// and more than Ratio of the open findings of that tool on those assets.
type BlindingGuard struct {
	Ratio       float64
	MinFindings int
}

// DefaultBlindingGuard is 50 % and more than 100 findings (RFC-026 §10.1).
func DefaultBlindingGuard() BlindingGuard { return BlindingGuard{Ratio: 0.5, MinFindings: 100} }

// Holds reports whether resolving stale of open findings must be held.
func (g BlindingGuard) Holds(stale, open int) bool {
	return stale > g.MinFindings && float64(stale) > g.Ratio*float64(open)
}

// CommitResult is what the commit-time steps did.
type CommitResult struct {
	AutoResolved int
	// AutoResolve is protov2.AutoResolveApplied, AutoResolveHeld or
	// AutoResolveSkipped.
	AutoResolve string
}

// ErrV2ToolNotDeclared: the report's tool is not among the sensor's effective
// tools, the ones it reported installed (strict: a sensor that reported no
// tool may report no result).
var ErrV2ToolNotDeclared = errors.New("tool not declared by the sensor")

// SensorDeclaresTool is the v2 tool gate (RFC-026 §5.2): the tool must be one
// the sensor reported installed, and never a name reserved for non-sensor sources.
// There is no allow-all for a sensor that reported nothing.
func SensorDeclaresTool(tools []string, toolName string) bool {
	name := strings.TrimSpace(toolName)
	if name == "" {
		return false
	}
	if _, reserved := reservedAutoResolveTools[strings.ToLower(name)]; reserved {
		return false
	}
	for _, t := range tools {
		if tooldom.SameTool(t, name) {
			return true
		}
	}
	return false
}

// CommitV2Report runs the report-level steps once, after every segment of a
// committed report was processed: auto-resolve over the assets the report
// touched (full coverage on a default branch, a tool the sensor declares,
// behind the blinding guard). A bound report's branch is swept with its run;
// an unbound one marks no branch fixed. Failures are logged; they never fail the report, as in v1.
//
//nolint:cyclop // a sequence of guarded, independent steps
func (s *Service) CommitV2Report(ctx context.Context, prov Provenance, header V2Header, touched []shared.ID, guard BlindingGuard) CommitResult {
	res := CommitResult{AutoResolve: protov2.AutoResolveSkipped}
	tenantID := prov.TenantID

	if header.Tool == nil || s.findingRepo == nil || len(touched) == 0 {
		return res
	}
	// A late report is observations of a run that lost its lease: it never
	// resolves anything, whatever the tenant's mode.
	if prov.Late != nil {
		return res
	}
	// RFC-040 §5.3: a report without a command never auto-resolves in a
	// tenant whose mode is quarantine; a bound one resolves only on the
	// assets its command covers.
	if prov.CommandID == nil {
		agt := &sensor.Sensor{ID: prov.SensorID, TenantID: &prov.TenantID}
		if prov.SharedSensor {
			agt.Scope = sensor.ScopeInstance
		}
		if s.unsolicitedMode(ctx, agt, tenantID) != sensorresult.ModeWarn {
			s.logger.Info("v2 commit: auto-resolve skipped, the report names no command (mode quarantine)",
				"sensor_id", prov.SensorID.String(), "report_id", prov.ReportID)
			return res
		}
		// Warn mode: the per-branch occurrence sweep still runs, but a report
		// without a command never closes a finding (owner decision O11).
	} else if len(s.coveredByCommand(ctx, tenantID, prov.CommandID, touched)) == 0 {
		return res
	}
	toolName := header.Tool.Name
	md := header.Metadata
	input := Input{Report: &ctis.Report{Metadata: md, Tool: header.Tool}, ReportID: prov.ReportID}

	var tools []string
	if s.sensorRepo != nil {
		if stored, err := s.sensorRepo.GetByID(ctx, prov.SensorID); err == nil && stored != nil {
			tools = stored.EffectiveTools()
		}
	}
	if !SensorDeclaresTool(tools, toolName) {
		s.logger.Warn("v2 commit: auto-resolve skipped, tool not declared by the sensor",
			"sensor_id", prov.SensorID.String(), "tool_name", sanitizeIngestLogField(toolName))
		return res
	}

	// Default-branch findings close only through the per-command evaluation
	// (evaluateRepoCoverage): it needs the command completed with exit 0 and
	// every report of the run clean, so it runs here when the command already
	// finished, and again when it does (command completion, finalize).
	if input.ShouldAutoResolve() && prov.CommandID != nil {
		if repo, ok := s.findingRepo.(coverageRepo); ok {
			if cov, err := repo.CommandCoverage(ctx, tenantID, *prov.CommandID); err == nil {
				// This report is being finalized: committed, with every
				// segment's outcome recorded (ClaimFinalize). Its row says
				// so only after Finish, so count it as completed here.
				for i := range cov.Reports {
					if cov.Reports[i].ReportID == prov.ReportID {
						cov.Reports[i].State = protov2.StateCompleted
					}
				}
				out := s.evaluateRepoCoverage(ctx, tenantID, *prov.CommandID, cov, guard)
				switch {
				case out.Held:
					res.AutoResolve = protov2.AutoResolveHeld
				case out.Reason == coverageEligible:
					res.AutoResolve = protov2.AutoResolveApplied
					res.AutoResolved = len(out.Resolved)
				}
			}
		}
	}

	// Per-branch occurrences: a report bound to a command is swept with its
	// run, once the command completed by itself (EvaluateCommandCoverage,
	// sweepRunBranchOccurrences). An unbound report (warn mode) carries no
	// exit code and proves nothing: it marks no branch fixed.
	return res
}

// coveredByCommand keeps the assets among ids that the bound command's
// targets cover (RFC-040 §5.3): the scope of a bound report's auto-resolve.
func (s *Service) coveredByCommand(ctx context.Context, tenantID shared.ID, commandID *shared.ID, ids []shared.ID) []shared.ID {
	return s.coveredByScope(ctx, tenantID, newAlterScope(s.bindingFromCommandID(ctx, tenantID, commandID)), ids)
}

// coveredByScope returns the ids of the existing assets scope may alter.
func (s *Service) coveredByScope(ctx context.Context, tenantID shared.ID, scope *alterScope, ids []shared.ID) []shared.ID {
	if s.assetRepo == nil {
		return nil
	}
	out := make([]shared.ID, 0, len(ids))
	assets := s.judgedAssets(ctx, tenantID, ids)
	for _, id := range ids {
		if a := assets[id]; a != nil && scope.mayAlter(a) {
			out = append(out, id)
		}
	}
	return out
}
