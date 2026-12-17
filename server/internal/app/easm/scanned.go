package easm

// Attribution of what a sensor report wrote (RFC-036 §6.4; owner decision O8
// as narrowed by research/22 E7):
//
//   - a target the tenant typed gets tenant_scanned evidence (strong); an
//     automatic record is re-evaluated unless it is discovered, needs_review
//     or rejected, so a scan cannot launder a name into a confirmation;
//   - a name the scan found while scanning something else gets
//     tenant_scan_discovered evidence (medium, never confirms on its own).
//     A new internet-facing name gets a discovered record (in the
//     inventory, passive only; needs_review when the tenant keeps the review
//     gate), or a confirmed one when it is at or under a verified domain or
//     a permanent scope entry covers it;
//   - an unsolicited report records nothing but a candidate record for a new
//     internet-facing asset;
//   - an existing asset without a record keeps having none (the active-scan
//     gate decides by scope target and seed), and a person's decision is
//     never touched.
//
// Which assets qualify is decided by ingest; this side records. Every write
// is tenant-scoped in the store: an asset id of another tenant writes nothing.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ScanEvidenceStore is the storage the stamper needs.
type ScanEvidenceStore interface {
	// UpsertEvidenceBulk records one evidence row per asset (same rule,
	// technique, source, weight and datum) in one statement.
	UpsertEvidenceBulk(ctx context.Context, tenantID shared.ID, assetIDs []string, ev attribution.Evidence) error
	FiredRules(ctx context.Context, tenantID shared.ID, assetIDs []string) (map[string][]attribution.Rule, error)
	Records(ctx context.Context, tenantID shared.ID, assetIDs []string) (map[string]attribution.Record, error)
	SaveAutomatic(ctx context.Context, tenantID shared.ID, assetID string, d attribution.Decision) error
	// ScanRunOf returns the scan run and scan of a step run in the
	// tenant ("" when unknown).
	ScanRunOf(ctx context.Context, tenantID, stepRunID shared.ID) (runID, scanID string, err error)
}

// VerifiedRoots lists the tenant's verified domains (*postgres.EASMSeedRepository).
type VerifiedRoots interface {
	VerifiedDomainNames(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// ProgramAssigner keeps the tenant's program group assignments current
// (*postgres.BountyProgramRepository, RFC-065 §7).
type ProgramAssigner interface {
	AssignTenantPrograms(ctx context.Context, tenantID shared.ID) (int64, error)
}

// ScanStamper implements ingest.ScanAttributionStamper.
type ScanStamper struct {
	store ScanEvidenceStore
	roots VerifiedRoots
	join  *ScopeJoin
	// programs assigns new assets a program covers to its group, so the
	// program's researchers see what their scan found.
	programs ProgramAssigner
	// settings reads the tenant's "Review discovered assets first" switch
	// for the names a person brought (HoldImportCandidates); nil holds them.
	settings ScopeJoinSettings
}

// SetSettings wires the tenant's scope settings: names a person pasted or
// imported that no scope entry covers join the inventory as discovered
// unless the tenant keeps the review gate (review_before_inventory).
func (s *ScanStamper) SetSettings(r ScopeJoinSettings) { s.settings = r }

// SetProgramAssigner wires the program data scope.
func (s *ScanStamper) SetProgramAssigner(p ProgramAssigner) { s.programs = p }

// assignPrograms is best effort: the periodic pass repeats it.
func (s *ScanStamper) assignPrograms(ctx context.Context, tenantID shared.ID) {
	if s.programs != nil {
		_, _ = s.programs.AssignTenantPrograms(ctx, tenantID)
	}
}

// SetScopeJoin confirms the new names a scan found under a permanent scope
// target or seed of the tenant (RFC-054 §4.3). Nil: they go to review.
func (s *ScanStamper) SetScopeJoin(j *ScopeJoin) { s.join = j }

var _ ingest.ScanAttributionStamper = (*ScanStamper)(nil)

// NewScanStamper creates the stamper. roots may be nil: then no discovered
// name is confirmed through a verified domain (all go to review).
func NewScanStamper(store ScanEvidenceStore, roots VerifiedRoots) *ScanStamper {
	return &ScanStamper{store: store, roots: roots}
}

// TechniqueSensorScan is the technique of a tenant-scan sighting whose tool
// is unknown.
const TechniqueSensorScan = "sensor_scan"

// PlatformSensorSource is the evidence source of every sighting by a shared
// platform sensor: one source for all of them, so no tenant learns a
// platform sensor id.
const PlatformSensorSource = "sensor:platform"

// TechniqueEdgeSync is the technique of an edge link's sighting (RFC-159).
const TechniqueEdgeSync = "edge_sync"

// TechniqueVerifiedDomain is the technique of the verified-root evidence a
// scan-discovered name gets when it sits under a verified domain.
const TechniqueVerifiedDomain = "verified_domain"

// StampScanned records evidence and attribution for the assets a sensor
// report wrote.
func (s *ScanStamper) StampScanned(ctx context.Context, tenantID shared.ID, assets []ingest.ScannedAsset, prov ingest.ScanProvenance) error {
	if len(assets) == 0 || (prov.SensorID.IsZero() && prov.Edge == "") {
		return nil
	}
	// New services, certificates and web endpoints follow their host (best
	// effort: the scope join's runs link whatever this misses).
	defer s.linkChildren(ctx, tenantID)
	if prov.Unsolicited {
		return s.holdUnsolicited(ctx, tenantID, assets)
	}
	defer s.assignPrograms(ctx, tenantID)
	observed, err := s.observed(ctx, tenantID, prov)
	if err != nil {
		return err
	}
	technique := TechniqueSensorScan
	if prov.Tool != "" {
		technique = truncate(prov.Tool, 100)
	}
	// One row per (asset, rule, sensor): a re-scan refreshes the datum and
	// last_observed_at instead of piling up rows. Platform sensors share one
	// source: the tenant sees "the platform scanned", never which sensor.
	source := "sensor:" + prov.SensorID.String()
	if prov.Platform {
		source = PlatformSensorSource
	}
	// An edge link's report (RFC-159): every asset is edge_reported, a
	// medium rule that never confirms on its own; nothing is "typed".
	foundRule := attribution.RuleScanDiscovered
	if prov.Edge != "" {
		source, technique, foundRule = truncate(prov.Edge, 100), TechniqueEdgeSync, attribution.RuleEdgeReported
	}

	all := make([]string, 0, len(assets))
	var typed, found []string
	byID := make(map[string]ingest.ScannedAsset, len(assets))
	for _, a := range assets {
		id := a.ID.String()
		byID[id] = a
		all = append(all, id)
		if a.Typed && prov.Edge == "" {
			typed = append(typed, id)
		} else {
			found = append(found, id)
		}
	}
	if err := s.evidence(ctx, tenantID, typed, attribution.RuleTenantScanned, technique, source, observed); err != nil {
		return err
	}
	if err := s.evidence(ctx, tenantID, found, foundRule, technique, source, observed); err != nil {
		return err
	}

	records, err := s.store.Records(ctx, tenantID, all)
	if err != nil {
		return err
	}
	// New internet-facing names the scan found get a record; one under a
	// verified domain gets the verified-root evidence first.
	var fresh []string
	for _, id := range found {
		a := byID[id]
		if _, has := records[id]; !has && a.Created && heldForReviewOnCreate(a.Type.Type, a.Type.SubType) {
			fresh = append(fresh, id)
		}
	}
	// A new address inside a provider's published shared front-end range is
	// the provider's, not the tenant's: recorded as a dependency (passive,
	// active checks only after a person's confirm), never evaluated as the
	// tenant's own address. Names that resolve to it are not affected.
	var providers []string
	fresh, providers = splitSharedFrontEnds(fresh, byID)
	for _, id := range providers {
		if err := s.store.SaveAutomatic(ctx, tenantID, id, attribution.Decision{State: attribution.StateDependency,
			Confidence: 100, Reason: attribution.RuleProviderSharedFrontEnd}); err != nil {
			return err
		}
	}
	if len(providers) > 0 {
		all = slices.DeleteFunc(all, func(id string) bool { return slices.Contains(providers, id) })
	}
	if err := s.verifiedEvidence(ctx, tenantID, fresh, byID); err != nil {
		return err
	}
	if err := s.scopeJoinEvidence(ctx, tenantID, fresh, byID); err != nil {
		return err
	}

	evaluate := toEvaluate(all, records, byID, fresh)
	if len(evaluate) == 0 {
		return nil
	}
	fired, err := s.store.FiredRules(ctx, tenantID, evaluate)
	if err != nil {
		return err
	}
	for _, id := range evaluate {
		dec, err := attribution.Evaluate(fired[id])
		if err != nil {
			return err
		}
		var current *attribution.Record
		if rec, has := records[id]; has {
			current = &rec
		}
		if err := s.store.SaveAutomatic(ctx, tenantID, id, attribution.Merge(current, dec)); err != nil {
			return err
		}
	}
	return nil
}

// HoldImportCandidates records the new internet-facing assets a person
// brought (a pasted group list, an imported recon bundle) whose names no
// scope entry covers (ingest.ImportCandidateHolder). It follows the tenant's
// "Review discovered assets first" switch, as discovery does: off (the
// default) they join the inventory as discovered, passive only (the active
// gate still refuses every probe until a scope entry covers them); on, or
// when the setting cannot be read, they are held as candidates outside the
// inventory. A person's decision or an existing record is never touched.
func (s *ScanStamper) HoldImportCandidates(ctx context.Context, tenantID shared.ID, assets []ingest.ScannedAsset) error {
	defer s.linkChildren(ctx, tenantID)
	state := attribution.StateCandidate
	if !ReviewBeforeInventory(ctx, s.settings, tenantID) {
		state = attribution.StateDiscovered
	}
	return s.recordNew(ctx, tenantID, assets, state)
}

// ReviewBeforeInventory reports whether the tenant keeps the review gate
// for names outside its scope. No reader, or a read that fails, keeps it
// (fail closed: the names wait for a person).
func ReviewBeforeInventory(ctx context.Context, r ScopeJoinSettings, tenantID shared.ID) bool {
	if r == nil {
		return true
	}
	ss, err := r.GetScopeSettings(ctx, tenantID.String())
	if err != nil || ss == nil {
		return true
	}
	return ss.ReviewBeforeInventory
}

func (s *ScanStamper) linkChildren(ctx context.Context, tenantID shared.ID) {
	if l, ok := s.store.(ChildLinker); ok {
		_, _ = l.LinkChildren(ctx, tenantID)
	}
}

// toEvaluate picks the assets whose automatic record is (re)computed.
func toEvaluate(all []string, records map[string]attribution.Record, byID map[string]ingest.ScannedAsset, fresh []string) []string {
	out := make([]string, 0, len(all))
	for _, id := range all {
		rec, has := records[id]
		switch {
		case has && rec.HumanDecided:
			continue // a person decided; automation never overrides it
		case has && rec.FollowsHost != "":
			continue // it follows its host: its state is the host's
		case byID[id].Typed && has && (rec.State == attribution.StateDiscovered || rec.State == attribution.StateNeedsReview || rec.State == attribution.StateRejected):
			continue // a scan of it does not confirm it (E7)
		case has && rec.State == attribution.StateDependency:
			continue // the provider's (a shared front end) until a person decides
		case !has && !slices.Contains(fresh, id):
			continue // no record: the active-scan gate decides by scope and seed
		}
		out = append(out, id)
	}
	return out
}

// splitSharedFrontEnds separates from fresh the new address assets inside a
// provider's published shared front-end range (edgeaddr.SharedFrontEnd:
// only a published range counts, anything in doubt is not shared).
func splitSharedFrontEnds(fresh []string, byID map[string]ingest.ScannedAsset) (own, shared []string) {
	c := edgeaddr.Default()
	for _, id := range fresh {
		a := byID[id]
		if asset.CanonicalPair(a.Type.Type, a.Type.SubType).Type == asset.AssetTypeIPAddress {
			if _, ok := c.SharedFrontEnd(a.Name); ok {
				shared = append(shared, id)
				continue
			}
		}
		own = append(own, id)
	}
	return own, shared
}

// holdUnsolicited gives a new internet-facing asset from an unsolicited
// report a candidate record: hidden from the inventory and never probed
// until a person decides.
func (s *ScanStamper) holdUnsolicited(ctx context.Context, tenantID shared.ID, assets []ingest.ScannedAsset) error {
	return s.recordNew(ctx, tenantID, assets, attribution.StateCandidate)
}

// recordNew gives each new internet-facing asset without a record the
// automatic state given.
func (s *ScanStamper) recordNew(ctx context.Context, tenantID shared.ID, assets []ingest.ScannedAsset, state attribution.State) error {
	var ids []string
	for _, a := range assets {
		if a.Created && heldForReviewOnCreate(a.Type.Type, a.Type.SubType) {
			ids = append(ids, a.ID.String())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	records, err := s.store.Records(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, has := records[id]; has {
			continue
		}
		if err := s.store.SaveAutomatic(ctx, tenantID, id, attribution.Decision{State: state}); err != nil {
			return err
		}
	}
	return nil
}

func (s *ScanStamper) observed(ctx context.Context, tenantID shared.ID, prov ingest.ScanProvenance) (map[string]any, error) {
	observed := map[string]any{
		"sensor_id":   prov.SensorID.String(),
		"observed_at": prov.ObservedAt.UTC().Format(time.RFC3339),
	}
	if prov.Platform {
		delete(observed, "sensor_id")
		observed["platform"] = true
	}
	if prov.Edge != "" {
		delete(observed, "sensor_id")
		observed["edge_link"] = truncate(prov.Edge, 100)
	}
	if prov.CommandID != nil {
		observed["command_id"] = prov.CommandID.String()
	}
	if prov.Tool != "" {
		observed["tool"] = truncate(prov.Tool, 100)
	}
	if prov.ReportID != "" {
		observed["report_id"] = truncate(prov.ReportID, 200)
	}
	if prov.StepRunID != nil {
		observed["scan_run_step_id"] = prov.StepRunID.String()
		runID, scanID, err := s.store.ScanRunOf(ctx, tenantID, *prov.StepRunID)
		if err != nil {
			return nil, fmt.Errorf("resolve scan run: %w", err)
		}
		if runID != "" {
			observed["scan_run_id"] = runID
		}
		if scanID != "" {
			observed["scan_id"] = scanID
		}
	}
	return observed, nil
}

func (s *ScanStamper) evidence(ctx context.Context, tenantID shared.ID, ids []string, rule attribution.Rule, technique, source string, observed map[string]any) error {
	if len(ids) == 0 {
		return nil
	}
	w, _, err := attribution.Weight(rule)
	if err != nil {
		return err
	}
	return s.store.UpsertEvidenceBulk(ctx, tenantID, ids, attribution.Evidence{
		Rule: rule, Technique: technique, Source: source, Weight: w, Observed: observed,
	})
}

// verifiedEvidence records fqdn_under_verified_root on the fresh names at or
// under one of the tenant's verified domains (one row per root).
func (s *ScanStamper) verifiedEvidence(ctx context.Context, tenantID shared.ID, fresh []string, byID map[string]ingest.ScannedAsset) error {
	if len(fresh) == 0 || s.roots == nil {
		return nil
	}
	roots, err := s.roots.VerifiedDomainNames(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("list verified domains: %w", err)
	}
	byRoot := map[string][]string{}
	for _, id := range fresh {
		host := hostOf(byID[id].Name)
		if host == "" {
			continue
		}
		for _, r := range roots {
			r = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))
			if r != "" && (host == r || strings.HasSuffix(host, "."+r)) {
				byRoot[r] = append(byRoot[r], id)
				break
			}
		}
	}
	w, _, err := attribution.Weight(attribution.RuleVerifiedRoot)
	if err != nil {
		return err
	}
	for root, ids := range byRoot {
		if err := s.store.UpsertEvidenceBulk(ctx, tenantID, ids, attribution.Evidence{
			Rule: attribution.RuleVerifiedRoot, Technique: TechniqueVerifiedDomain, Source: "verified_domain:" + root,
			Weight: w, Observed: map[string]any{"root": root},
		}); err != nil {
			return err
		}
	}
	return nil
}

// scopeJoinEvidence records matches_scope_target on the fresh names a
// permanent scope target or seed covers. A failed lookup records nothing
// (the names go to review) and is logged by the caller's error path only
// when the store itself fails.
func (s *ScanStamper) scopeJoinEvidence(ctx context.Context, tenantID shared.ID, fresh []string, byID map[string]ingest.ScannedAsset) error {
	if len(fresh) == 0 || s.join == nil {
		return nil
	}
	items := make([]JoinItem, 0, len(fresh))
	for _, id := range fresh {
		a := byID[id]
		items = append(items, JoinItem{ID: id, Name: a.Name, Type: a.Type.Type, SubType: a.Type.SubType})
	}
	ev, err := s.join.Evidence(ctx, tenantID, items)
	if err != nil {
		s.join.log.Warn("scan attribution: scope join failed; names go to review", "error", err)
		return nil
	}
	for _, e := range ev {
		if err := s.store.UpsertEvidenceBulk(ctx, tenantID, []string{e.AssetID}, e); err != nil {
			return err
		}
	}
	return nil
}

// hostOf is the lower-case host an asset name names ("" for none).
func hostOf(name string) string { return asset.HostOf(name) }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
