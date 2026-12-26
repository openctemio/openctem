package scan

// One target gate for every path that sends traffic at a target: the scan
// trigger (resolveScanTargets), POST /scan-workflows/runs and its hops, the
// coverage dispatcher, connector scans, the quick-scan dry run, and every
// validate command (finding re-checks, retests, attack-simulation
// safe-checks); POST /commands goes through GateCommandPayload. Design:
// docs/rfcs/RFC-042-asset-inventory-v2.md (§3.3 F16, §6.11, §6.13);
// architecture: docs/architecture/active-probe-gate.md.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/contract/addrscope"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// ErrDispatchGateUnavailable is returned when the target gate cannot check
// exclusions (not wired). Nothing is dispatched then (fail closed).
var ErrDispatchGateUnavailable = errors.New("scope exclusion check is not configured; nothing dispatched")

// ErrAttributionGateUnavailable is returned when a target names an inventory
// asset and the attribution check is not wired. Nothing is dispatched then.
var ErrAttributionGateUnavailable = errors.New("attribution check is not configured; nothing dispatched")

// DispatchAsset is the inventory asset (or assets: two assets can share an
// address) behind a target.
type DispatchAsset struct {
	IDs []string // asset ids (UUIDs; anything else fails the lookup)
	// AlsoMatch are the asset's other names (its inventory name when the
	// target is a URL on it, its addresses). An exclusion of any of them
	// excludes the target, as on a scan run.
	AlsoMatch []string
}

// typed reports whether the entry names no asset id and only adds names for
// the exclusion match: the target is then checked by name, as one with no
// entry. An entry with neither ids nor names is malformed (refused).
func (a DispatchAsset) typed() bool { return len(a.IDs) == 0 && len(a.AlsoMatch) > 0 }

// DispatchTargetsInput is a target list about to be dispatched.
type DispatchTargetsInput struct {
	TenantID shared.ID
	Targets  []string
	// SensorID is the sensor the work is pinned to, or nil. A target in a
	// scan zone the sensor is not assigned to is refused.
	SensorID *shared.ID
	// Assets maps a target to the inventory asset it probes. Such a target is
	// refused while the ownership gate refuses any of its assets (RFC-036
	// §6.3), like an asset-group member of a scan. A target with no entry is
	// checked by name (it may name an asset, or sit under a rejected name).
	// Keys match targets case-insensitively.
	Assets map[string]DispatchAsset
	// ActScope limits the targets to what the actor may scan (research/15
	// L-06, D9): the request caller, else FallbackUser. Set it on every path
	// a person starts; system paths (coverage, validation) leave it off.
	ActScope     bool
	FallbackUser *shared.ID
	// SystemPolicy is the platform policy dispatching the targets (see
	// SystemPolicies): the explicit system authority. No member's act scope
	// applies, the tenant's scope entries (and the tier) still do, and every
	// other gate runs as for anyone. ActScope without a user in the context,
	// a FallbackUser or a SystemPolicy is refused: a missing actor never
	// means unrestricted. An unknown policy is refused.
	SystemPolicy string
	// PassiveOnly gates targets for a passive (T0) stage of a chain
	// (research/27 §5.7): the ownership gate refuses only rejected names
	// (a rejection tombstone, a rejected record, or a name under a rejected
	// parent). A name that is not confirmed yet (discovered, needs_review,
	// candidate, unattributed) may be resolved, never actively probed
	// without a scope entry: every other
	// path leaves this off and gets the full active-scan gate.
	PassiveOnly bool
	// Placement is where the job the targets go to runs (placement.go).
	// Unknown is judged as a platform job on the hosted service.
	Placement attribution.Placement
	// PinnedZoneID is the scan zone the scan picked (the zone picker): the
	// targets are routed inside that zone alone, as the trigger routed them,
	// so a target several sites' zones hold is not ambiguous. Nil routes over
	// every zone (Automatic).
	PinnedZoneID *shared.ID
	// DryRun answers POST /scope/check: nothing is logged as refused.
	DryRun bool
	// Tier is the probe's tier (RFC-054 §4.2 step 6): a target the scope
	// authority covers only below it is refused (tier_exceeds). Nil is t1,
	// the safe active probe every path sends unless it says otherwise;
	// PassiveOnly dispatches are not tier-checked.
	Tier *scopedom.Tier

	// The options below are for the scan trigger (resolveScanTargets), which
	// builds its own candidate list (asset groups, the scanner type gate,
	// archived members) and plans zones itself. Their zero value is the
	// strict behavior every other path gets.

	// AllowNonNetworkTargets replaces the scan target validator with the
	// private-range rule alone, applied after the act scope: an internal
	// address (private, loopback, link-local, unspecified, carrier-grade
	// NAT; literal, range, URL or host:port) is refused while the tenant has
	// no scan zone; with zones, zone routing (or the caller's own zone
	// planning) refuses what no zone covers. For target lists naming
	// inventory assets the validator refuses as not network targets
	// (repositories, container images): a scan's asset-group members, and
	// its direct targets, validated when the scan was saved.
	AllowNonNetworkTargets bool
	// SkipZoneRouting leaves zone routing to the caller: Allowed is every
	// target the other checks kept, ZoneOf stays nil. Only for a caller that
	// routes, batches and pins per zone itself and refuses what no zone
	// covers (the scan trigger's planZoneDispatch).
	SkipZoneRouting bool
	// TakeoverOnly applies the takeover exception (research/22 E13) to the
	// ownership check: a dependency asset with an open dangling_cname is
	// admitted. IsTakeoverOnlyProbe decides which scans qualify.
	TakeoverOnly bool
	// ActScopeAssetsByID checks a target that has asset ids in Assets
	// against the act scope by those ids only. Off, its name is also
	// checked as free text (a scope entry must cover it). For a scan's
	// asset-group members: the member is the asset, its name is not
	// something the actor typed.
	ActScopeAssetsByID bool
	// MaxTargets bounds the input list (0 = maxResolvedTargets). The scan
	// trigger passes its own pre-check bound and caps what is left after
	// the checks itself.
	MaxTargets int
	// Path names the dispatch path in refusal logs ("" = dispatch_gate).
	Path string
	// Job is the job the targets go to (its tool and port settings). Set,
	// a target that only port- or path-limited scope entries cover is
	// refused when the job could reach other ports or paths (constrained;
	// RFC-065 §16.8). The claim-time re-check always sets it.
	Job *scopedom.JobShape
	// Tool and Capability name what the targets go to when the caller sets
	// no Job (Job wins). They decide one thing: a job that only looks names
	// up (scopedom.JobShape.LookupOnly: DNS resolution, passive
	// enumeration) is not refused a hostname for having no DNS answer
	// (unresolved). Left empty, such names are refused as before.
	Tool       string
	Capability string
	// ZoneSensorTier, when set, turns on the plan-time readiness check of
	// each zone's sensors (scanzone.JudgeZoneSensors) for a job of that
	// tier (scanzone.TierUnknown: the private check only): a target whose
	// zone sensors are all New while the job is above T0, or all refuse
	// private targets on their host while the target is private, is
	// refused (zone_sensor_new, zone_sensor_no_private). The dry run sets
	// it; the trigger checks in its own zone planning, and the claim
	// re-check leaves it off (the grant and the sensor decide there).
	ZoneSensorTier *int
	// SplitRanges cuts a range target (CIDR or "a-b") around the active
	// exclusions of an address kind and the built-in deny list: the rest
	// is dispatched as pieces (Allowed holds the pieces, Split names them)
	// instead of the whole range being excluded. Off, a range that
	// overlaps an exclusion is excluded whole: for callers that map
	// Allowed back onto their own input list.
	SplitRanges bool
	// MaxRangeHostBits is the widest range target the dispatch takes, in
	// host bits (0: 16, an IPv4 /16). Wider, up to the platform's /8, only
	// where the caller cuts large ranges into /16 chunks and scans them live
	// hosts first: the scan run of a liveness scan and its scope check
	// (RFC-151). Needs SplitRanges to dispatch anything wider than a /16.
	MaxRangeHostBits int
}

// ReasonInternalOutsideZones is the reason an internal address is refused
// while the tenant has no scan zone (AllowNonNetworkTargets).
const ReasonInternalOutsideZones = "internal addresses are scanned only inside a scan zone of this organization"

// rangeHostBits is the widest range the dispatch validates, in host bits: a
// range wider than a /16 is accepted only when the dispatch also cuts it.
func (in DispatchTargetsInput) rangeHostBits() int {
	switch {
	case in.MaxRangeHostBits <= 0:
		return validator.DefaultCIDRHostBits
	case in.SplitRanges || in.DryRun:
		return min(in.MaxRangeHostBits, validator.MaxCIDRHostBitsLimit)
	default:
		return min(in.MaxRangeHostBits, validator.DefaultCIDRHostBits)
	}
}

// gatePath is the dispatch path named in refusal logs.
func (in DispatchTargetsInput) gatePath() string {
	if in.Path == "" {
		return "dispatch_gate"
	}
	return in.Path
}

// RefusedTarget is a target the gate will not dispatch, with the reason and
// its structured code (RFC-054 §6.5, scopedom.Refusal*).
type RefusedTarget struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
	Code   string `json:"code"`
	// SensorID is the tenant's own zone sensor a zone_sensor_new or
	// zone_sensor_no_private fix acts on.
	SensorID string `json:"sensor_id,omitempty"`
}

// DispatchTargets is the gate's decision for every input target.
type DispatchTargets struct {
	// Allowed are the targets that may be dispatched, in input order,
	// deduplicated case-insensitively.
	Allowed []string
	// Excluded match an active scope exclusion.
	Excluded []string
	// Refused fail the scan target validator (internal, loopback,
	// link-local, metadata or malformed; a private address is allowed only
	// inside a scan zone), name an asset whose ownership is not confirmed,
	// or fail zone routing (no zone covers it, its zone has no
	// sensor, or the pinned sensor is not in its zone).
	Refused []RefusedTarget

	ZoneOf map[string]*scanzone.Zone // allowed target -> zone; nil = unzoned

	// Split are the range targets cut around exclusions and the deny list
	// (SplitRanges); their pieces are in Allowed (or refused later, each on
	// its own).
	Split []SplitTarget

	// Derived are the exclusions of a name that left out a target of
	// Excluded, or cut one of Split, because the name resolves to an address
	// of it.
	Derived map[string][]scopedom.RuleRef
}

// Zone returns the scan zone an allowed target routes to, or nil when it is
// unzoned (public, or the tenant has no zones).
func (d *DispatchTargets) Zone(target string) *scanzone.Zone {
	if d == nil || d.ZoneOf == nil {
		return nil
	}
	return d.ZoneOf[target]
}

// SingleZone returns the one zone every allowed target routes to (nil when
// they are all unzoned). Targets in several zones, or zoned next to unzoned
// targets, cannot be one job: ZONE_SPLIT_REQUIRED.
func (d *DispatchTargets) SingleZone() (*scanzone.Zone, error) {
	var zone *scanzone.Zone
	unzoned := false
	for _, t := range d.Allowed {
		z := d.Zone(t)
		switch {
		case z == nil:
			unzoned = true
		case zone == nil:
			zone = z
		case !zone.ID.Equals(z.ID):
			return nil, zoneSplitError()
		}
	}
	if zone != nil && unzoned {
		return nil, zoneSplitError()
	}
	return zone, nil
}

func zoneSplitError() error {
	return shared.NewDomainError("ZONE_SPLIT_REQUIRED",
		"The targets are in more than one scan zone (or in a zone and outside every zone); a run stays in one zone, so start one run per zone.",
		shared.ErrValidation)
}

// NewTargetGate builds a Service that only answers ResolveDispatchTargets:
// for tests and tools that need the gate without a scan service's other
// dependencies. Production uses the scan service itself, wired with the same
// options.
func NewTargetGate(exclusions ScopeExclusionFilter, attr AttributionGate, zones ZoneDirectory, resolver scanzone.Resolver, log *logger.Logger) *Service {
	return &Service{scopeExclusions: exclusions, attributionGate: attr, zones: zones, zoneResolver: resolver,
		logger: log.With("service", "scan-target-gate")}
}

// ResolveDispatchTargets is the one target gate of every dispatch path. In
// order, each check on what the previous ones kept:
//
//   - a target is one value, in the form a job carries (refuseNotOne):
//     callers write it so first, and what every check below reads is the
//     text the sensor gets;
//   - the scan target validator with the private-range policy of scan
//     create (private addresses only inside a scan zone of the tenant);
//     AllowNonNetworkTargets keeps only the private-range rule, applied
//     after the act scope;
//   - active scope exclusions, matched as on a scan run (URL and host:port
//     forms included), and the addresses excluded names resolve to; a
//     failed or unwired lookup returns an error (fail closed);
//   - ownership (AttributionGate): the inventory asset behind a target
//     (in.Assets, or the asset a typed target names) must be authorized for
//     active checks, and no target may be or sit under a rejected name; a
//     failed or unwired lookup returns an error (fail closed);
//   - the act scope (ActScope): what the actor may scan;
//   - the tier ceiling (Tier): the scope entries covering a target must
//     allow the probe's tier;
//   - scan-zone routing (unless SkipZoneRouting): uncovered targets, zones
//     without sensors and a pinned sensor outside the target's zone are
//     refused.
//
// It returns an error only when the checks themselves cannot run; a refused
// or excluded target is reported in the result, once, under the first check
// that refused it.
func (s *Service) ResolveDispatchTargets(ctx context.Context, in DispatchTargetsInput) (*DispatchTargets, error) {
	if s.scopeExclusions == nil {
		return nil, ErrDispatchGateUnavailable
	}
	ctx = WithExclusionMemo(attribution.WithPlacement(ctx, in.Placement), in.TenantID)
	targets := dedupeTargets(in.Targets)
	out := &DispatchTargets{}
	if len(targets) == 0 {
		return out, nil
	}
	limit := maxResolvedTargets
	if in.MaxTargets > 0 {
		limit = in.MaxTargets
	}
	if len(targets) > limit {
		return nil, fmt.Errorf("%w: %d targets, more than the %d allowed per run",
			shared.ErrValidation, len(targets), limit)
	}
	in.Assets = foldAssets(in.Assets)

	targets = refuseNotOne(in, targets, out)
	accepted := targets
	if !in.AllowNonNetworkTargets {
		var rejected []rejectedTarget
		var err error
		accepted, rejected, err = s.validateTargetsEach(ctx, in.TenantID.String(), targets, limit, in.rangeHostBits())
		if err != nil {
			return nil, err
		}
		for _, r := range rejected {
			code := scopedom.RefusalInvalidTarget
			if r.Code != "" {
				code = r.Code
			}
			out.Refused = append(out.Refused, RefusedTarget{Target: r.Target, Reason: r.Reason, Code: code})
		}
	}
	ok := make(map[string]bool, len(accepted))
	for _, a := range accepted {
		ok[a] = true
	}
	ordered := make([]string, 0, len(accepted))
	for _, t := range targets {
		if ok[t] {
			ordered = append(ordered, t)
		}
	}
	if in.SplitRanges {
		var err error
		if ordered, err = s.splitRangeTargets(ctx, &in, ordered, out); err != nil {
			return nil, err
		}
	}

	resolving, err := s.resolvingExclusionValues(ctx, in, ordered)
	if err != nil {
		return nil, err
	}
	candidates := make([]scope.ExclusionCandidate, 0, len(ordered))
	byID := make(map[shared.ID]string, len(ordered))
	for _, t := range ordered {
		id := shared.NewID()
		values := []string{t}
		if a, ok := assetOf(in.Assets, t); ok {
			for _, v := range a.AlsoMatch {
				if v = strings.TrimSpace(v); v != "" && !strings.EqualFold(v, t) {
					values = append(values, v)
				}
			}
		}
		for _, v := range resolving[t] {
			if !slices.ContainsFunc(values, func(x string) bool { return strings.EqualFold(x, v) }) {
				values = append(values, v)
			}
		}
		candidates = append(candidates, scope.ExclusionCandidate{ID: id, Values: values})
		byID[id] = t
	}
	excluded := map[shared.ID]bool{}
	if len(candidates) > 0 {
		var err error
		excluded, err = s.scopeExclusions.ExcludedTargets(ctx, in.TenantID.String(), candidates)
		if err != nil {
			return nil, fmt.Errorf("scope exclusion check failed, nothing dispatched: %w", err)
		}
	}
	byName, err := s.excludedByName(ctx, in.TenantID, ordered)
	if err != nil {
		return nil, err
	}
	kept := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if excluded[c.ID] {
			out.Excluded = append(out.Excluded, byID[c.ID])
			continue
		}
		if refs := byName[byID[c.ID]]; len(refs) > 0 {
			if out.Derived == nil {
				out.Derived = map[string][]scopedom.RuleRef{}
			}
			out.Excluded, out.Derived[byID[c.ID]] = append(out.Excluded, byID[c.ID]), refs
			continue
		}
		kept = append(kept, byID[c.ID])
	}

	for _, check := range []func(context.Context, DispatchTargetsInput, []string, *DispatchTargets) ([]string, error){
		s.refuseUnconfirmed,
		s.refusePassiveOutOfScope,
		s.refuseOutOfActScopeTargets,
		s.refuseInternalOutsideZones,
		s.refuseOverTier,
		s.refuseConstrained,
		s.refuseNotOneForJob,
		s.refusePathTargets,
	} {
		var err error
		if kept, err = check(ctx, in, kept, out); err != nil {
			return nil, err
		}
	}

	if in.SkipZoneRouting {
		out.Allowed = kept
		return out, nil
	}
	if err := s.routeDispatchTargets(ctx, in, kept, out); err != nil {
		return nil, err
	}
	return out, nil
}

// refuseInternalOutsideZones applies the private-range policy of scan create
// when the validator is off (AllowNonNetworkTargets): an internal address
// (private, loopback, link-local, unspecified, carrier-grade NAT; a literal
// address, a range, a URL or a host:port with one) is refused while the
// tenant has no scan zone. A tenant with zones gets the rule from zone
// routing, which refuses every target no zone covers.
//
// A scan run is built later and from more than the saved direct targets:
// asset-group members were never validated, and a zone that admitted a
// private target may have been deleted since. Hostnames are not resolved
// here, as on create: the zone router and the sensor's local policy route
// them.
func (s *Service) refuseInternalOutsideZones(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if !in.AllowNonNetworkTargets || len(kept) == 0 {
		return kept, nil
	}
	internal := map[string]bool{}
	for _, t := range kept {
		if pt := scanzone.ParseTarget(t); pt.IsAddr && addrscope.IsInternalPrefix(pt.Prefix) {
			internal[t] = true
		}
	}
	if len(internal) == 0 {
		return kept, nil
	}
	zones, err := s.loadZones(ctx, in.TenantID)
	if err != nil {
		return nil, err
	}
	if len(zones) > 0 {
		return kept, nil
	}
	allowed := make([]string, 0, len(kept)-len(internal))
	for _, t := range kept {
		if internal[t] {
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Reason: ReasonInternalOutsideZones, Code: scopedom.RefusalZoneNone})
			continue
		}
		allowed = append(allowed, t)
	}
	if !in.DryRun && s.logger != nil {
		s.logger.Warn("SECURITY: internal targets outside every scan zone refused",
			"tenant_id", in.TenantID.String(), "path", in.gatePath(), "count", len(internal))
	}
	return allowed, nil
}

// refuseUnconfirmed moves every kept target the ownership gate refuses to
// Refused: a target whose inventory asset (in.Assets) is not authorized for
// active checks, and a typed target that names such an asset or sits under
// a name the tenant rejected. The caller sees a generic reason; the state
// is logged. No gate, or a failed lookup, refuses everything (fail closed).
func (s *Service) refuseUnconfirmed(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if len(kept) == 0 {
		return kept, nil
	}
	ids := make([]string, 0, len(kept))
	var typed []string
	for _, t := range kept {
		a, ok := assetOf(in.Assets, t)
		if !ok || a.typed() {
			typed = append(typed, t)
			continue
		}
		if len(a.IDs) == 0 {
			return nil, fmt.Errorf("%w: target %q names an asset without an id", shared.ErrValidation, t)
		}
		for _, id := range a.IDs {
			if strings.TrimSpace(id) == "" {
				return nil, fmt.Errorf("%w: target %q names an asset without an id", shared.ErrValidation, t)
			}
			ids = append(ids, id)
		}
	}
	if s.attributionGate == nil {
		return nil, ErrAttributionGateUnavailable
	}
	blocked := map[string]attribution.State{}
	if len(ids) > 0 {
		var err error
		blocked, err = s.attributionGate.ActiveCheckBlocked(ctx, in.TenantID, ids)
		if err == nil && in.TakeoverOnly {
			err = s.admitTakeoverTargets(ctx, in.TenantID, blocked, true)
		}
		if err != nil {
			return nil, fmt.Errorf("attribution check failed, nothing dispatched: %w", err)
		}
	}
	blockedTyped := map[string]attribution.State{}
	if len(typed) > 0 {
		var err error
		blockedTyped, err = s.attributionGate.BlockedTargets(ctx, in.TenantID, typed)
		if err == nil && in.TakeoverOnly {
			err = s.admitTakeoverTargets(ctx, in.TenantID, blockedTyped, false)
		}
		if err != nil {
			return nil, fmt.Errorf("attribution check failed, nothing dispatched: %w", err)
		}
	}
	allowed := make([]string, 0, len(kept))
	for _, t := range kept {
		state, no := unconfirmedState(in.Assets, t, blocked)
		if !no {
			state, no = blockedTyped[t]
		}
		if no && in.PassiveOnly {
			// A passive stage may resolve a name nobody confirmed yet; only
			// a rejection (of any asset behind the target) refuses it.
			if rejectedState(in.Assets, t, blocked) || blockedTyped[t] == attribution.StateRejected {
				state = attribution.StateRejected
			} else {
				no = false
			}
		}
		if no {
			if !in.DryRun {
				s.logRefusedTarget(ctx, in.TenantID, in.gatePath(), t, state)
			}
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Reason: ReasonOwnershipNotConfirmed, Code: RefusalCodeForState(state)})
			continue
		}
		allowed = append(allowed, t)
	}
	return allowed, nil
}

// ReasonPassiveOutOfScope is the reason a passive dispatch refuses a name
// outside the organization's scope.
const ReasonPassiveOutOfScope = "a passive step takes only names in the organization's scope (a scope target, or a name at or under a root domain or verified domain)"

// refusePassiveOutOfScope moves every kept target of a passive dispatch
// that no scope authority of the tenant covers to Refused (no_entry). A
// passive step may resolve a name nobody confirmed yet, but never one
// outside the organization's scope: the platform is not a free lookup
// service for arbitrary domains (RFC-071). Asset-backed targets are checked
// by the asset's name; private and internal names are left to the scan
// zones, as on the active path.
func (s *Service) refusePassiveOutOfScope(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if !in.PassiveOnly || len(kept) == 0 {
		return kept, nil
	}
	if s.attributionGate == nil {
		return nil, ErrAttributionGateUnavailable
	}
	uncovered, err := s.attributionGate.UncoveredTargets(ctx, in.TenantID, kept)
	if err != nil {
		return nil, fmt.Errorf("scope coverage check failed, nothing dispatched: %w", err)
	}
	if len(uncovered) == 0 {
		return kept, nil
	}
	no := make(map[string]bool, len(uncovered))
	for _, t := range uncovered {
		no[t] = true
	}
	allowed := make([]string, 0, len(kept))
	for _, t := range kept {
		if no[t] {
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Code: scopedom.RefusalNoEntry, Reason: ReasonPassiveOutOfScope})
			continue
		}
		allowed = append(allowed, t)
	}
	return allowed, nil
}

// unconfirmedState reports the attribution state of the first asset behind
// target that is not confirmed.
func unconfirmedState(assets map[string]DispatchAsset, target string, blocked map[string]attribution.State) (attribution.State, bool) {
	a, ok := assetOf(assets, target)
	if !ok {
		return "", false
	}
	for _, id := range a.IDs {
		if state, no := blocked[id]; no {
			return state, true
		}
	}
	return "", false
}

// rejectedState reports whether any asset behind target is rejected.
func rejectedState(assets map[string]DispatchAsset, target string, blocked map[string]attribution.State) bool {
	a, ok := assetOf(assets, target)
	if !ok {
		return false
	}
	for _, id := range a.IDs {
		if blocked[id] == attribution.StateRejected {
			return true
		}
	}
	return false
}

// ConstraintGate is the part of the ownership gate that checks a job
// against port- and path-limited scope entries (*easm.ActiveGate).
type ConstraintGate interface {
	ConstraintRefused(ctx context.Context, tenantID shared.ID, targets []string, tier scopedom.Tier, job scopedom.JobShape) (map[string]string, error)
}

// refuseConstrained moves to Refused (constrained) every kept target that
// only limited entries cover and that the input's job could probe beyond
// the limits. Without a job, or for a passive dispatch, nothing is checked;
// a gate that cannot check fails closed.
func (s *Service) refuseConstrained(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if in.Job == nil || in.PassiveOnly || len(kept) == 0 {
		return kept, nil
	}
	tier := scopedom.TierActive
	if in.Tier != nil {
		tier = *in.Tier
	}
	if tier <= scopedom.TierPassive {
		return kept, nil
	}
	cg, ok := s.attributionGate.(ConstraintGate)
	if !ok {
		return nil, fmt.Errorf("%w: the port and path limit check is not wired", ErrDispatchGateUnavailable)
	}
	refused, err := cg.ConstraintRefused(ctx, in.TenantID, kept, tier, *in.Job)
	if err != nil {
		return nil, fmt.Errorf("port and path limit check failed, nothing dispatched: %w", err)
	}
	if len(refused) == 0 {
		return kept, nil
	}
	allowed := make([]string, 0, len(kept))
	for _, t := range kept {
		if reason, no := refused[t]; no {
			code := constraintCode(reason)
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Code: code, Reason: scopedom.RefusalMessages[code]})
			continue
		}
		allowed = append(allowed, t)
	}
	return allowed, nil
}

// constraintCode is the refusal code of a ConstraintRefused reason: the
// low-impact cap, the web-port cap of a name and the tier cap of an
// unclassified asset keep their own codes (RFC-054 §16); a port- or
// path-limited entry's reasons are constrained.
func constraintCode(reason string) string {
	switch reason {
	case scopedom.RefusalLowImpact, scopedom.RefusalWebPortsOnly, scopedom.RefusalTierExceeds:
		return reason
	}
	return scopedom.RefusalConstrained
}

// refuseOverTier moves every kept target the scope authority covers only
// below the probe's tier to Refused (tier_exceeds). A passive dispatch is
// not checked.
func (s *Service) refuseOverTier(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if in.PassiveOnly || len(kept) == 0 {
		return kept, nil
	}
	tier := scopedom.TierActive
	if in.Tier != nil {
		tier = *in.Tier
	}
	over, err := s.tierExceeded(ctx, in.TenantID, kept, tier)
	if err != nil {
		return nil, fmt.Errorf("tier check failed, nothing dispatched: %w", err)
	}
	if len(over) == 0 {
		return kept, nil
	}
	allowed := make([]string, 0, len(kept))
	for _, t := range kept {
		if _, no := over[t]; no {
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Code: scopedom.RefusalTierExceeds,
				Reason: scopedom.RefusalMessages[scopedom.RefusalTierExceeds]})
			continue
		}
		allowed = append(allowed, t)
	}
	return allowed, nil
}

// SystemPolicies are the platform policies that may dispatch work as the
// system (DispatchTargetsInput.SystemPolicy, command.DispatchGate): the
// managed_by values of the scans they carry their runs on.
var SystemPolicies = []string{string(scan.ManagedByCoverage), string(scan.ManagedByEnrichment), string(scan.ManagedByWebVerify)}

// ValidSystemPolicy reports whether p names a platform policy.
func ValidSystemPolicy(p string) bool { return slices.Contains(SystemPolicies, p) }

// refuseOutOfActScopeTargets moves every kept target the actor may not scan
// to Refused, when the input asks for the act-scope check. The caller scope
// seam of the gate: one call per dispatch, before any command exists.
func (s *Service) refuseOutOfActScopeTargets(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	system := in.SystemPolicy != ""
	if system && !ValidSystemPolicy(in.SystemPolicy) {
		return nil, fmt.Errorf("%w: unknown system policy %q", shared.ErrValidation, in.SystemPolicy)
	}
	if system && in.FallbackUser != nil {
		return nil, fmt.Errorf("%w: a system policy dispatch names no user", shared.ErrValidation)
	}
	if (!in.ActScope && !system) || len(kept) == 0 {
		return kept, nil
	}
	if s.actScope == nil {
		return nil, ErrActScopeUnavailable
	}
	check := actscope.Input{TenantID: in.TenantID, FallbackUser: in.FallbackUser, System: system, RequireActor: true}
	for _, t := range kept {
		a, ok := assetOf(in.Assets, t)
		if !ok || len(a.IDs) == 0 || !in.ActScopeAssetsByID {
			check.Targets = append(check.Targets, t)
		}
		for _, id := range a.IDs {
			if pid, err := shared.IDFromString(id); err == nil {
				check.AssetIDs = append(check.AssetIDs, pid)
			}
		}
	}
	d, err := s.actScope.Check(ctx, check)
	if err != nil {
		return nil, fmt.Errorf("act-scope check failed, nothing dispatched: %w", err)
	}
	allowed := make([]string, 0, len(kept))
	for _, t := range kept {
		if reason, no := d.RefusedTargets[t]; no {
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Reason: reason, Code: RefusalCodeForActReason(reason)})
			continue
		}
		if a, ok := assetOf(in.Assets, t); ok && anyRefused(a.IDs, d.RefusedAssets) {
			out.Refused = append(out.Refused, RefusedTarget{Target: t, Reason: actscope.ReasonOutOfDataScope, Code: scopedom.RefusalOutOfDataScope})
			continue
		}
		allowed = append(allowed, t)
	}
	return allowed, nil
}

func anyRefused(ids []string, refused map[shared.ID]bool) bool {
	for _, id := range ids {
		if pid, err := shared.IDFromString(id); err == nil && refused[pid] {
			return true
		}
	}
	return false
}

// assetKey is a target's key in folded Assets.
func assetKey(target string) string { return strings.ToLower(strings.TrimSpace(target)) }

// foldAssets keys Assets case-insensitively, once per gate call, so a lookup
// is one map read on a list of thousands. Keys that differ only in case name
// the same target: their ids and names are merged, so every asset behind it
// is checked.
func foldAssets(assets map[string]DispatchAsset) map[string]DispatchAsset {
	if len(assets) == 0 {
		return nil
	}
	out := make(map[string]DispatchAsset, len(assets))
	for k, a := range assets {
		key := assetKey(k)
		if prev, dup := out[key]; dup {
			a = DispatchAsset{
				IDs:       append(append([]string(nil), prev.IDs...), a.IDs...),
				AlsoMatch: append(append([]string(nil), prev.AlsoMatch...), a.AlsoMatch...),
			}
		}
		out[key] = a
	}
	return out
}

// assetOf finds the inventory asset behind a target in folded Assets
// (case-insensitive).
func assetOf(assets map[string]DispatchAsset, target string) (DispatchAsset, bool) {
	if len(assets) == 0 {
		return DispatchAsset{}, false
	}
	a, ok := assets[assetKey(target)]
	return a, ok
}

// lookupOnly reports whether the targets go to a job that only looks names
// up (its Job, else Tool and Capability): one rule for dispatch and claim.
func (in DispatchTargetsInput) lookupOnly() bool {
	if in.Job != nil {
		return in.Job.LookupOnly()
	}
	return scopedom.JobShape{Tool: in.Tool, Capability: in.Capability}.LookupOnly()
}

// routeDispatchTargets routes the kept targets over the tenant's zones and
// fills Allowed (and Refused for what cannot be routed).
func (s *Service) routeDispatchTargets(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) error {
	if len(kept) == 0 {
		return nil
	}
	zones, err := s.loadZones(ctx, in.TenantID)
	if err != nil {
		return err
	}
	if len(zones) == 0 {
		out.Allowed = kept
		return nil
	}
	var plan *scanzone.Plan
	if in.PinnedZoneID != nil {
		var pinned *scanzone.Zone
		for _, z := range zones {
			if z.ID == *in.PinnedZoneID {
				pinned = z
				break
			}
		}
		if pinned == nil {
			// The picked zone is gone: nothing is routed anywhere else.
			for _, t := range kept {
				out.Refused = append(out.Refused, RefusedTarget{Target: t,
					Reason: "the scan zone this scan picked no longer exists", Code: scopedom.RefusalZoneNone})
			}
			return nil
		}
		zones = []*scanzone.Zone{pinned}
		plan = s.zoneRouter(ctx, in.TenantID, zones, kept).LookupOnly(in.lookupOnly()).Plan(ctx, kept).RestrictTo(pinned)
	} else {
		plan = s.zoneRouter(ctx, in.TenantID, zones, kept).LookupOnly(in.lookupOnly()).Plan(ctx, kept)
	}
	// A sensor's private answer is never a scope grant: the address must not
	// be excluded nor rejected (vantage.go). Fail closed.
	vantageRefused, err := s.vantageScopeRefusals(ctx, in.TenantID, plan.Routes)
	if err != nil {
		return fmt.Errorf("nothing dispatched: %w", err)
	}
	var states map[shared.ID][]scanzone.ZoneSensorState
	if in.ZoneSensorTier != nil {
		if states, err = s.zoneSensorStates(ctx, in.TenantID, plan.ZoneOrder); err != nil {
			return err
		}
	}
	out.ZoneOf = make(map[string]*scanzone.Zone, len(kept))
	for _, r := range plan.Routes {
		if reason, no := vantageRefused[r.Target]; no {
			out.Refused = append(out.Refused, vantageRefusal(r.Target, reason))
			continue
		}
		if note := vantageNote(r); note != "" && !in.DryRun {
			s.logger.Info("target routed by a sensor's DNS answer", "tenant_id", in.TenantID.String(),
				"target", logger.SanitizeValue(r.Target), "note", note)
		}
		switch {
		case r.Zone == nil && !r.Unzoned:
			reason := r.Reason
			if reason == "" {
				reason = "no scan zone covers this target"
			}
			code := scopedom.RefusalZoneNone
			switch {
			case r.Unresolved:
				code = scopedom.RefusalUnresolved
			case r.Kind == scanzone.KindAmbiguousZone:
				code = scopedom.RefusalAmbiguousZone
			}
			out.Refused = append(out.Refused, RefusedTarget{Target: r.Target, Reason: reason, Code: code})
		case r.Zone != nil && len(r.Zone.SensorIDs) == 0:
			out.Refused = append(out.Refused, RefusedTarget{Target: r.Target,
				Reason: fmt.Sprintf("scan zone %q has no sensors assigned", r.Zone.Name), Code: scopedom.RefusalZoneNoSensor})
		case r.Zone != nil && in.SensorID != nil && !r.Zone.HasSensor(*in.SensorID):
			out.Refused = append(out.Refused, RefusedTarget{Target: r.Target,
				Reason: fmt.Sprintf("target is in scan zone %q and the pinned sensor is not assigned to it", r.Zone.Name), Code: scopedom.RefusalZoneSensorMismatch})
		default:
			// An unzoned target (r.Zone nil: public, no zone covers it) goes
			// to the tenant's sensors as before zones; there is no zone
			// whose sensors the readiness check could judge.
			if in.ZoneSensorTier != nil && r.Zone != nil {
				v := scanzone.JudgeZoneSensors(r.Zone, states[r.Zone.ID], scanzone.SensorNeed{
					Tier: *in.ZoneSensorTier, Private: scanzone.RoutePrivate(r), SensorID: in.SensorID})
				if v.Kind != "" {
					out.Refused = append(out.Refused, RefusedTarget{Target: r.Target, Reason: v.Reason,
						Code: zoneSensorRefusalCode(v.Kind), SensorID: v.SensorID.String()})
					continue
				}
			}
			out.Allowed = append(out.Allowed, r.Target)
			out.ZoneOf[r.Target] = r.Zone
		}
	}
	return nil
}

// zoneSensorRefusalCode is the refusal code of a zone readiness kind.
func zoneSensorRefusalCode(kind string) string {
	if kind == scanzone.KindZoneSensorNew {
		return scopedom.RefusalZoneSensorNew
	}
	return scopedom.RefusalZoneSensorNoPrivate
}

// dedupeTargets trims, drops empty entries and removes case-insensitive
// duplicates, keeping the first spelling and the input order.
func dedupeTargets(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
	}
	return out
}

// NameAddressReader maps names (lower-case) to the addresses the tenant's
// asset of that name resolves to (*postgres.AttributionRepository).
type NameAddressReader interface {
	AddressesOf(ctx context.Context, tenantID shared.ID, names []string) (map[string][]string, error)
}

// WithNameAddresses wires the resolution relations the exclusion match
// reads (resolvingExclusionValues). Without it, an exclusion of an address
// does not reach the names that resolve to it on a path that does not fill
// DispatchAsset.AlsoMatch itself.
func WithNameAddresses(r NameAddressReader) ServiceOption {
	return func(s *Service) { s.nameAddresses = r }
}

// exclusionAddressesOf are the addresses behind each name for the exclusion
// match: every one the inventory records for the asset of that name, by a
// link or on the asset, whatever its type (AddressesOf serves the web-port
// cap, which reads less).
func (s *Service) exclusionAddressesOf(ctx context.Context, tenantID shared.ID, names []string) (map[string][]string, error) {
	r, ok := s.nameAddresses.(scope.RecordedAddressReader)
	if !ok {
		return s.nameAddresses.AddressesOf(ctx, tenantID, names)
	}
	recorded, err := r.RecordedAddresses(ctx, tenantID, names, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(names))
	for _, a := range recorded {
		if !slices.Contains(out[a.Name], a.Address) {
			out[a.Name] = append(out[a.Name], a.Address)
		}
	}
	return out, nil
}

// maxExclusionAssetLookup bounds the ids of one asset lookup.
const maxExclusionAssetLookup = 5000

// resolvingExclusionValues are, per target, the extra values an exclusion is
// tested against so that excluding a dedicated address stops the names that
// resolve to it on every dispatch path, not only those that fill AlsoMatch:
// for a hostname target (also the host of host:port and URL targets) the
// addresses the tenant's inventory says the name resolves to; for an entry
// naming inventory assets, what a probe of each asset reaches
// (AssetTargetResolver). Shared front ends never propagate
// (scope.PropagatingAddresses). Lookups are batched, tenant-scoped, and a
// failed lookup is an error (fail closed). Unwired readers add nothing.
func (s *Service) resolvingExclusionValues(ctx context.Context, in DispatchTargetsInput, targets []string) (map[string][]string, error) {
	out := map[string][]string{}
	if s.nameAddresses != nil {
		hostOf := make(map[string]string, len(targets))
		var hosts []string
		seen := map[string]bool{}
		for _, t := range targets {
			h := scopeauth.Host(t)
			if h == "" {
				continue
			}
			hostOf[t] = h
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
		if len(hosts) > 0 {
			addrsOf, err := s.exclusionAddressesOf(ctx, in.TenantID, hosts)
			if err != nil {
				return nil, fmt.Errorf("scope exclusion check failed, nothing dispatched: addresses behind names: %w", err)
			}
			for t, h := range hostOf {
				if addrs := scope.PropagatingAddresses(addrsOf[h]); len(addrs) > 0 {
					out[t] = append(out[t], addrs...)
				}
			}
		}
	}
	resolver, ok := s.attributionGate.(AssetTargetResolver)
	if !ok {
		return out, nil
	}
	idsOf := map[string][]shared.ID{}
	var all []shared.ID
	dup := map[shared.ID]bool{}
	for _, t := range targets {
		a, ok := assetOf(in.Assets, t)
		if !ok {
			continue
		}
		for _, raw := range a.IDs {
			id, err := shared.IDFromString(raw)
			if err != nil || id.IsZero() {
				continue // the ownership gate refuses a malformed id
			}
			idsOf[t] = append(idsOf[t], id)
			if !dup[id] {
				dup[id] = true
				all = append(all, id)
			}
		}
	}
	named := map[shared.ID][]string{}
	for i := 0; i < len(all); i += maxExclusionAssetLookup {
		end := min(i+maxExclusionAssetLookup, len(all))
		m, err := resolver.AssetTargets(ctx, in.TenantID, all[i:end])
		if err != nil {
			return nil, fmt.Errorf("scope exclusion check failed, nothing dispatched: asset values: %w", err)
		}
		for id, v := range m {
			named[id] = v
		}
	}
	for t, ids := range idsOf {
		for _, id := range ids {
			out[t] = append(out[t], named[id]...)
		}
	}
	return out, nil
}
