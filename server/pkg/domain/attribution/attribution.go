// Package attribution decides whether an internet-facing asset belongs to the
// tenant, from typed evidence (RFC-036 §6.4, owner decision O4).
//
// Confidence is the noisy-OR of the positive evidence weights, discounted by
// the negative ones: c = (1 − Π(1 − w⁺)) · Π(1 − w⁻), shown as 0–100. An asset
// is auto-confirmed only when at least one strong rule fired and c ≥ 90;
// otherwise it is discovered (c ≥ 50) or stays a candidate.
//
// Inventory first (research/124, RFC-054 §15): a discovered asset is in the
// inventory at once and gets passive checks only, unless an active scope
// entry covers it. Inventory membership never authorizes active probes;
// scope entries do. A tenant that keeps the review gate
// (scope.review_before_inventory) stores needs_review instead, outside the
// inventory.
//
// An asset with no attribution record is a legacy asset. For the inventory
// and the review queue it counts as confirmed. For active scanning it does
// not by itself: an internet-facing asset without a record is probed only
// inside an active scope target or under a seed (StateUnattributed).
package attribution

import (
	"fmt"
	"math"
	"slices"
	"sort"
)

// State is an asset's attribution state.
type State string

const (
	// StateConfirmed: the tenant's, and active checks within its tier may run.
	StateConfirmed State = "confirmed"
	// StateDiscovered: found by the tenant's discovery (a scan, CT logs)
	// and in the inventory, but nobody and no permanent scope entry said it
	// is the tenant's. Written by automation only. Passive only, unless an
	// active scope entry covers it (the entry is the authority).
	StateDiscovered State = "discovered"
	// StateNeedsReview: probably the tenant's; a human decides before it
	// joins the inventory. Written instead of discovered when the tenant
	// keeps the review gate, or set by a person. Passive only.
	StateNeedsReview State = "needs_review"
	// StateCandidate: weak evidence; hidden unless filtered for. Passive only.
	StateCandidate State = "candidate"
	// StateDependency: the tenant's name on someone else's infrastructure
	// (CDN, SaaS). Passive checks and the takeover check only.
	StateDependency State = "dependency"
	// StateMonitorOnly: watched passively by decision.
	StateMonitorOnly State = "monitor_only"
	// StateRejected: not the tenant's.
	StateRejected State = "rejected"
)

// Valid reports whether s is a known state.
func (s State) Valid() bool {
	switch s {
	case StateConfirmed, StateDiscovered, StateNeedsReview, StateCandidate, StateDependency, StateMonitorOnly, StateRejected:
		return true
	}
	return false
}

// Automatic reports whether automation may store s as a decision of its own
// (a person's decisions are the other states).
func (s State) Automatic() bool {
	switch s {
	case StateConfirmed, StateDiscovered, StateNeedsReview, StateCandidate:
		return true
	}
	return false
}

// AutomaticAllowed reports whether automation may store this decision: an
// automatic state, or the provider-shared record of a published shared
// front-end address (StateDependency with RuleProviderSharedFrontEnd).
func (d Decision) AutomaticAllowed() bool {
	return d.State.Automatic() || (d.State == StateDependency && d.Reason == RuleProviderSharedFrontEnd)
}

// StateUnattributed is never stored: it is the active-scan gate's answer for
// an internet-facing asset with no attribution record that is neither inside
// an active scope target nor at or under one of the tenant's root-domain
// seeds or verified domains. Nobody has said it is the tenant's, so it is
// not probed until a person confirms it or a scope target covers it.
const StateUnattributed State = "unattributed"

// StateOutOfScope is never stored either: the active-scan gate's answer for
// an internet-facing asset whose record is confirmed but that no active scope
// entry of the tenant covers (RFC-054
// §4.2). Confirmation records ownership; it does not authorize active probes
// by itself. The asset, its history and findings stay.
const StateOutOfScope State = "out_of_scope"

// StatePlatformDenied is never stored either: the platform's guardrails
// refuse the target (deny list, RFC-054 §8.2). No tenant setting changes it.
const StatePlatformDenied State = "platform_denied"

// StateWildcardOnly is never stored either: the active-scan gate's answer
// for a name that resolves only through a wildcard DNS record (a resolution
// with the wildcard-DNS filter on did not report it), and for a service or
// URL on such a host. It stays in the inventory and is watched passively
// until a person confirms it or a filtered resolution reports it (RFC-088
// decision A4).
const StateWildcardOnly State = "wildcard_only"

// StateGuardrailed is not stored either: the active-scan gate's answer for
// an asset no scope entry covers that a platform guardrail keeps passive
// (RFC-054 §16): a shared, CDN or cloud network the organization does not
// own, a network nothing is known about, shared hosting, or a name under
// none of the organization's domains.
const StateGuardrailed State = "guardrailed"

// StateProviderHeld is not stored either: the active-scan gate's answer for
// an address only scope entries on a provider's shared front end cover,
// while the organization holds such entries until a person answers them on
// the Scope page (tenant scope setting hold_provider_entries, research/531
// D3). The address is the provider's, shared with its other customers; it
// is watched passively until the entry is moved out of scope or kept.
const StateProviderHeld State = "provider_held"

// AllowsActiveChecks reports whether a recorded state lets a sensor touch an
// asset (RFC-036 §6.3 active_allowed: confirmed only). The empty state (no
// record) answers true here only as far as the record goes: the active-scan
// gate (internal/app/easm ActiveGate) then also requires an internet-facing
// asset without a record to sit inside a scope target or under a seed.
func (s State) AllowsActiveChecks() bool {
	return s == "" || s == StateConfirmed
}

// rank orders the automatic states so a re-evaluation only ever raises one.
func (s State) rank() int {
	switch s {
	case StateCandidate:
		return 1
	case StateNeedsReview, StateDiscovered:
		return 2
	case StateConfirmed:
		return 3
	}
	return 0
}

// Rule is a typed reason to believe (or doubt) that an asset is the tenant's.
type Rule string

// Rules of the starting table (RFC-036 §6.4). Only the rules something
// produces today are listed; the rest arrive with their collectors.
const (
	// RuleVerifiedRoot: the name is at or below a domain the tenant proved it
	// controls with a DNS TXT record.
	RuleVerifiedRoot Rule = "fqdn_under_verified_root"
	// RuleAssertedRoot: the name is below a domain the tenant listed (a domain
	// asset or a scope target) but did not verify.
	RuleAssertedRoot Rule = "fqdn_under_asserted_root"
	// RuleTenantScanned: the tenant scanned the asset itself: it was one of
	// the targets the tenant gave the scan (research/22 E7).
	RuleTenantScanned Rule = "tenant_scanned"
	// RuleScanDiscovered: the tenant's own scan found the name while scanning
	// something else (a subfinder child, a resolved address, a root domain
	// named in a result). Medium: it brings a name into the inventory as
	// discovered, and never confirms one on its own (research/22 E7).
	RuleScanDiscovered Rule = "tenant_scan_discovered"
	// RuleProviderSharedFrontEnd: an address a scan found inside a range a
	// provider publishes for a front end many organizations share
	// (edgeaddr.SharedFrontEnd). It is recorded as the provider's
	// (StateDependency), never as the tenant's own internet-facing asset;
	// the names that resolve to it stay the tenant's.
	RuleProviderSharedFrontEnd Rule = "provider_shared_front_end"
	// RuleMatchesScopeTarget: an active, permanent scope target of the
	// tenant (or a root-domain seed) covers the name; an IP address only
	// through an IP, range or CIDR entry that contains it. A declared scope
	// entry is an intentional ownership claim, so it confirms (RFC-054 §4.3).
	RuleMatchesScopeTarget Rule = "matches_scope_target"
	// RuleCertificateSAN: the name is a subject alternative name (or the
	// subject CN) of a TLS certificate a report put in the tenant's
	// inventory, and it sits below one of the tenant's domain roots. Weak:
	// anyone can mint a certificate with any names, so it only proposes the
	// name as a candidate and never confirms or scopes it on its own.
	RuleCertificateSAN Rule = "certificate_san"
	// RuleEdgeReported: an edge sensor of the tenant reported the asset from
	// outside the network (RFC-159). Medium, like a name the tenant's own
	// scan discovered: it brings the name in as a candidate and never
	// confirms one on its own (no strong rule).
	RuleEdgeReported Rule = "edge_reported"
)

// Class is the strength class of a rule.
type Class string

const (
	ClassStrong Class = "strong"
	ClassMedium Class = "medium"
	ClassWeak   Class = "weak"
)

type ruleDef struct {
	weight float64 // negative for evidence against
	class  Class
}

var rules = map[Rule]ruleDef{
	RuleVerifiedRoot:       {0.99, ClassStrong},
	RuleMatchesScopeTarget: {0.99, ClassStrong},
	RuleTenantScanned:      {0.95, ClassStrong},
	RuleAssertedRoot:       {0.85, ClassMedium},
	RuleScanDiscovered:     {0.60, ClassMedium},
	RuleEdgeReported:       {0.60, ClassMedium},
	RuleCertificateSAN:     {0.40, ClassWeak},
}

// Weight returns the base weight and class of a rule.
func Weight(r Rule) (float64, Class, error) {
	d, ok := rules[r]
	if !ok {
		return 0, "", fmt.Errorf("unknown attribution rule %q", r)
	}
	return d.weight, d.class, nil
}

// AutoConfirmThreshold is O4's bar: at least one strong rule and c ≥ 90.
const AutoConfirmThreshold = 90

// ReviewThreshold separates needs_review (stored as discovered unless the
// tenant keeps the review gate) from candidate.
const ReviewThreshold = 50

// Decision is the outcome of evaluating an asset's evidence.
type Decision struct {
	State      State
	Confidence int  // 0–100
	Reason     Rule // the strongest positive rule
}

// Evaluate computes confidence and state from the rules that fired. Each rule
// counts once, however many times it was observed: a second sighting of the
// same fact is not new evidence.
func Evaluate(fired []Rule) (Decision, error) {
	seen := map[Rule]bool{}
	pos, neg := 1.0, 1.0
	strong := false
	var reason Rule
	best := -1.0
	ordered := append([]Rule(nil), fired...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, r := range ordered {
		if seen[r] {
			continue
		}
		seen[r] = true
		d, ok := rules[r]
		if !ok {
			return Decision{}, fmt.Errorf("unknown attribution rule %q", r)
		}
		if d.weight >= 0 {
			pos *= 1 - d.weight
			if d.class == ClassStrong {
				strong = true
			}
			if d.weight > best {
				best, reason = d.weight, r
			}
		} else {
			neg *= 1 + d.weight
		}
	}
	c := int(math.Floor((1-pos)*neg*100 + 1e-9))
	dec := Decision{Confidence: c, Reason: reason}
	switch {
	case strong && c >= AutoConfirmThreshold:
		dec.State = StateConfirmed
	case c >= ReviewThreshold:
		dec.State = StateNeedsReview
	default:
		dec.State = StateCandidate
	}
	return dec, nil
}

// Merge decides the state to store given the current record (if any) and a
// fresh automatic decision:
//
//   - a human decision is never overridden by automation;
//   - automation only raises the state (candidate → needs_review or
//     discovered → confirmed), never lowers it, so new weak evidence cannot
//     demote a confirmed asset; confidence follows the evidence. A stored
//     discovered record stays discovered when the fresh decision is
//     needs_review (the same rank: it is already in the inventory);
//   - dependency / monitor_only / rejected are only ever set by a human.
func Merge(current *Record, fresh Decision) Decision {
	if current == nil {
		return fresh
	}
	if current.HumanDecided {
		return Decision{State: current.State, Confidence: fresh.Confidence, Reason: current.Reason}
	}
	if current.State.rank() > fresh.State.rank() {
		return Decision{State: current.State, Confidence: max(fresh.Confidence, current.Confidence), Reason: current.Reason}
	}
	if current.State == StateDiscovered && fresh.State == StateNeedsReview {
		fresh.State = StateDiscovered
	}
	return fresh
}

// Record is the stored attribution of one asset.
type Record struct {
	State        State
	Confidence   int
	Reason       Rule
	HumanDecided bool
	// FollowsHost is the asset id of the host this child (a service, a
	// certificate, a web endpoint) follows: its automatic state is the
	// host's. Empty when it follows nobody.
	FollowsHost string
}

// Evidence is one typed observation supporting (or contradicting) that an
// asset is the tenant's. Technique is how it was found (ADR-004: technique,
// not channel), Source the collector or sensor run that saw it.
type Evidence struct {
	AssetID   string
	Rule      Rule
	Technique string
	Source    string
	Weight    float64
	Observed  map[string]any
}

// InInventory reports whether an asset with this recorded state is in the
// inventory (RFC-054 §4.4, §15): confirmed, discovered, dependency,
// monitor_only, or no record (""). The review queue (needs_review,
// candidate) and rejected assets are not. Every list uses this one
// definition (FilterApproved is the same set as an asset-list filter).
func InInventory(s State) bool {
	return s == StateDiscovered || Attributed(s)
}

// Attributed reports whether an asset with this recorded state is the
// organization's by its own word or its scope entries: InInventory without
// discovered (FilterAttributed). Metrics, the CT watch list and other
// places where a discovered third-party name must not count use it.
func Attributed(s State) bool {
	switch s {
	case "", StateConfirmed, StateDependency, StateMonitorOnly:
		return true
	}
	return false
}

// Filter values accepted by the asset list (?attribution=) besides the
// states. Unrecorded matches assets with no attribution record (legacy:
// in the inventory before EASM, counted as confirmed). Unconfirmed is the
// review queue (needs_review and candidate). Approved is what the default
// inventory shows: confirmed (recorded or legacy), discovered, dependency
// and monitor_only; it leaves out the review queue and rejected assets.
// Attributed is Approved without discovered.
const (
	FilterUnrecorded  = "unknown"
	FilterUnconfirmed = "unconfirmed"
	FilterApproved    = "approved"
	FilterAttributed  = "attributed"
	// FilterAll asks for every asset whatever its attribution (no filter;
	// research/22 P0-12: the web "Show all" sends it).
	FilterAll = "all"
	// FilterProviderAddress is the provider addresses (IsProviderAddress):
	// left out of Approved and Attributed, listed on their own.
	FilterProviderAddress = "provider_address"
)

// IsProviderAddress reports whether a stored record is a provider's shared
// address (research/531 D6): an address inside a range a provider publishes
// for infrastructure many organizations share, recorded as the provider's
// by automation (dependency, RuleProviderSharedFrontEnd). It is third-party
// infrastructure: out of the default inventory and of its totals, listed
// under its own filter. A person's decision on it (another reason) makes it
// an ordinary record again.
func IsProviderAddress(r Record) bool {
	return r.State == StateDependency && r.Reason == RuleProviderSharedFrontEnd
}

// ProviderAddressSQL is the SQL test of IsProviderAddress on an
// asset_attributions alias.
func ProviderAddressSQL(alias string) string {
	return "(" + alias + ".state = 'dependency' AND " + alias + ".reason = '" + string(RuleProviderSharedFrontEnd) + "')"
}

// AttributedSQL keeps the attributed inventory (Attributed, without the
// provider addresses) for an asset id column: not discovered by automation
// without anyone's claim, not in the review queue and not rejected. A NULL
// column passes. The result starts with " AND ".
func AttributedSQL(col string) string {
	return " AND NOT EXISTS (SELECT 1 FROM asset_attributions iv WHERE iv.asset_id = " + col +
		" AND (iv.state IN ('discovered', 'needs_review', 'candidate', 'rejected') OR " + ProviderAddressSQL("iv") + "))"
}

// StateFilter is a parsed attribution filter: the stored states to match,
// and whether an asset with no record matches too. ProviderAddresses also
// matches the provider addresses; NoProviderAddresses leaves them out of
// whatever the states match (Approved and Attributed set it).
type StateFilter struct {
	States              []State
	Unrecorded          bool
	ProviderAddresses   bool
	NoProviderAddresses bool
}

// Matches reports whether a stored record ("" state = no record) is in the
// filter's population.
func (f StateFilter) Matches(r Record) bool {
	provider := IsProviderAddress(r)
	if provider && f.ProviderAddresses {
		return true
	}
	if provider && f.NoProviderAddresses {
		return false
	}
	if r.State == "" {
		return f.Unrecorded
	}
	return slices.Contains(f.States, r.State)
}

// ParseFilter expands ?attribution= values into a StateFilter. confirmed
// includes unrecorded assets, matching how the attribution API reports them.
// An empty input returns ok=false (no filter). An unknown value is an error.
func ParseFilter(values []string) (StateFilter, bool, error) {
	var f StateFilter
	seen := map[State]bool{}
	add := func(states ...State) {
		for _, s := range states {
			if !seen[s] {
				seen[s] = true
				f.States = append(f.States, s)
			}
		}
	}
	given, excludeProviders := false, false
	for _, v := range values {
		switch v {
		case "":
			continue
		case FilterAll:
			return StateFilter{}, false, nil
		case FilterUnrecorded:
			f.Unrecorded = true
		case FilterUnconfirmed:
			add(StateNeedsReview, StateCandidate)
		case FilterApproved:
			add(StateConfirmed, StateDiscovered, StateDependency, StateMonitorOnly)
			f.Unrecorded = true
			excludeProviders = true
		case FilterAttributed:
			add(StateConfirmed, StateDependency, StateMonitorOnly)
			f.Unrecorded = true
			excludeProviders = true
		case FilterProviderAddress:
			f.ProviderAddresses = true
		default:
			s := State(v)
			if !s.Valid() {
				return StateFilter{}, false, fmt.Errorf("unknown attribution filter %q", v)
			}
			add(s)
			if s == StateConfirmed {
				f.Unrecorded = true
			}
		}
		given = true
	}
	sort.Slice(f.States, func(i, j int) bool { return f.States[i] < f.States[j] })
	// Asking for the provider addresses by name lists them beside the rest.
	f.NoProviderAddresses = excludeProviders && !f.ProviderAddresses
	return f, given, nil
}
