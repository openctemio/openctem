package scope

// Structured refusal reasons (RFC-054 §6.5): every target the active-probe
// gate refuses carries a code, the caller's own rule that refused it (never
// another tenant's, never platform-policy detail) and the fixes that would
// let it through. A fix names the permission it needs; the API filters fixes
// for the caller where it knows the caller, and the client shows only what
// the viewer may do.

import (
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Refusal codes.
const (
	RefusalInvalidTarget = "invalid_target"
	// RefusalNotOneTarget: the text is not one target (onetarget.Of).
	RefusalNotOneTarget = "not_one_target"
	RefusalDenyList     = "deny_list"
	RefusalExcluded     = "excluded"
	RefusalRejected     = "rejected"
	RefusalNeedsReview  = "needs_review"
	RefusalCandidate    = "candidate"
	RefusalDependency   = "dependency"
	RefusalMonitorOnly  = "monitor_only"
	RefusalWildcardOnly = "wildcard_only"
	// RefusalProviderAddress: only scope entries on a provider's shared
	// addresses cover the target, and the organization holds them until a
	// person answers them on the Scope page (research/531 D3).
	RefusalProviderAddress = "provider_address"
	RefusalNoEntry         = "no_entry"
	RefusalEntryPending    = "entry_pending"
	RefusalEntryExpired    = "entry_expired"
	RefusalEntryInactive   = "entry_inactive"
	RefusalTierExceeds     = "tier_exceeds"
	RefusalProofRequired   = "proof_required"
	// RefusalProgramPlatform: only bug-bounty program entries cover the
	// target, and platform sensors never probe those (RFC-065 §8).
	RefusalProgramPlatform = "program_platform"
	RefusalOutOfDataScope  = "out_of_data_scope"
	RefusalNotAnAsset      = "not_an_asset"
	RefusalZoneNone        = "zone_none"
	// RefusalUnresolved: a hostname with no DNS answer from the platform nor
	// from any of the tenant's sensors (vantage answers). It
	// cannot be routed to a scan zone, so it is refused on its own, apart
	// from a private address no zone covers.
	RefusalUnresolved         = "unresolved"
	RefusalZoneNoSensor       = "zone_no_sensor"
	RefusalZoneSensorMismatch = "zone_sensor_mismatch"
	// RefusalZoneSensorNew: every sensor of the target's zone is New
	// (passive work only) and the job is above T0 (research 466 g).
	RefusalZoneSensorNew = "zone_sensor_new"
	// RefusalZoneSensorNoPrivate: the target is private and every sensor of
	// its zone says its host does not allow private targets.
	RefusalZoneSensorNoPrivate = "zone_sensor_no_private"
	// RefusalAmbiguousZone: zones with different sensors hold the target at
	// the same width (sites that reuse a range); the scan must pick its
	// zone (research 466 D9).
	RefusalAmbiguousZone = "ambiguous_zone"
	// RefusalVantageOutOfScope: a sensor resolves the name to a private
	// address the organization excluded or rejected.
	RefusalVantageOutOfScope = "vantage_out_of_scope"
	// RefusalConstrained: only port- or path-limited entries cover the
	// target and the job could reach other ports or paths (RFC-065 §16.8).
	RefusalConstrained = "constrained"
	// RefusalGuardrailed: no scope entry covers the asset and a platform
	// guardrail keeps it passive (a shared, CDN or cloud network the
	// organization does not own, a network nothing is known about, shared
	// hosting, a name under none of the organization's domains; RFC-054
	// §16). The exact scope entry makes it scannable.
	RefusalGuardrailed = "guardrailed"
	// RefusalLowImpact: no scope entry covers the asset, so active jobs on
	// it stay inside the low-impact profile (LowImpactRefusal), and this one
	// does not.
	RefusalLowImpact = "low_impact"
	// RefusalWebPortsOnly: a port scan of a name reaches only the web ports
	// while an address it resolves to may not be probed on its own (or
	// nothing is known about its addresses).
	RefusalWebPortsOnly = "web_ports_only"
)

// Fix actions.
const (
	FixAddEntry         = "add_entry"
	FixAllowTemporarily = "allow_temporarily"
	FixRequestAccess    = "request_access"
	FixApproveEntry     = "approve_entry"
	FixRenewEntry       = "renew_entry"
	FixActivateEntry    = "activate_entry"
	FixRemoveExclusion  = "remove_exclusion"
	FixReviewAsset      = "review_asset"
	FixVerifyDomain     = "verify_domain"
	FixUseTenantSensor  = "use_tenant_sensor"
	FixAddZone          = "add_zone"
	FixContactSupport   = "contact_support"
	FixRaiseTier        = "raise_tier"
	// FixTrustSensor promotes the sensor (ID) to Trusted.
	FixTrustSensor = "trust_sensor"
	// FixAllowPrivateTargets is the host owner's step: set the sensor's
	// private-range switch on its host (ID: the sensor).
	FixAllowPrivateTargets = "allow_private_targets"
	// FixPickZone: choose the scan's zone (site) in the scan form.
	FixPickZone = "pick_zone"
)

// Permissions fixes need (strings, so the domain does not import RBAC).
const (
	permScopeApprove   = "attack_surface:scope:approve"
	permScopeWrite     = "attack_surface:scope:write"
	permExclApprove    = "attack_surface:scope:exclusions:approve"
	permAssetsWrite    = "assets:write"
	permScanZonesWrite = "sensors:zones:write"
	permSensorsWiden   = "sensors:grant:widen"
)

// Fix is one action that would let a refused target through.
type Fix struct {
	Action     string `json:"action"`
	Pattern    string `json:"pattern,omitempty"`
	TargetType string `json:"target_type,omitempty"`
	Days       int    `json:"days,omitempty"`
	ID         string `json:"id,omitempty"`
	Domain     string `json:"domain,omitempty"`
	// Tier is the tier the probe needs (raise_tier, allow_temporarily for a
	// tier_exceeds refusal): t1 or t2.
	Tier string `json:"tier,omitempty"`
	// Requires is the permission the action needs ("" = anyone who could scan).
	Requires string `json:"requires,omitempty"`
}

// RuleRef is the caller's own rule that refused a target, or platform policy
// (Kind platform_policy, nothing else).
type RuleRef struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	// PathUnreadable: the target is a URL on the host of this URL exclusion,
	// excluded because its path cannot be read, not because the entry names it.
	PathUnreadable bool `json:"path_unreadable,omitempty"`
	// ResolvedName: the target is an address, left out because an excluded
	// name resolves to it: the exclusion's own name, or its wildcard (never a
	// name under it, which the reader may not be allowed to see). ResolvedAt
	// is when the link was last seen.
	ResolvedName string     `json:"resolved_name,omitempty"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
	// OtherName: the exclusion holds another name of the asset. With
	// ResolvedName, of an asset that has the address.
	OtherName OtherNameKind `json:"other_name,omitempty"`
	// KnownAs is that other name, only for a target that names the asset.
	// Pattern, ID and KnownAs are for a reader who may see the exclusion and
	// the asset; for anyone else, WithoutNames.
	KnownAs string `json:"known_as,omitempty"`
	// OtherSite: the exclusion covers another site (scheme and port) of the
	// target's host, and the tool cannot be kept to the target's own site.
	OtherSite bool `json:"other_site,omitempty"`
}

// HidesNames reports whether the exclusion does not name the target itself, so
// that its id and pattern are only for a reader who may see exclusions.
func (r RuleRef) HidesNames() bool { return r.OtherName != "" || r.OtherSite }

// WithoutNames is the rule for a reader who may not see the exclusion or the
// asset it is about: that another name or another site is excluded, and no name.
func (r RuleRef) WithoutNames() RuleRef {
	return RuleRef{Kind: r.Kind, OtherName: r.OtherName, OtherSite: r.OtherSite}
}

// otherSiteText is why a target is left out by the exclusion of another site
// of its host.
const otherSiteText = "part of its host is excluded, and this tool cannot be kept out of that part"

// ResolvedText says why a target is left out by an exclusion that does not
// name it: an address by the exclusion of a name, an asset by the exclusion of
// another name it has, or a site by the exclusion of another site of its host
// ("" for any other rule). It goes into texts whose
// reader is not known, so it does not say which other name.
func (r RuleRef) ResolvedText() string {
	if r.OtherSite {
		return otherSiteText
	}
	if r.ResolvedName == "" {
		if r.OtherName == "" {
			return ""
		}
		return "another name of this asset is excluded"
	}
	seen := ""
	if r.ResolvedAt != nil {
		seen = " (last seen on " + r.ResolvedAt.UTC().Format(time.DateOnly) + ")"
	}
	if r.OtherName != "" {
		return "another name of an asset with this address is excluded" + seen
	}
	name := r.ResolvedName
	if strings.HasPrefix(name, "*") {
		name = "a name under " + name
	}
	return name + " is excluded and resolves to this address" + seen
}

// messageUnreadablePath replaces the message of RefusalExcluded for a rule
// with PathUnreadable.
const messageUnreadablePath = "The path of this URL cannot be read (a broken % code), and its host has a URL exclusion, so it is not scanned. Correct the URL."

// Rule kinds.
const (
	RuleExclusion      = "exclusion"
	RuleScopeTarget    = "scope_target"
	RuleTombstone      = "tombstone"
	RuleAsset          = "asset"
	RulePlatformPolicy = "platform_policy"
)

// RefusalMessages are the messages shown with each code.
var RefusalMessages = map[string]string{
	RefusalInvalidTarget:       "Not a valid scan target here (malformed, loopback, link-local or metadata address).",
	RefusalNotOneTarget:        "Write one target per entry: an address, range, name or URL, without a comma or a space in its host or port.",
	RefusalDenyList:            "The platform does not allow this target.",
	RefusalExcluded:            "An active scope exclusion covers this target.",
	RefusalRejected:            "Your organization marked this name, or a name above it, as not yours.",
	RefusalNeedsReview:         "This asset's ownership is waiting for review.",
	RefusalCandidate:           "This asset is a discovery candidate; its ownership is not confirmed.",
	RefusalDependency:          "This name runs on third-party infrastructure; only passive and takeover checks apply.",
	RefusalMonitorOnly:         "This asset is watched passively only.",
	RefusalWildcardOnly:        "This name resolves only through a wildcard DNS record; it is watched passively until a person confirms it or it resolves without the wildcard.",
	RefusalNoEntry:             "No scope entry covers this target.",
	RefusalProviderAddress:     "This address is a provider's shared infrastructure, used by its other customers too. Your organization holds such scope entries until someone answers them on the Scope page (move out of scope or keep scanning).",
	RefusalEntryPending:        "The scope entry that covers this target is waiting for approval.",
	RefusalEntryExpired:        "The scope entry that covered this target has expired.",
	RefusalEntryInactive:       "The scope entry that covers this target is deactivated.",
	RefusalTierExceeds:         "The scope entries covering this target do not allow this probe's tier.",
	RefusalProofRequired:       "This probe needs a verified domain of your organization.",
	RefusalProgramPlatform:     "Platform sensors never probe bug-bounty program targets; use your own sensors.",
	RefusalOutOfDataScope:      "This asset is outside your data scope.",
	RefusalNotAnAsset:          "You may scan only assets in your data scope.",
	RefusalZoneNone:            "No scan zone covers this private target.",
	RefusalUnresolved:          "This name does not resolve in DNS from the platform or from any of your sensors. Fix its DNS record, run a resolve step on a sensor that can resolve it, or scan its address.",
	RefusalVantageOutOfScope:   "A sensor resolves this name to a private address your organization excluded or rejected; it is not scanned.",
	RefusalZoneNoSensor:        "The scan zone of this target has no sensors.",
	RefusalZoneSensorMismatch:  "The chosen sensor is not in this target's scan zone.",
	RefusalAmbiguousZone:       "More than one scan zone holds this target with different sensors (different sites using the same range). Pick the zone for this scan.",
	RefusalZoneSensorNew:       "Every sensor of this target's scan zone is New and runs passive checks only. Trust a sensor of the zone to run this scan.",
	RefusalZoneSensorNoPrivate: "No sensor of this target's scan zone allows private targets on its host. On the sensor's host, run: sudo touch /etc/openctem/allow-private (an older sensor: set SENSOR_ALLOW_PRIVATE_TARGETS=1 and restart it).",
	RefusalConstrained:         "The scope entries covering this target are limited to some ports or a path, and this job could reach others.",
	RefusalGuardrailed:         "No scope entry covers this asset and a platform guardrail keeps it passive (shared or unknown network, shared hosting, or a name outside your domains). Add its exact scope entry to scan it.",
	RefusalLowImpact:           "No scope entry covers this asset, so it gets low-impact checks only, and this job goes beyond them. Add it to scope for the full scan.",
	RefusalWebPortsOnly:        "An address this name resolves to is not in scope, so a port scan of the name reaches only the web ports. Add the address to scope for a full port scan.",
}

// Refusal is one refused target, as every API refusal and the dry run carry it.
type Refusal struct {
	Target  string   `json:"target"`
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Rule    *RuleRef `json:"rule,omitempty"`
	Fixes   []Fix    `json:"fixes,omitempty"`
}

// NewRefusal builds the refusal for a code, with its message and fixes.
func NewRefusal(target, code string, rule *RuleRef, oneOffDays int) Refusal {
	r := Refusal{Target: target, Code: code, Message: RefusalMessages[code], Rule: rule, Fixes: FixesFor(code, target, rule, oneOffDays)}
	if code == RefusalExcluded && rule != nil && rule.PathUnreadable {
		r.Message, r.Fixes = messageUnreadablePath, nil // removing the entry is not the fix
	}
	if code == RefusalExcluded && rule != nil && rule.ResolvedText() != "" {
		r.Message = "Not scanned: " + rule.ResolvedText() + "."
	}
	if rule != nil && rule.HidesNames() {
		// Who reads a refusal is not known here.
		general := rule.WithoutNames()
		r.Rule, r.Fixes = &general, FixesFor(code, target, &general, oneOffDays)
	}
	return r
}

// NewTierRefusal refuses a target whose covering entries allow a lower tier
// than the probe's (tier_exceeds). rule is the covering entry with the
// highest ceiling (nil when the caller could not name it).
func NewTierRefusal(target string, rule *RuleRef, tier Tier, oneOffDays int) Refusal {
	r := NewRefusal(target, RefusalTierExceeds, rule, oneOffDays)
	for i := range r.Fixes {
		r.Fixes[i].Tier = tier.String()
	}
	return r
}

// FixesFor lists the fixes for a refusal of target (oneOffDays: the one-off
// default; 0 = 7).
func FixesFor(code, target string, rule *RuleRef, oneOffDays int) []Fix {
	if oneOffDays <= 0 {
		oneOffDays = DefaultOneOffDays
	}
	host, typ := suggestTarget(target)
	id := ""
	if rule != nil {
		id = rule.ID
	}
	switch code {
	case RefusalGuardrailed, RefusalLowImpact, RefusalWebPortsOnly:
		// The exact entry: never a wildcard for an asset a guardrail holds.
		if host == "" {
			return nil
		}
		return []Fix{{Action: FixAddEntry, Pattern: host, TargetType: typ, Requires: permScopeApprove}}
	case RefusalNoEntry, RefusalNotAnAsset:

		var out []Fix
		if host != "" {
			out = append(out,
				Fix{Action: FixAllowTemporarily, Pattern: host, TargetType: typ, Days: oneOffDays, Requires: permScopeApprove},
				Fix{Action: FixRequestAccess, Pattern: host, TargetType: typ, Days: oneOffDays, Requires: permScopeWrite})
			if typ == string(TargetTypeDomain) {
				if root := registrable(host); root != "" {
					out = append(out, Fix{Action: FixAddEntry, Pattern: "*." + root, TargetType: typ, Requires: permScopeApprove})
				}
			} else {
				out = append(out, Fix{Action: FixAddEntry, Pattern: host, TargetType: typ, Requires: permScopeApprove})
			}
		}
		return out
	case RefusalEntryPending:
		return []Fix{{Action: FixApproveEntry, ID: id, Requires: permScopeApprove}}
	case RefusalEntryExpired:
		return []Fix{
			{Action: FixRenewEntry, ID: id, Days: oneOffDays, Requires: permScopeApprove},
			{Action: FixRequestAccess, Pattern: host, TargetType: typ, Days: oneOffDays, Requires: permScopeWrite},
		}
	case RefusalEntryInactive:
		return []Fix{{Action: FixActivateEntry, ID: id, Requires: permScopeApprove}}
	case RefusalTierExceeds:
		// Raise the covering entry's ceiling; without one (a seed or a
		// verified domain covers it) an expiring entry at the needed tier.
		if id != "" {
			return []Fix{{Action: FixRaiseTier, ID: id, Requires: permScopeApprove}}
		}
		if host != "" {
			return []Fix{{Action: FixAllowTemporarily, Pattern: host, TargetType: typ, Days: oneOffDays, Requires: permScopeApprove}}
		}
		return nil
	case RefusalExcluded:
		return []Fix{{Action: FixRemoveExclusion, ID: id, Requires: permExclApprove}}
	case RefusalRejected, RefusalNeedsReview, RefusalCandidate, RefusalDependency, RefusalMonitorOnly, RefusalWildcardOnly:
		return []Fix{{Action: FixReviewAsset, ID: id, Requires: permAssetsWrite}}
	case RefusalProofRequired:
		out := []Fix{{Action: FixUseTenantSensor}}
		if typ == string(TargetTypeDomain) {
			if root := registrable(host); root != "" {
				out = append([]Fix{{Action: FixVerifyDomain, Domain: root, Requires: permScopeApprove}}, out...)
			}
		}
		return out
	case RefusalProgramPlatform:
		return []Fix{{Action: FixUseTenantSensor}}
	case RefusalZoneNone, RefusalZoneNoSensor, RefusalZoneSensorMismatch:
		return []Fix{{Action: FixAddZone, Requires: permScanZonesWrite}}
	case RefusalZoneSensorNew:
		return []Fix{{Action: FixTrustSensor, Requires: permSensorsWiden}}
	case RefusalZoneSensorNoPrivate:
		// A step on the host, by its owner: no console permission applies.
		return []Fix{{Action: FixAllowPrivateTargets}}
	case RefusalAmbiguousZone:
		// The scan's own setting: whoever edits the scan may pick it.
		return []Fix{{Action: FixPickZone}}
	case RefusalDenyList:
		return []Fix{{Action: FixContactSupport}}
	}
	return nil
}

// WithSensor sets the sensor a sensor fix acts on (trust_sensor,
// allow_private_targets) and returns r. The id must be the caller's own
// tenant's sensor.
func (r Refusal) WithSensor(sensorID string) Refusal {
	if sensorID == "" {
		return r
	}
	for i := range r.Fixes {
		if r.Fixes[i].Action == FixTrustSensor || r.Fixes[i].Action == FixAllowPrivateTargets {
			r.Fixes[i].ID = sensorID
		}
	}
	return r
}

// FilterFixes keeps the fixes the caller may take (has reports whether the
// caller holds a permission).
func FilterFixes(fixes []Fix, has func(perm string) bool) []Fix {
	out := fixes[:0:0]
	for _, f := range fixes {
		if f.Requires == "" || has(f.Requires) {
			out = append(out, f)
		}
	}
	// An approver allowing it needs no request.
	allow := false
	for _, f := range out {
		if f.Action == FixAllowTemporarily {
			allow = true
		}
	}
	if !allow {
		return out
	}
	kept := out[:0]
	for _, f := range out {
		if f.Action != FixRequestAccess {
			kept = append(kept, f)
		}
	}
	return kept
}

// suggestTarget is the host (or address) a fix would put in scope and its
// scope target type ("" when the target names neither).
func suggestTarget(target string) (string, string) {
	v := strings.TrimSpace(target)
	if h := urlHost(v); h != "" {
		v = h
	}
	if set, ok := parseIPSet(strings.Trim(v, "[]")); ok {
		if set.lo == set.hi {
			return set.lo.String(), string(TargetTypeIPAddress)
		}
		return v, string(TargetTypeCIDR)
	}
	_, host := splitDomainWildcard(v)
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if host == "" || !strings.Contains(host, ".") {
		return "", ""
	}
	return host, string(TargetTypeDomain)
}

// registrable is the registrable domain of host ("" when none).
func registrable(host string) string {
	r, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return r
}
