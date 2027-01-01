// Package scopeauth is the one answer to "has this tenant authorized active
// probes of this name or address?" (RFC-054 §4.2 step 6). The act-scope check
// (typed text) and the ownership gate (inventory assets and typed text) both
// ask it, so a typed target and the same name as an inventory asset get the
// same decision. Architecture: docs/architecture/active-probe-gate.md.
//
// The authority of a tenant is its active scope entries (domain, IP, CIDR,
// URL, repository, ...), matched with pkg/domain/scope (a "*.x" entry covers
// x and everything below it). Nothing else authorizes (research/53 SC1,
// SC2): root-domain seeds were folded into entries (migration 001262), and a
// verified domain, of any purpose, is proof of control only (§8.1): it adds
// a requirement where proof is needed and never grants anything by itself.
//
// Every lookup is tenant-scoped; any lookup error refuses (the caller
// dispatches nothing). Another tenant's entries and verified domains never
// count here.
package scopeauth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/bountyprogram"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Targets lists the tenant's active scope targets (*scope.Service).
type Targets interface {
	ListActiveTargets(ctx context.Context, tenantID string) ([]*scopedom.Target, error)
}

// ProgramExclusions lists the program exclusions of every program of the
// tenant (RFC-065 B7). *scope.Service implements it once the programs
// repository is wired; a Targets without it, or without the wiring, makes
// every program entry cover nothing (fail closed).
type ProgramExclusions interface {
	ListProgramExclusions(ctx context.Context, tenantID shared.ID) ([]bountyprogram.Exclusion, error)
}

// Roots lists the tenant's verified domains, the proof of control
// (*postgres.VerifiedDomainNameRepository).
type Roots interface {
	// VerifiedDomainNames: every verified domain, any purpose.
	VerifiedDomainNames(ctx context.Context, tenantID shared.ID) ([]string, error)
}

// KindScopeTarget is the kind of authority that authorizes probes: a scope
// entry.
const KindScopeTarget = "scope_target"

// Kinds of evidence behind a certificate's standing. Neither authorizes a
// probe: a certificate is judged by the endpoints that served it
// (KindServedBy names the one a scope entry covers), and a name in it under
// a domain root only says the certificate is the tenant's (KindSAN).
const (
	KindServedBy       = "served_by"
	KindSAN            = "san"
	KindVerifiedDomain = "verified_domain"
)

// Proof levels of the name (RFC-054 §8.1).
const (
	ProofVerified = "verified"
	ProofAsserted = "asserted"
)

// Via is what covers a name: the kind, the scope target id (for a scope
// target), the pattern or root, and whether the name sits at or under a
// verified domain.
type Via struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Pattern string `json:"pattern"`
	Proof   string `json:"proof"`
	// Endpoint and Name explain a certificate's standing: the asset id and
	// name of the endpoint that served it (KindServedBy), or the name in
	// the certificate (KindSAN).
	Endpoint string `json:"endpoint,omitempty"`
	Name     string `json:"name,omitempty"`
	// Program is the bug-bounty program the entry belongs to. Before an
	// answer names the entry, the caller's right to see it is checked.
	Program *shared.ID `json:"-"`
}

// Authority is one tenant's loaded authority. Build it with Load.
type Authority struct {
	targets []*scopedom.Target
	// verified: every verified domain, the proof of control.
	verified []string
	// programExcl: the program exclusions of the tenant. They stop program
	// entries (any program) from covering a name; other entries ignore them.
	programExcl []bountyprogram.Exclusion
	// programsOff: program entries cover nothing (the exclusions could not
	// be read, so fail closed).
	programsOff bool
	// held: entries on a provider's shared addresses the tenant holds until
	// a person answers them (ProviderHolds). They cover nothing; Held says
	// a name only they would cover.
	held []*scopedom.Target
}

// ProviderHolds answers which of the tenant's active entries it holds
// because they name a provider's shared addresses and nobody answered them
// yet (*scope.Service, research/531 D3; empty: none). A held entry covers
// nothing. An error refuses (fail closed).
type ProviderHolds interface {
	HeldProviderEntries(ctx context.Context, tenantID shared.ID, targets []*scopedom.Target) (map[shared.ID]bool, error)
}

// Load reads the tenant's authority. Both sources are required; a nil one
// fails (fail closed). WithoutPrograms leaves entries out.
func Load(ctx context.Context, tenantID shared.ID, targets Targets, roots Roots) (*Authority, error) {
	if targets == nil || roots == nil {
		return nil, fmt.Errorf("scope authority is not configured; nothing dispatched")
	}
	if tenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	ts, err := targets.ListActiveTargets(ctx, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list scope targets: %w", err)
	}
	ts = listedEntries(ctx, ts)
	verified, err := roots.VerifiedDomainNames(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list verified domains: %w", err)
	}
	// An entry the platform guardrails refuse (a public suffix, the deny
	// list, an oversized range) covers nothing, whatever is stored.
	g := scopedom.DefaultGuardrails().For(tenantID)
	kept := make([]*scopedom.Target, 0, len(ts))
	for _, t := range ts {
		if t != nil && g.CheckPattern(t.TargetType(), t.Pattern()) == nil {
			kept = append(kept, t)
		}
	}
	a := &Authority{targets: kept}
	if ph, ok := targets.(ProviderHolds); ok && len(kept) > 0 {
		held, err := ph.HeldProviderEntries(ctx, tenantID, kept)
		if err != nil {
			return nil, fmt.Errorf("list held provider entries: %w", err)
		}
		if len(held) > 0 {
			a.targets = make([]*scopedom.Target, 0, len(kept))
			for _, t := range kept {
				if held[t.ID()] {
					a.held = append(a.held, t)
				} else {
					a.targets = append(a.targets, t)
				}
			}
		}
	}
	if hasProgramEntry(a.targets) {
		pe, ok := targets.(ProgramExclusions)
		if !ok {
			a.programsOff = true
		} else if a.programExcl, err = pe.ListProgramExclusions(ctx, tenantID); err != nil {
			if errors.Is(err, ErrProgramsNotWired) {
				a.programsOff = true
			} else {
				return nil, fmt.Errorf("list program exclusions: %w", err)
			}
		}
	}
	for _, r := range verified {
		if r = normalizeRoot(r); r != "" {
			a.verified = append(a.verified, r)
		}
	}
	return a, nil
}

// ErrProgramsNotWired: the program exclusions are not available, so
// program entries cover nothing.
var ErrProgramsNotWired = errors.New("program exclusions are not wired")

func hasProgramEntry(ts []*scopedom.Target) bool {
	for _, t := range ts {
		if t != nil && t.IsProgramEntry() {
			return true
		}
	}
	return false
}

// coversForm reports whether target t covers one match form f: a program
// entry covers nothing a program exclusion matches (RFC-065 B7).
func (a *Authority) coversForm(t *scopedom.Target, f string) bool {
	if t == nil || !t.Matches(f) {
		return false
	}
	if !t.IsProgramEntry() {
		return true
	}
	if a.programsOff {
		return false
	}
	for _, x := range a.programExcl {
		if x.Matches(f) {
			return false
		}
	}
	return true
}

// ProgramOnly reports whether name is covered, but only by program entries:
// such a target never goes to platform sensors (RFC-065 §8).
func (a *Authority) ProgramOnly(name string) bool {
	if a == nil {
		return false
	}
	program := false
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if !a.coversForm(t, f) {
				continue
			}
			if !t.IsProgramEntry() {
				return false
			}
			program = true
		}
	}
	return program
}

// ProgramsCovering lists the programs whose in-effect entries cover name
// (program exclusions applied): the programs whose rules a job on name
// carries (RFC-065 §12).
func (a *Authority) ProgramsCovering(name string) []shared.ID {
	if a == nil {
		return nil
	}
	seen := map[shared.ID]bool{}
	var out []shared.ID
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t == nil || !t.IsProgramEntry() || t.ProgramID() == nil || seen[*t.ProgramID()] {
				continue
			}
			if a.coversForm(t, f) {
				seen[*t.ProgramID()] = true
				out = append(out, *t.ProgramID())
			}
		}
	}
	return out
}

// EntriesCovering lists the ids of every active scope entry that covers name
// (program exclusions applied to program entries), in entry order: the
// entries a scan window policy can select a target by (RFC-067).
func (a *Authority) EntriesCovering(name string) []string {
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t == nil || seen[t.ID().String()] || !a.coversForm(t, f) {
				continue
			}
			seen[t.ID().String()] = true
			out = append(out, t.ID().String())
		}
	}
	return out
}

// CoveredByPrograms reports whether an in-effect entry of one of the given
// programs covers name (program exclusions applied): a restricted member of
// those programs may scan it as typed text (RFC-065 §7).
func (a *Authority) CoveredByPrograms(name string, programs map[shared.ID]bool) bool {
	if a == nil || len(programs) == 0 {
		return false
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t == nil || !t.IsProgramEntry() || t.ProgramID() == nil || !programs[*t.ProgramID()] {
				continue
			}
			if a.coversForm(t, f) {
				return true
			}
		}
	}
	return false
}

// Held reports whether name is not covered, but an entry the tenant holds
// on a provider's shared addresses would cover it (ProviderHolds): the gate
// keeps it passive with that reason instead of "no entry".
func (a *Authority) Held(name string) bool {
	if a == nil || len(a.held) == 0 {
		return false
	}
	if _, ok := a.Covers(name); ok {
		return false
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.held {
			if t.Matches(f) {
				return true
			}
		}
	}
	return false
}

// Covers reports whether the tenant authorized active probes of name (an
// address, CIDR, host, host:port, URL or repository name) and which entry
// covers it. Proof is "verified" when the name sits at or under a verified
// domain, "asserted" otherwise.
func (a *Authority) Covers(name string) (Via, bool) {
	if a == nil {
		return Via{}, false
	}
	host := Host(name)
	proof := ProofAsserted
	if host != "" {
		if _, ok := underAny(host, a.verified); ok {
			proof = ProofVerified
		}
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if a.coversForm(t, f) {
				return Via{Kind: KindScopeTarget, ID: t.ID().String(), Pattern: t.Pattern(), Proof: proof, Program: t.ProgramID()}, true
			}
		}
	}
	return Via{}, false
}

// nameEntryType reports whether t is the entry types that name a domain or host: the roots a
// name in a certificate can sit under.
func nameEntryType(t scopedom.TargetType) bool {
	switch t {
	case scopedom.TargetTypeDomain, scopedom.TargetTypeSubdomain, scopedom.TargetTypeEmailDomain, scopedom.TargetTypeHost:
		return true
	}
	return false
}

// OwnedName reports whether name sits at or under a domain root of the
// tenant: an in-effect domain, subdomain or host entry (bug-bounty program
// entries are another organization's domains and never count; ports and
// protocol limits do not matter for ownership), or a verified domain. It is
// an ownership signal only. It never authorizes a probe: use Covers for
// that.
func (a *Authority) OwnedName(name string) (Via, bool) {
	if a == nil {
		return Via{}, false
	}
	h := Host(name)
	if h == "" {
		return Via{}, false
	}
	for _, t := range a.targets {
		if t == nil || t.IsProgramEntry() || !nameEntryType(t.TargetType()) {
			continue
		}
		if scopedom.MatchesPattern(t.TargetType(), t.Pattern(), h) {
			return Via{Kind: KindScopeTarget, ID: t.ID().String(), Pattern: t.Pattern(), Proof: ProofAsserted, Name: h}, true
		}
	}
	if root, ok := underAny(h, a.verified); ok {
		return Via{Kind: KindVerifiedDomain, Pattern: root, Proof: ProofVerified, Name: h}, true
	}
	return Via{}, false
}

// CoversRepository reports whether a repository entry covers the repository
// name (host/path), and which. Entries of other types never count: on a
// code host many organizations share, a domain entry for the host is not a
// claim on every repository there.
func (a *Authority) CoversRepository(name string) (Via, bool) {
	if a == nil {
		return Via{}, false
	}
	for _, t := range a.targets {
		if t != nil && t.TargetType() == scopedom.TargetTypeRepository && a.coversForm(t, name) {
			return Via{Kind: KindScopeTarget, ID: t.ID().String(), Pattern: t.Pattern(), Proof: ProofAsserted, Program: t.ProgramID()}, true
		}
	}
	return Via{}, false
}

// OwnRepository reports whether the organization named the repository as its
// own: an entry of CoversRepository that belongs to no bug-bounty program, whose
// repositories are another organization's.
func (a *Authority) OwnRepository(name string) bool {
	if a == nil {
		return false
	}
	return slices.ContainsFunc(a.targets, func(t *scopedom.Target) bool {
		return t != nil && !t.IsProgramEntry() && t.TargetType() == scopedom.TargetTypeRepository && a.coversForm(t, name)
	})
}

// CoversAt is Covers for a probe of the given tier (RFC-054 §4.2 step 6): an
// entry covers only when its max_tier is at or above tier. As in Covers, a
// verified domain never authorizes; it only proves.
func (a *Authority) CoversAt(name string, tier scopedom.Tier) (Via, bool) {
	if a == nil {
		return Via{}, false
	}
	host := Host(name)
	proof := ProofAsserted
	if host != "" {
		if _, ok := underAny(host, a.verified); ok {
			proof = ProofVerified
		}
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t != nil && t.MaxTier() >= tier && a.coversForm(t, f) {
				return Via{Kind: KindScopeTarget, ID: t.ID().String(), Pattern: t.Pattern(), Proof: proof, Program: t.ProgramID()}, true
			}
		}
	}
	return Via{}, false
}

// Ceiling names the tenant's scope target with the highest max_tier that
// covers name (nil when none does).
func (a *Authority) Ceiling(name string) *scopedom.Target {
	if a == nil {
		return nil
	}
	var best *scopedom.Target
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if a.coversForm(t, f) && (best == nil || t.MaxTier() > best.MaxTier()) {
				best = t
			}
		}
	}
	return best
}

// Limits describes how the entries in effect at tier cover name: free when
// an entry without a port or path limit covers it; otherwise the port
// constraints of the limited entries that cover it and whether a
// path-limited URL entry does. covered is false when nothing covers name at
// tier. A job on a name that is not free must stay within the limits
// (scopedom.ConstrainedJobRefusal).
func (a *Authority) Limits(name string, tier scopedom.Tier) (free bool, ports []scopedom.Constraint, path, covered bool) {
	if a == nil {
		return false, nil, false, false
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t == nil || t.MaxTier() < tier || !a.coversForm(t, f) {
				continue
			}
			covered = true
			switch {
			case !t.Constrained():
				return true, nil, false, true
			case scopedom.URLPathLimited(t.TargetType(), t.Pattern()):
				path = true
			default:
				ports = append(ports, t.Constraint())
			}
		}
	}
	return false, ports, path, covered
}

// EntryLimits are the limits of the entries that cover name at tier when
// only port- or path-limited entries do (scopedom.LimitOfEntry); free is
// true when an entry without a limit covers it, covered false when none
// does.
func (a *Authority) EntryLimits(name string, tier scopedom.Tier) (free, covered bool, limits []scopedom.EntryLimit) {
	if a == nil {
		return false, false, nil
	}
	for _, f := range MatchForms(name) {
		for _, t := range a.targets {
			if t == nil || t.MaxTier() < tier || !a.coversForm(t, f) {
				continue
			}
			covered = true
			l, limited := scopedom.LimitOfEntry(t.TargetType(), t.Pattern(), t.Constraint())
			if !limited {
				return true, true, nil
			}
			if !slices.Contains(limits, l) {
				limits = append(limits, l)
			}
		}
	}
	return false, covered, limits
}

// Verified reports whether name is at or under one of the tenant's verified
// domains (the ownership proof RFC-054 §8.1 asks for).
func (a *Authority) Verified(name string) bool {
	if a == nil {
		return false
	}
	h := Host(name)
	if h == "" {
		return false
	}
	_, ok := underAny(h, a.verified)
	return ok
}

// underAny returns the first root that host equals or sits under.
func underAny(host string, roots []string) (string, bool) {
	for _, r := range roots {
		if host == r || strings.HasSuffix(host, "."+r) {
			return r, true
		}
	}
	return "", false
}

func normalizeRoot(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	return strings.TrimSuffix(s, ".")
}

// Host is the lower-case DNS name a target or asset name points at ("" for
// an address, a CIDR or something that is not a host name).
func Host(s string) string {
	h := strings.TrimSpace(s)
	if strings.Contains(h, "://") {
		if _, err := url.Parse(h); err != nil {
			return ""
		}
	}
	h = normalizeRoot(asset.HostOf(h))
	if h == "" || !strings.Contains(h, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ""
	}
	return h
}

// MatchForms is the target as typed, lower-cased, and the host of a URL or
// host:port (scopedom.AuthorityForms, which the job signer's ledger uses too).
func MatchForms(target string) []string { return scopedom.AuthorityForms(target) }

// RegistrableRoots are the registrable domains (public suffix plus one
// label) of the tenant's own name authority: every active scope target
// that names a host, and every verified domain. Bug-bounty program entries
// are left out: a program's domain is another organization's, and a name
// under it that the program does not list is not the tenant's. A name
// whose registrable domain is not here is under none of the tenant's
// domains (the foreign-domain guardrail, RFC-054 §16).
func (a *Authority) RegistrableRoots() map[string]bool {
	out := map[string]bool{}
	if a == nil {
		return out
	}
	add := func(s string) {
		h := Host(s)
		if h == "" {
			return
		}
		if reg, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
			out[reg] = true
		}
	}
	for _, t := range a.targets {
		if t == nil || t.IsProgramEntry() {
			continue
		}
		add(t.Pattern())
	}
	for _, v := range a.verified {
		add(v)
	}
	return out
}
