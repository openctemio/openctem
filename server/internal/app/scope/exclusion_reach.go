package scope

// A not_ours or retired exclusion closes the open findings of every asset it
// matches (effects.go). A member whose data scope is limited may say that
// only about assets they can see: one exact name or address. Where it matches
// an asset outside their scope, or no asset yet, it waits for approval by
// somebody with access to all assets; both read the same. Exclusions that only stop scanning (do_not_scan,
// or any temporary one) keep today's rule: narrowing scanning is allowed
// whatever the data scope.

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrClosingReachOutsideScope: whether a closing exclusion reaches assets the
// caller cannot see could not be checked.
var ErrClosingReachOutsideScope = shared.NewDomainError("EXCLUSION_REACHES_OUTSIDE_SCOPE",
	"This rule also matches assets you cannot see; ask someone with access to them, or mark only the assets you see",
	shared.ErrForbidden)

// ErrClosingRuleNeedsFullAccess: a member with limited data access asked for
// a closing rule that is not exact.
var ErrClosingRuleNeedsFullAccess = shared.NewDomainError("CLOSING_RULE_NEEDS_FULL_ACCESS",
	"With limited data access you can only close findings with a rule for one exact hostname or IP address (no wildcard, range or network); "+
		"a broader rule needs full data access, because it also reaches assets you cannot see later",
	shared.ErrForbidden)

// isExactClosingRule reports whether the rule names one hostname or one IP
// address: a domain or subdomain rule without a wildcard, or an ip_address
// rule that is a single address (not a network or a range).
func isExactClosingRule(t scopedom.ExclusionType, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" || strings.ContainsAny(p, "*?/ ,") {
		return false
	}
	switch t {
	case scopedom.ExclusionTypeDomain, scopedom.ExclusionTypeSubdomain:
		return true
	case scopedom.ExclusionTypeIPAddress:
		_, err := netip.ParseAddr(p)
		return err == nil
	}
	return false
}

// closesOnceInEffect reports whether an exclusion closes findings once it is
// in effect: a permanent not_ours or retired one.
func closesOnceInEffect(e *scopedom.Exclusion) bool {
	return e.Kind().ClosesFindings() && e.ExpiresAt() == nil
}

// checkClosingReach reports whether a closing exclusion waits for somebody
// with access to all assets: the caller's data scope is limited and they do
// not see every asset it matches, or it matches none yet. It refuses a rule
// that is not exact. Without a data scope resolver or a match counter it
// refuses (fail closed) unless the exclusion closes nothing.
func (s *Service) checkClosingReach(ctx context.Context, tenantID shared.ID, kind scopedom.ExclusionKind,
	exclusionType scopedom.ExclusionType, pattern string, permanent bool,
) (waits bool, err error) {
	if !kind.ClosesFindings() || !permanent {
		return false, nil
	}
	if s.dataScope == nil || s.exclusionMatches == nil {
		return false, fmt.Errorf("%w: closing exclusions need the data scope check", ErrClosingReachOutsideScope)
	}
	ds, err := s.dataScope.Resolve(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("resolve data scope: %w", err)
	}
	if !ds.Restricted() {
		return false, nil
	}
	// A pass re-matches the rule every few minutes, so it reaches assets that
	// appear later, outside what the creator sees now. A limited member may
	// therefore only close with an exact rule; a broader one needs full access.
	if !isExactClosingRule(exclusionType, pattern) {
		return false, ErrClosingRuleNeedsFullAccess
	}
	access, err := s.accessWithin(ctx, tenantID, ds, []entryReach{{kind: exclusionType, pattern: pattern, exclusion: true}})
	if err != nil {
		return false, err
	}
	return access[0] != ChangeAll, nil
}

// checkClosingChange refuses a change that would make an existing exclusion
// close findings at once where a new one would wait for approval. One that is
// still pending takes effect only once approved.
func (s *Service) checkClosingChange(ctx context.Context, e *scopedom.Exclusion) error {
	waits, err := s.checkClosingReach(ctx, e.TenantID(), e.Kind(), e.ExclusionType(), e.Pattern(), e.ExpiresAt() == nil)
	if err != nil {
		return err
	}
	if waits && !e.IsPending() {
		return ErrEntryNeedsFullAccess
	}
	return nil
}

// ExclusionWait is why an exclusion waits for somebody with access to all
// assets.
type ExclusionWait struct {
	Waits bool
	// HiddenAddress: all its requester does not see of it is an asset on an
	// address of its name. Told to the requester only.
	HiddenAddress bool
	// Confirm: nobody has to approve it any more, but it would close findings
	// and waits until a person confirms the critical ones.
	Confirm bool
}

// ExclusionsNeedFullAccess reports for each exclusion whether it waits for
// approval by somebody with access to all assets: it would close findings, and
// the person who requested it, or the caller, does not see everything it
// matches.
func (s *Service) ExclusionsNeedFullAccess(ctx context.Context, tenantID string, exclusions []*scopedom.Exclusion) ([]ExclusionWait, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	out := make([]ExclusionWait, len(exclusions))
	reach, at := make([]entryReach, 0, len(exclusions)), make([]int, 0, len(exclusions))
	for i, a := range s.closingRequesters(ctx, tid, requesterScopes{}, exclusions) {
		out[i] = ExclusionWait{Waits: a.waits, HiddenAddress: a.waits && a.hiddenAddress}
		if e := exclusions[i]; !a.waits && e.IsPending() && closesOnceInEffect(e) {
			reach, at = append(reach, exclusionReach(e)), append(at, i)
		}
	}
	// Another number for a requester who sees more than the caller would tell
	// the caller that there is an asset.
	confirm := len(at) > 0 && !s.entriesNeedApproval(ctx, tid)
	for k, missing := range s.callerMissesSome(ctx, tid, reach) {
		out[at[k]].Waits, out[at[k]].Confirm = missing, confirm && !missing
	}
	return out, nil
}

// closingRequesters answers for each pending exclusion that would close
// findings what its requester sees of it; for any other, that nothing waits.
func (s *Service) closingRequesters(ctx context.Context, tenantID shared.ID, scopes requesterScopes, exclusions []*scopedom.Exclusion) []requesterAccess {
	out := make([]requesterAccess, len(exclusions))
	reach, at := make([]entryReach, 0, len(exclusions)), make([]int, 0, len(exclusions))
	for i, e := range exclusions {
		if e.IsPending() && closesOnceInEffect(e) {
			reach, at = append(reach, exclusionReach(e)), append(at, i)
		}
	}
	for k, a := range s.requestersAccess(ctx, tenantID, scopes, reach) {
		out[at[k]] = a
	}
	return out
}
