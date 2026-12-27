package scope

// Explanations for the dry run (RFC-054 §6.4): which of the caller's own
// rules refused a target. Tenant-scoped reads only.

import (
	"context"
	"fmt"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// explainPageSize is the page the explanation reads the entries in (the
// pagination package caps a page at 100).
const explainPageSize = 100

// maxExplainTargets bounds the entries one explanation reads (memory only:
// an organization this large still gets every "why" below the bound, and
// the gate's decision never depends on the explanation).
const maxExplainTargets = 20000

// Explainer answers the dry run's "why" for one tenant, reading its entries
// and exclusions once.
type Explainer struct {
	targets    []*scopedom.Target
	exclusions []*scopedom.Exclusion
	now        time.Time
	oneOffDays int
	hidden     map[string]bool
}

// NewExplainer loads the tenant's scope entries (every status) and
// exclusions in effect.
func (s *Service) NewExplainer(ctx context.Context, tenantID string) (*Explainer, error) {
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	targets, err := s.explainTargets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	excl, err := s.effectiveExclusions(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("list scope exclusions: %w", err)
	}
	e := &Explainer{targets: targets, exclusions: excl, now: time.Now(), oneOffDays: scopedom.DefaultOneOffDays}
	if p, err := s.loadPolicy(ctx, id); err == nil {
		e.oneOffDays = p.settings.DefaultDays()
	}
	return e, nil
}

// explainTargets reads every scope entry of the tenant (every status), page
// by page, up to maxExplainTargets. One page was not enough: an entry past
// the first page that would cover a target (pending, expired, deactivated)
// was missing from the "why".
func (s *Service) explainTargets(ctx context.Context, tenantID string) ([]*scopedom.Target, error) {
	var out []*scopedom.Target
	for page := 1; len(out) < maxExplainTargets; page++ {
		res, err := s.targetRepo.List(ctx, scopedom.TargetFilter{TenantID: &tenantID}, pagination.New(page, explainPageSize))
		if err != nil {
			return nil, fmt.Errorf("list scope targets: %w", err)
		}
		out = append(out, res.Data...)
		if len(res.Data) < explainPageSize || (res.Total > 0 && int64(len(out)) >= res.Total) {
			break
		}
	}
	if len(out) > maxExplainTargets {
		out = out[:maxExplainTargets]
	}
	return out, nil
}

// HidePrograms leaves the entries of these programs, which the caller may not
// see, out of every explanation.
func (e *Explainer) HidePrograms(programs []string) {
	if len(programs) == 0 {
		return
	}
	e.hidden = map[string]bool{}
	for _, t := range e.targets {
		if t != nil && inPrograms(t, programs) {
			e.hidden[t.ID().String()] = true
		}
	}
	e.targets = listedTargets(e.targets, programs)
}

// Hidden reports whether the entry was left out by HidePrograms.
func (e *Explainer) Hidden(entryID string) bool { return e.hidden[entryID] }

// OneOffDays is the organization's default one-off duration.
func (e *Explainer) OneOffDays() int { return e.oneOffDays }

// Uncovered refines no_entry: a pending, deactivated or expired entry of the
// tenant that would cover the target (entry_pending, entry_inactive,
// entry_expired), else no_entry with no rule.
func (e *Explainer) Uncovered(target string) (string, *scopedom.RuleRef) {
	code := scopedom.RefusalNoEntry
	var rule *scopedom.RuleRef
	rank := map[string]int{scopedom.RefusalEntryPending: 3, scopedom.RefusalEntryExpired: 2, scopedom.RefusalEntryInactive: 1}
	for _, t := range e.targets {
		if t == nil || !matchesAny(t, target) {
			continue
		}
		c := ""
		switch {
		case t.Status() == scopedom.StatusPending:
			c = scopedom.RefusalEntryPending
		case t.Status() == scopedom.StatusExpired || (t.Status() == scopedom.StatusActive && t.ExpiredAt(e.now)):
			c = scopedom.RefusalEntryExpired
		case t.Status() == scopedom.StatusInactive:
			c = scopedom.RefusalEntryInactive
		default:
			continue
		}
		if rank[c] > rank[code] {
			code = c
			rule = &scopedom.RuleRef{Kind: scopedom.RuleScopeTarget, ID: t.ID().String(), Pattern: t.Pattern()}
		}
	}
	return code, rule
}

// Exclusion names the tenant's exclusion in effect that matches the target.
func (e *Explainer) Exclusion(target string) *scopedom.RuleRef {
	for _, f := range exclusionMatchForms(target) {
		for _, x := range e.exclusions {
			if x != nil && x.Matches(f) {
				ref := x.RefFor(f)
				return &ref
			}
		}
	}
	return nil
}

// Covering names an entry in effect that covers the target (nil: nothing
// does).
func (e *Explainer) Covering(target string) *scopedom.Target {
	for _, t := range e.targets {
		if t != nil && t.InEffect(e.now) && matchesAny(t, target) {
			return t
		}
	}
	return nil
}

// Ceiling names the tenant's entry in effect with the highest max_tier that
// covers the target (tier_exceeds: the entry to raise), or nil.
func (e *Explainer) Ceiling(target string) *scopedom.RuleRef {
	var best *scopedom.Target
	for _, t := range e.targets {
		if t != nil && t.InEffect(e.now) && matchesAny(t, target) && (best == nil || t.MaxTier() > best.MaxTier()) {
			best = t
		}
	}
	if best == nil {
		return nil
	}
	return &scopedom.RuleRef{Kind: scopedom.RuleScopeTarget, ID: best.ID().String(), Pattern: best.Pattern()}
}

func matchesAny(t *scopedom.Target, target string) bool {
	for _, f := range exclusionMatchForms(target) {
		if t.Matches(f) {
			return true
		}
	}
	return false
}

// PendingCovered returns the targets that only a pending scope entry of the
// tenant covers (Uncovered answers entry_pending): approving that entry
// would put them in scope. Used to save a scan that starts once the entry is
// approved; the scan gate runs again at that start.
func (s *Service) PendingCovered(ctx context.Context, tenantID shared.ID, targets []string) (map[string]bool, error) {
	e, err := s.NewExplainer(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(targets))
	for _, t := range targets {
		if code, _ := e.Uncovered(t); code == scopedom.RefusalEntryPending {
			out[t] = true
		}
	}
	return out, nil
}
