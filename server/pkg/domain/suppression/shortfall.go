package suppression

// A rule in force can be short of approval: it was approved by fewer people
// than some finding it matches needs under the organization's levels of
// today. It keeps what it closed, and closes no new finding of that kind
// until more people approve it (ApproveRule).

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Shortfall is what a rule in force lacks, as one reader may know it.
type Shortfall struct {
	// Needs is the highest tier a waiting finding needs, or the least the
	// organization's level asks of every rule.
	Needs approvalpolicy.Tier
	// Waiting is how many open findings in the reader's data scope the rule
	// matches and does not close; Capped: at least that many.
	Waiting int
	Capped  bool
}

// openMatchReader reads the facts of open findings
// (*postgres.SuppressionRepository).
type openMatchReader interface {
	// OpenMatchFacts are the facts of the open findings the rule matches on
	// the assets scope admits (nil: all), at most limit.
	OpenMatchFacts(ctx context.Context, rule *Rule, scope ScopeFilter, limit int) ([]approvalpolicy.Facts, error)
	// FindingFacts are the facts of one finding of the tenant.
	FindingFacts(ctx context.Context, tenantID, findingID shared.ID) (approvalpolicy.Facts, error)
}

// RuleNeeds is what the organization asks of the approval of a rule now; nil
// when no approval policy is wired (every approved rule then closes what it
// matches).
func (s *Service) RuleNeeds(ctx context.Context, tenantID shared.ID) (*approvalpolicy.RuleNeeds, error) {
	if s.policy == nil {
		return nil, nil
	}
	return s.policy.RuleNeeds(ctx, tenantID)
}

// Shortfall tells what a rule in force lacks for the reader; nil when it was
// approved by enough people for everything the reader sees.
func (s *Service) Shortfall(ctx context.Context, rule *Rule) (*Shortfall, error) {
	repo, ok := s.repo.(openMatchReader)
	if !ok || rule == nil || !rule.IsActive() {
		return nil, nil
	}
	needs, err := s.RuleNeeds(ctx, rule.TenantID())
	if err != nil || needs == nil {
		return nil, err
	}
	kind, has := KindOf(rule.SuppressionType()), rule.ApprovedTier()
	if has.Rank() >= needs.Most(kind).Rank() {
		return nil, nil
	}
	facts, err := repo.OpenMatchFacts(ctx, rule, s.scope, MaxFindingsAppliedOnApprove+1)
	if err != nil {
		return nil, err
	}
	out := &Shortfall{Needs: needs.Least(kind)}
	for _, f := range facts {
		if t := needs.Tier(kind, f); t.Rank() > has.Rank() {
			out.Waiting++
			out.Needs = approvalpolicy.MaxTier(out.Needs, t)
		}
	}
	if out.Needs.Rank() <= has.Rank() {
		return nil, nil
	}
	if out.Waiting > MaxFindingsAppliedOnApprove {
		out.Waiting, out.Capped = MaxFindingsAppliedOnApprove, true
	}
	return out, nil
}

// BelowLevel returns the listed rules in force that were approved by fewer
// people than the organization's level asks of every rule. The levels are
// read once.
func (s *Service) BelowLevel(ctx context.Context, tenantID shared.ID, rules []*Rule) (map[shared.ID]bool, error) {
	var needs *approvalpolicy.RuleNeeds
	out := map[shared.ID]bool{}
	for _, r := range rules {
		if !r.IsActive() {
			continue
		}
		if needs == nil {
			n, err := s.RuleNeeds(ctx, tenantID)
			if err != nil || n == nil {
				return nil, err
			}
			needs = n
		}
		if r.ApprovedTier().Rank() < needs.Least(KindOf(r.SuppressionType())).Rank() {
			out[r.ID()] = true
		}
	}
	return out, nil
}

// FindingShortfall is an exception that matches an open finding and was
// approved by too few people to close it.
type FindingShortfall struct {
	Rule  *Rule
	Has   approvalpolicy.Tier
	Needs approvalpolicy.Tier
}

// ShortOn returns the rule in force that matches the finding and is short of
// approval for it; nil when none matches, or one of them has enough (the
// finding is then open for another reason).
func (s *Service) ShortOn(ctx context.Context, tenantID, findingID shared.ID, match FindingMatch) (*FindingShortfall, error) {
	repo, ok := s.repo.(openMatchReader)
	if !ok || s.policy == nil {
		return nil, nil
	}
	rules, err := s.repo.FindActiveByTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	matching := rules[:0:0]
	for _, r := range rules {
		if r.Matches(match) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return nil, nil
	}
	needs, err := s.RuleNeeds(ctx, tenantID)
	if err != nil || needs == nil {
		return nil, err
	}
	facts, err := repo.FindingFacts(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	for _, r := range matching {
		if r.EnoughFor(*needs, facts) {
			return nil, nil
		}
	}
	r := matching[0]
	return &FindingShortfall{Rule: r, Has: r.ApprovedTier(), Needs: needs.Tier(KindOf(r.SuppressionType()), facts)}, nil
}
