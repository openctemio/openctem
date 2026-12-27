package approvalpolicy

// RuleNeeds is what an organization asks of the approval of a suppression
// rule now: its policy and the two levels. A rule closes a finding only when
// it was approved by as many people as that finding needs.
type RuleNeeds struct {
	Policy      Policy
	FPLevel     string
	AcceptLevel string
}

// Tier is the tier a rule of kind k needs to close a finding with facts f
// (the tier Evaluate gives before it looks at who requested the rule).
func (n RuleNeeds) Tier(k Kind, f Facts) Tier {
	level := n.FPLevel
	if k == KindRuleAccepted {
		level = n.AcceptLevel
	}
	tier, _, _ := ruleTier(n.Policy, k, level, f)
	return tier
}

// Least is the tier a rule of kind k needs whatever it matches.
func (n RuleNeeds) Least(k Kind) Tier { return n.Tier(k, Facts{}) }

// Most is the highest tier a rule of kind k can need: a rule approved under it
// is never short.
func (n RuleNeeds) Most(k Kind) Tier {
	most := n.Least(k)
	for _, f := range []Facts{{CrownJewel: true}, {Severity: "high"}, UnknownFacts()} {
		most = MaxTier(most, n.Tier(k, f))
	}
	return most
}

// UnknownFacts are the facts of a finding whose severity signals could not be
// read: it is judged as serious as a finding can be.
func UnknownFacts() Facts { return Facts{KEV: true} }

// ruleTier is the tier and the floor of a suppression rule over facts f under
// the organization's level for its kind, and whether the level lets one
// person decide: then the floor drops to single and only an organization cell
// above the platform default still applies.
func ruleTier(p Policy, k Kind, level string, f Facts) (tier, floor Tier, alone bool) {
	class, _ := ClassOf(k, f, p.EPSS())
	if !LevelNeedsSecond(level, MaterialForFalsePositive(f, p.EPSS())) {
		return ruleLevelTier(p, k, class), TierSingle, true
	}
	floor = Floor(k, class)
	return MaxTier(floor, p.TierFor(k, class)), floor, false
}
