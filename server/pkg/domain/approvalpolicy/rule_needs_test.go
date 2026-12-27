package approvalpolicy

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RuleNeeds and Evaluate give one finding the same tier: the check at import
// and the approval cannot differ.
func TestRuleNeeds_SameAsEvaluate(t *testing.T) {
	epss := 0.9
	facts := []Facts{
		{Severity: "low"}, {Severity: "medium"}, {Severity: "high"}, {Severity: "critical"},
		{Severity: "low", KEV: true}, {Severity: "low", PriorityClass: "P1"}, {Severity: "low", EPSS: &epss},
		{Severity: "low", CrownJewel: true}, {Severity: "low", InternetExposed: true}, {Severity: "low", ExploitValidated: true},
	}
	policies := []Policy{{}, {Tiers: map[string]Tier{cellKey(KindRuleFalsePositive, ClassCritical): TierDual,
		cellKey(KindRuleAccepted, ClassStandard): TierSecurity}}}
	requester := shared.NewID()
	for _, p := range policies {
		for _, level := range []string{FPLevelOff, FPLevelHighAndAbove, FPLevelAll, ""} {
			needs := RuleNeeds{Policy: p, FPLevel: level, AcceptLevel: level}
			for _, k := range []Kind{KindRuleFalsePositive, KindRuleAccepted} {
				for _, f := range facts {
					res := Evaluate(p, Request{Kind: k, Facts: f, FPLevel: level, AcceptLevel: level, RequesterID: requester,
						RequesterCanApprove: true})
					if got := needs.Tier(k, f); got != res.Tier {
						t.Errorf("level %q kind %s facts %+v: needs %s, Evaluate %s", level, k, f, got, res.Tier)
					}
				}
			}
		}
	}
}

// Each kind of rule follows its own level.
func TestRuleNeeds_KindFollowsItsLevel(t *testing.T) {
	n := RuleNeeds{FPLevel: FPLevelOff, AcceptLevel: FPLevelAll}
	low, critical := Facts{Severity: "low"}, Facts{Severity: "critical"}
	for _, tc := range []struct {
		kind Kind
		f    Facts
		want Tier
	}{
		{KindRuleFalsePositive, critical, TierSingle},
		{KindRuleAccepted, low, TierPeer},
		{KindRuleAccepted, critical, TierDual},
	} {
		if got := n.Tier(tc.kind, tc.f); got != tc.want {
			t.Errorf("%s %+v: %s, want %s", tc.kind, tc.f, got, tc.want)
		}
	}
}

func TestEvaluate_EditorsAreExcluded(t *testing.T) {
	author, editor, other := shared.NewID(), shared.NewID(), shared.NewID()
	res := Evaluate(Policy{}, Request{Kind: KindRuleFalsePositive, Facts: Facts{Severity: "low"}, RequesterID: author, RequesterCanApprove: true,
		Editors: []shared.ID{author, editor}, Approvers: []Candidate{{UserID: author}, {UserID: editor}, {UserID: other}}})
	if res.Excluded[author] != ExcludedRequester || res.Excluded[editor] != ExcludedEditor || len(res.Eligible) != 1 || res.Eligible[0] != other {
		t.Fatalf("excluded %v eligible %v", res.Excluded, res.Eligible)
	}
	// Under a level that lets one person decide, an exception somebody else
	// changed still needs another person.
	off := Request{Kind: KindRuleFalsePositive, FPLevel: FPLevelOff, RequesterID: author, RequesterCanApprove: true, Editors: []shared.ID{author}}
	if got := Evaluate(Policy{}, off).Tier; got != TierSingle {
		t.Fatalf("changed by its author: %s", got)
	}
	off.Editors = []shared.ID{author, editor}
	if got := Evaluate(Policy{}, off).Tier; got != TierPeer {
		t.Fatalf("changed by somebody else: %s", got)
	}
}
