package rulesuggest

// Suggestions for suppression rules (exceptions), priority rules and scope
// exclusions (server/docs/architecture/rule-suggestions.md).
//
// Suppression rules and scope exclusions hide or skip something, so they
// are suggested only when they repeat a decision the organization already
// made (findings closed as false positive or accepted, assets a person
// marked as not ours) and never as templates. Priority rules are suggested
// at P0 only: the first matching rule sets the class, so a rule at a lower
// class could lower a finding the default engine ranks higher.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Decision rule kinds.
const (
	KindSuppression    Kind = "suppression"
	KindPriority       Kind = "priority"
	KindScopeExclusion Kind = "scope-exclusion"
)

// MinRepeatedDecisions is how many findings of one tool rule must already be
// closed the same way before a suppression rule repeating it is suggested.
const MinRepeatedDecisions = 3

// DecidedRule is one scanner rule whose findings the organization closed the
// same way: how many were closed so, and how many of the same rule are open
// (what a suppression rule would hide).
type DecidedRule struct {
	Tool    string
	RuleID  string
	Decided int
	Open    int
}

// NotOursAsset is an asset a person marked as not the organization's.
type NotOursAsset struct {
	Name      string
	AssetType string
}

// PriorityRuleRow is one of the organization's priority rules, active or
// not.
type PriorityRuleRow struct {
	Class      string
	Conditions []vulnerability.RuleCondition
}

// PriorityCounts are the open findings the suggested P0 rules would match.
type PriorityCounts struct {
	KEVCrownJewel  int
	KEVPublic      int
	EPSSCrownJewel int
}

// DecisionStore reads the decisions the organization already made, within
// the caller's data scope. Every read is tenant-scoped, bounded and
// read-only.
type DecisionStore interface {
	// DecidedRules returns the tool rules with at least min visible findings
	// closed with status (false_positive or accepted) and none fixed, most
	// decided first.
	DecidedRules(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, status string, minDecided, limit int) ([]DecidedRule, error)
	// NotOursAssets returns live assets whose attribution a person rejected
	// and that no exclusion with the same pattern names yet.
	NotOursAssets(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]NotOursAsset, error)
	PriorityRules(ctx context.Context, tenantID shared.ID) ([]PriorityRuleRow, error)
	PriorityCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (PriorityCounts, error)
}

// SuppressionLister lists the organization's suppression rules.
type SuppressionLister interface {
	FindByTenant(ctx context.Context, tenantID shared.ID, filter suppression.RuleFilter) ([]*suppression.Rule, error)
}

// ExclusionLister lists the scope exclusions in effect.
type ExclusionLister interface {
	ListActive(ctx context.Context, tenantID shared.ID) ([]*scope.Exclusion, error)
}

// SetDecisionKinds wires suppression rules, priority rules and scope
// exclusions; a kind whose reader is nil answers with an error.
func (s *Service) SetDecisionKinds(store DecisionStore, suppressions SuppressionLister, exclusions ExclusionLister) {
	s.decisions, s.suppressions, s.exclusions = store, suppressions, exclusions
}

// ---------------------------------------------------------------------------
// Suppression rules (exceptions)
// ---------------------------------------------------------------------------

// SuppressionDraft is the new-exception form. The person still picks the
// reason and writes why it is safe; the rule then waits for approval.
type SuppressionDraft struct {
	Name            string `json:"name"`
	SuppressionType string `json:"suppression_type" enums:"false_positive,accepted_risk"`
	ToolName        string `json:"tool_name"`
	RuleID          string `json:"rule_id"`
}

func (s *Service) suppressionRules(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.decisions == nil || s.suppressions == nil {
		return nil, errKindNotWired
	}
	// No templates: an exception hides findings, so only a decision the
	// organization already made is repeated.
	if !req.WithData {
		return nil, nil
	}
	// Every rule that is not deleted or expired, rejected ones too: a
	// rejected rule is a decision against hiding those findings.
	rules, err := s.suppressions.FindByTenant(ctx, tenantID, suppression.RuleFilter{Limit: 500})
	if err != nil {
		return nil, err
	}
	covered := func(tool, ruleID string) bool {
		return slices.ContainsFunc(rules, func(r *suppression.Rule) bool {
			return r.PathPattern() == "" && r.AssetID() == nil &&
				r.MatchesCriteria(suppression.FindingMatch{ToolName: tool, RuleID: ruleID})
		})
	}
	var out []Suggestion
	for _, d := range []struct {
		status, typ, text, name string
	}{
		{string(vulnerability.FindingStatusFalsePositive), string(suppression.SuppressionTypeFalsePositive), "suppression.falsePositive", "False positive: "},
		{string(vulnerability.FindingStatusAccepted), string(suppression.SuppressionTypeAcceptedRisk), "suppression.acceptedRisk", "Accepted risk: "},
	} {
		list, err := s.decisions.DecidedRules(ctx, tenantID, req.Scope, d.status, MinRepeatedDecisions, maxDataRows)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, dr := range list {
			if added == 4 || covered(dr.Tool, dr.RuleID) {
				continue
			}
			added++
			out = append(out, Suggestion{ID: "data." + d.typ + "." + dr.Tool + "." + dr.RuleID, Source: SourceData,
				Text:   d.text,
				Params: map[string]string{"tool": dr.Tool, "rule": dr.RuleID, paramCount: n(dr.Decided), "open": n(dr.Open)},
				Rule: SuppressionDraft{Name: truncate(d.name+dr.Tool+" "+dr.RuleID, 200), SuppressionType: d.typ,
					ToolName: dr.Tool, RuleID: dr.RuleID}})
		}
	}
	return out, nil
}

// truncate cuts s to at most max bytes on a rune boundary.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// ---------------------------------------------------------------------------
// Priority rules
// ---------------------------------------------------------------------------

// PriorityDraft is the new-priority-rule form.
type PriorityDraft struct {
	Name          string                        `json:"name"`
	PriorityClass string                        `json:"priority_class"`
	Conditions    []vulnerability.RuleCondition `json:"conditions"`
}

const classP0 = "P0"

func cond(field, op string, value any) vulnerability.RuleCondition {
	return vulnerability.RuleCondition{Field: field, Operator: op, Value: value}
}

// priorityDrafts are the P0 rules offered, by key.
func priorityDrafts() []struct {
	key string
	d   PriorityDraft
} {
	return []struct {
		key string
		d   PriorityDraft
	}{
		{"kevCrownJewel", PriorityDraft{Name: "Known exploited on a crown jewel", PriorityClass: classP0,
			Conditions: []vulnerability.RuleCondition{cond("is_in_kev", "eq", true), cond("asset_is_crown_jewel", "eq", true)}}},
		{"kevPublic", PriorityDraft{Name: "Known exploited on a public asset", PriorityClass: classP0,
			Conditions: []vulnerability.RuleCondition{cond("is_in_kev", "eq", true), cond("asset_exposure", "eq", "public")}}},
		{"epssCrownJewel", PriorityDraft{Name: "Likely exploited (EPSS 50% or more) on a crown jewel", PriorityClass: classP0,
			Conditions: []vulnerability.RuleCondition{cond("epss_score", "gte", 0.5), cond("asset_is_crown_jewel", "eq", true)}}},
	}
}

// condKey identifies a condition: field, operator and value (numbers and
// booleans as JSON, strings lower-cased).
func condKey(c vulnerability.RuleCondition) string {
	v := c.Value
	if s, ok := v.(string); ok {
		v = strings.ToLower(s)
	}
	raw, _ := json.Marshal(v)
	return c.Field + "|" + c.Operator + "|" + string(raw)
}

// coversPriority: a P0 rule whose conditions are all in the draft already
// matches every finding the draft would (and more), at the same class.
func coversPriority(have PriorityRuleRow, want PriorityDraft) bool {
	if have.Class != want.PriorityClass || len(have.Conditions) == 0 {
		return false
	}
	keys := map[string]bool{}
	for _, c := range want.Conditions {
		keys[condKey(c)] = true
	}
	for _, c := range have.Conditions {
		if !keys[condKey(c)] {
			return false
		}
	}
	return true
}

func (s *Service) priorityRules(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.decisions == nil {
		return nil, errKindNotWired
	}
	rules, err := s.decisions.PriorityRules(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	covered := func(d PriorityDraft) bool {
		return slices.ContainsFunc(rules, func(r PriorityRuleRow) bool { return coversPriority(r, d) })
	}
	var counts PriorityCounts
	if req.WithData {
		if counts, err = s.decisions.PriorityCounts(ctx, tenantID, req.Scope); err != nil {
			return nil, err
		}
	}
	byKey := map[string]int{"kevCrownJewel": counts.KEVCrownJewel, "kevPublic": counts.KEVPublic, "epssCrownJewel": counts.EPSSCrownJewel}
	var out []Suggestion
	for _, p := range priorityDrafts() {
		if covered(p.d) {
			continue
		}
		if c := byKey[p.key]; c > 0 {
			out = append(out, Suggestion{ID: "data." + p.key, Source: SourceData, Tighten: true,
				Text: "priority." + p.key + "Data", Params: map[string]string{paramCount: n(c)}, Rule: p.d})
		}
		out = append(out, Suggestion{ID: "template." + p.key, Source: SourceTemplate, Tighten: true,
			Text: "priority." + p.key, Rule: p.d})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Scope exclusions
// ---------------------------------------------------------------------------

// ExclusionDraft is the put-out-of-scope form.
type ExclusionDraft struct {
	Pattern string `json:"pattern"`
	Kind    string `json:"kind" enums:"not_ours"`
}

func (s *Service) scopeExclusions(ctx context.Context, tenantID shared.ID, req Request) ([]Suggestion, error) {
	if s.decisions == nil || s.exclusions == nil {
		return nil, errKindNotWired
	}
	// No templates: an exclusion stops scans, so only a decision the
	// organization already made is repeated.
	if !req.WithData {
		return nil, nil
	}
	assets, err := s.decisions.NotOursAssets(ctx, tenantID, req.Scope, maxDataRows)
	if err != nil {
		return nil, err
	}
	active, err := s.exclusions.ListActive(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var out []Suggestion
	for _, a := range assets {
		if len(out) == 5 {
			break
		}
		if slices.ContainsFunc(active, func(e *scope.Exclusion) bool { return e.Matches(a.Name) }) {
			continue
		}
		out = append(out, Suggestion{ID: "data.notOurs." + strings.ToLower(a.Name), Source: SourceData,
			Text: "scopeExclusion.notOurs", Params: map[string]string{"name": a.Name},
			Rule: ExclusionDraft{Pattern: a.Name, Kind: string(scope.ExclusionKindNotOurs)}})
	}
	return out, nil
}
