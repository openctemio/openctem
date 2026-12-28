package finding

// Suppression rules under the approval policy
// (server/docs/rfcs/RFC-111-approval-policy.md): a rule is evaluated over the
// worst open finding it matches, with the organization's policy and security
// pool; the approver pool is the members who may approve rules, minus the
// requester, whoever changed what the rule matches, and the owners of the
// matched findings' assets.

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
)

// rulePolicyInputs reads the facts, owners and approvers of a rule
// (*postgres.SuppressionRepository).
type rulePolicyInputs interface {
	RulePolicyInputs(ctx context.Context, rule *suppression.Rule, limit int) ([]approvalpolicy.Facts, []shared.ID, []shared.ID, error)
	RuleEditors(ctx context.Context, tenantID, ruleID shared.ID) ([]shared.ID, error)
}

// RulePolicyEvaluator evaluates suppression rules (suppression.PolicySource).
type RulePolicyEvaluator struct {
	svc   *VulnerabilityService
	rules rulePolicyInputs
}

var _ suppression.PolicySource = (*RulePolicyEvaluator)(nil)

// NewRulePolicyEvaluator returns the evaluator of suppression rules.
func NewRulePolicyEvaluator(svc *VulnerabilityService, rules rulePolicyInputs) *RulePolicyEvaluator {
	return &RulePolicyEvaluator{svc: svc, rules: rules}
}

// EvaluateRule evaluates rule under its organization's policy now.
func (e *RulePolicyEvaluator) EvaluateRule(ctx context.Context, rule *suppression.Rule) (approvalpolicy.Result, error) {
	op, err := e.svc.orgApprovalPolicy(ctx, rule.TenantID())
	if err != nil {
		return approvalpolicy.Result{}, err
	}
	facts, owners, approvers, err := e.rules.RulePolicyInputs(ctx, rule, suppression.MaxFindingsAppliedOnApprove)
	if err != nil {
		return approvalpolicy.Result{}, err
	}
	editors, err := e.rules.RuleEditors(ctx, rule.TenantID(), rule.ID())
	if err != nil {
		return approvalpolicy.Result{}, err
	}
	if id := rule.NewEditor(); !id.IsZero() {
		editors = append(editors, id)
	}
	inPool, err := e.svc.securityPoolMembers(ctx, rule.TenantID(), op)
	if err != nil {
		return approvalpolicy.Result{}, err
	}
	cands := make([]approvalpolicy.Candidate, 0, len(approvers))
	for _, id := range approvers {
		cands = append(cands, approvalpolicy.Candidate{UserID: id, InSecurityPool: inPool[id]})
	}
	// The rule follows the organization's levels (research note 549 OD-6):
	// its requester may decide it alone only when they may approve rules
	// themselves (they are in the approver pool), the rule was made by a
	// person (never an automation or an AI agent), and they own no matched
	// asset (Evaluate).
	requester := rule.RequestedBy()
	return approvalpolicy.Evaluate(op.policy, approvalpolicy.Request{
		Kind: suppression.KindOf(rule.SuppressionType()), Facts: approvalpolicy.WorstFacts(facts),
		RequesterID: requester, AssetOwners: owners, Approvers: cands, Editors: editors,
		SecurityPoolConfigured: op.poolConfigured,
		FPLevel:                op.fpLevel, AcceptLevel: op.acceptLevel,
		RequesterCanApprove: !requester.IsZero() && containsApprover(approvers, requester),
		AutomationMade:      requester.IsZero() || rule.RequestedByActor() != "",
	}), nil
}

// RuleNeeds is what the organization asks of the approval of a rule now.
func (e *RulePolicyEvaluator) RuleNeeds(ctx context.Context, tenantID shared.ID) (*approvalpolicy.RuleNeeds, error) {
	op, err := e.svc.orgApprovalPolicy(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return &approvalpolicy.RuleNeeds{Policy: op.policy, FPLevel: op.fpLevel, AcceptLevel: op.acceptLevel}, nil
}

// containsApprover reports whether id is among the members who may approve
// rules.
func containsApprover(approvers []shared.ID, id shared.ID) bool {
	for _, a := range approvers {
		if a == id {
			return true
		}
	}
	return false
}
