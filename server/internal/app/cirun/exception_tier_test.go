package cirun

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type levelRules struct {
	rules []*suppression.Rule
	needs *approvalpolicy.RuleNeeds
	err   error
}

func (l levelRules) ListActiveRules(context.Context, shared.ID) ([]*suppression.Rule, error) {
	return l.rules, nil
}

func (l levelRules) RuleNeeds(context.Context, shared.ID) (*approvalpolicy.RuleNeeds, error) {
	return l.needs, l.err
}

func gateRule(tenantID shared.ID, tier string) *suppression.Rule {
	requester, approver, now := shared.NewID(), shared.NewID(), time.Now()
	r := suppression.ReconstituteRule(suppression.RuleData{ID: shared.NewID(), TenantID: tenantID, RuleID: "py.md5", Name: "internal name " + tier,
		SuppressionType: suppression.SuppressionTypeFalsePositive, Status: suppression.RuleStatusApproved,
		RequestedBy: requester, ApprovedBy: &approver, ApprovedAt: &now})
	r.SetPolicy(tier, approvalpolicy.Tier(tier).RequiredApprovals())
	return r
}

// The gate asks as many approvals of an exception as the import does: one
// that is short leaves the finding counted, and the answer says why without
// naming the exception (the answer reaches pipeline logs).
func TestGate_ExceptionShortOfApproval(t *testing.T) {
	tenantID, assetID := shared.NewID(), shared.NewID()
	always := &approvalpolicy.RuleNeeds{FPLevel: approvalpolicy.FPLevelAll, AcceptLevel: approvalpolicy.FPLevelAll}
	off := &approvalpolicy.RuleNeeds{FPLevel: approvalpolicy.FPLevelOff, AcceptLevel: approvalpolicy.FPLevelOff}
	for _, tc := range []struct {
		name    string
		rules   levelRules
		linked  bool
		blocked bool
	}{
		{"one other person, critical finding", levelRules{rules: []*suppression.Rule{gateRule(tenantID, "peer")}, needs: always}, false, true},
		{"the same, applied to the finding before", levelRules{rules: []*suppression.Rule{gateRule(tenantID, "peer")}, needs: always}, true, true},
		{"another exception has enough approvals", levelRules{rules: []*suppression.Rule{gateRule(tenantID, "peer"), gateRule(tenantID, "security")}, needs: always}, false, false},
		{"level off", levelRules{rules: []*suppression.Rule{gateRule(tenantID, "single")}, needs: off}, false, false},
		{"levels not read", levelRules{rules: []*suppression.Rule{gateRule(tenantID, "security")}, err: errors.New("down")}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{rules: tc.rules, log: logger.NewNop()}
			fs := []cirun.RunFinding{{ID: shared.NewID(), Fingerprint: "fp", RuleID: "py.md5", Severity: "critical", Status: "new", Suppressed: tc.linked}}
			s.applyActiveRules(context.Background(), tenantID, fs, assetID)
			v := cirun.Evaluate(cirun.GateInput{Policy: cirun.DefaultGatePolicy(), Findings: fs, Now: time.Now()})
			if (v.Verdict == cirun.VerdictFail) != tc.blocked {
				t.Fatalf("verdict %s, blocked want %v", v.Verdict, tc.blocked)
			}
			if !tc.blocked || tc.rules.err != nil {
				return
			}
			var r *cirun.GateReason
			for i := range v.Reasons {
				if v.Reasons[i].FindingID != "" {
					r = &v.Reasons[i]
				}
			}
			if r == nil || !r.ExceptionShort || !strings.Contains(r.Message, "exception") || strings.Contains(r.Message, "internal name") || r.Exception != "" {
				t.Fatalf("reason %+v", r)
			}
		})
	}
}

type fingerprintRepo struct {
	cirun.Repository
	findings []cirun.RunFinding
}

func (r fingerprintRepo) FindingsByFingerprints(context.Context, shared.ID, shared.ID, []string) ([]cirun.RunFinding, error) {
	return append([]cirun.RunFinding(nil), r.findings...), nil
}

// The console names the exception of a reason when it asks for it; the names
// are read now, not from the stored verdict.
func TestNameShortExceptions(t *testing.T) {
	tenantID, assetID := shared.NewID(), shared.NewID()
	always := &approvalpolicy.RuleNeeds{FPLevel: approvalpolicy.FPLevelAll, AcceptLevel: approvalpolicy.FPLevelAll}
	s := &Service{log: logger.NewNop(), rules: levelRules{rules: []*suppression.Rule{gateRule(tenantID, "peer")}, needs: always},
		repo: fingerprintRepo{findings: []cirun.RunFinding{{Fingerprint: "fp", RuleID: "py.md5", Severity: "critical", Status: "new"}}}}
	v := &Verdict{}
	v.Reasons = []cirun.GateReason{{Fingerprint: "fp", ExceptionShort: true}, {Fingerprint: "other"}}
	s.NameShortExceptions(context.Background(), &cirun.Run{TenantID: tenantID, RepositoryAssetID: assetID}, v)
	if v.Reasons[0].Exception != "internal name peer" || v.Reasons[1].Exception != "" {
		t.Fatalf("reasons %+v", v.Reasons)
	}
}

// A verdict strangers read says nothing about the organization's exceptions.
func TestPublicVerdict_LeavesOutTheException(t *testing.T) {
	v := &Verdict{GateVerdict: cirun.Evaluate(cirun.GateInput{Policy: cirun.DefaultGatePolicy(), Now: time.Now(), BaselineKnown: true,
		Findings: []cirun.RunFinding{{ID: shared.NewID(), Fingerprint: "fp", RuleID: "py.md5", Severity: "critical", Status: "new", ExceptionShort: true}}})}
	found := false
	for _, r := range v.Reasons {
		found = found || strings.Contains(r.Message, "exception")
	}
	if !found {
		t.Fatalf("the organization's own verdict does not say it: %+v", v.Reasons)
	}
	for _, r := range publicVerdict(&cirun.Run{PullRequest: "1"}, v, "").Reasons {
		if r.ExceptionShort || r.Exception != "" || strings.Contains(r.Message, "exception") {
			t.Fatalf("public reason %+v", r)
		}
	}
}
