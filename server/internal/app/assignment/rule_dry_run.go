package assignment

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// RuleTestFindings reads the findings a rule is tried on: first which ones,
// under the caller's own filter, then what the conditions compare, a batch at
// a time.
type RuleTestFindings interface {
	// NewestIDs returns the ids of up to limit findings of the filter, the
	// newest first.
	NewestIDs(ctx context.Context, filter vulnerability.FindingFilter, limit int) ([]shared.ID, error)
	// RuleFacts returns the facts of the findings with these ids that still
	// exist, in the order of ids.
	RuleFacts(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]vulnerability.RuleFacts, error)
	Count(ctx context.Context, filter vulnerability.FindingFilter) (int64, error)
}

// testLimits bounds one rule test.
type testLimits struct {
	findings int
	batch    int
	time     time.Duration
}

var defaultTestLimits = testLimits{findings: 50_000, batch: 1_000, time: 5 * time.Second}

const (
	ruleTestSamples       = 5
	ruleTestMessageLength = 100
)

// TestRuleResult represents the result of testing a rule against existing findings.
type TestRuleResult struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	// MatchingFindings counts the matches among the examined findings.
	MatchingFindings int64 `json:"matching_findings"`
	// Examined is how many findings the test looked at, the newest first.
	Examined int64 `json:"examined"`
	// Total is how many findings there are that the caller may see.
	Total int64 `json:"total"`
	// Complete is false when the test stopped at its limit: more findings may
	// match than were counted.
	Complete       bool                     `json:"complete"`
	TargetGroupID  string                   `json:"target_group_id"`
	SampleFindings []TestRuleFindingSummary `json:"sample_findings,omitempty"`
}

// TestRuleFindingSummary represents a finding matched during rule testing.
type TestRuleFindingSummary struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	ToolName string `json:"tool_name"`
	Message  string `json:"message"`
}

// TestRule counts the findings a rule matches (a dry run; nothing is
// assigned). It looks at every finding the caller may see, up to the limits,
// and says how many it looked at. A read that fails is an error, never "no
// match". One person runs one test at a time per server process: the mark is in
// memory, so with several replicas behind a load balancer a person can run one
// on each.
func (s *RuleService) TestRule(ctx context.Context, tenantIDStr, ruleID string) (*TestRuleResult, error) {
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	id, err := shared.IDFromString(ruleID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid rule id format", shared.ErrValidation)
	}
	rule, err := s.acRepo.GetAssignmentRule(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if s.findings == nil {
		return nil, errors.New("rule test: no finding reader is set")
	}

	// The samples and the count are findings the caller may see: their data
	// scope (an administrator still does not see a private program's findings)
	// and the pentest campaign membership rule. An unwired enforcer refuses
	// (fail closed).
	scope, err := s.dataScope.ResolveStrict(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID).WithDataScope(scope)
	caller := s.dataScope.CallerOf(ctx)
	if !caller.IsAdmin && caller.UserID != "" {
		if uid, perr := shared.IDFromString(caller.UserID); perr == nil {
			filter = filter.WithPentestMemberOrNonPentest(uid)
		}
	}

	who := tenantID.String() + "/" + caller.UserID
	if _, running := s.testing.LoadOrStore(who, struct{}{}); running {
		return nil, fmt.Errorf("%w: you already have a rule test running; wait for it to end", shared.ErrConflict)
	}
	defer s.testing.Delete(who)

	result := &TestRuleResult{RuleID: rule.ID().String(), RuleName: rule.Name(), TargetGroupID: rule.TargetGroupID().String()}
	limited, cancel := context.WithTimeout(ctx, s.testLimits.time)
	defer cancel()
	// The time limit ends the test with what was counted; every other failure,
	// and one before anything was looked at, is an error.
	outOfTime := func() bool { return limited.Err() != nil && ctx.Err() == nil }

	ids, err := s.findings.NewestIDs(limited, filter, s.testLimits.findings+1)
	if err != nil {
		if outOfTime() {
			return nil, fmt.Errorf("rule test: %w", shared.ErrQueryTimeout)
		}
		return nil, fmt.Errorf("rule test: list findings: %w", err)
	}
	result.Total, result.Complete = int64(len(ids)), true
	if len(ids) > s.testLimits.findings {
		ids, result.Complete = ids[:s.testLimits.findings], false
		if result.Total, err = s.findings.Count(limited, filter); err != nil {
			if !outOfTime() {
				return nil, fmt.Errorf("rule test: count findings: %w", err)
			}
			return nil, fmt.Errorf("rule test: %w", shared.ErrQueryTimeout)
		}
	}

	conds := rule.Conditions()
	for start := 0; start < len(ids); start += s.testLimits.batch {
		batch := ids[start:min(start+s.testLimits.batch, len(ids))]
		facts, err := s.findings.RuleFacts(limited, tenantID, batch)
		if err != nil {
			if !outOfTime() {
				return nil, fmt.Errorf("rule test: read findings: %w", err)
			}
			if result.Examined == 0 {
				return nil, fmt.Errorf("rule test: %w", shared.ErrQueryTimeout)
			}
			result.Complete = false
			break
		}
		result.Examined += int64(len(batch))
		for i := range facts {
			result.add(conds, &facts[i])
		}
	}
	return result, nil
}

func (r *TestRuleResult) add(conds accesscontrol.AssignmentConditions, f *vulnerability.RuleFacts) {
	if !matchesFacts(conds,
		findingFacts{severity: f.Severity, source: f.Source, findingType: f.FindingType, filePath: f.FilePath},
		AssetFacts{Type: asset.TypeRef{Type: asset.AssetType(f.AssetType), SubType: f.AssetSubType}, Tags: f.AssetTags}) {
		return
	}
	r.MatchingFindings++
	if len(r.SampleFindings) >= ruleTestSamples {
		return
	}
	msg := safetext.RedactSecrets(pentesttext.CopyOf(f.ID, vulnerability.FindingSource(f.Source), f.Message))
	if runes := []rune(msg); len(runes) > ruleTestMessageLength {
		msg = string(runes[:ruleTestMessageLength]) + "..."
	}
	r.SampleFindings = append(r.SampleFindings, TestRuleFindingSummary{
		ID: f.ID.String(), Severity: f.Severity, Source: f.Source, ToolName: f.ToolName, Message: msg,
	})
}
