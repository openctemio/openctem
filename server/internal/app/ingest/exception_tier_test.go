package ingest

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// levelChecker is a rule source whose organization has approval levels.
type levelChecker struct {
	stubSuppressionChecker
	needs     *approvalpolicy.RuleNeeds
	needsErr  error
	needsRead int
}

func (c *levelChecker) RuleNeeds(context.Context, shared.ID) (*approvalpolicy.RuleNeeds, error) {
	c.needsRead++
	return c.needs, c.needsErr
}

func levels(level string) *approvalpolicy.RuleNeeds {
	return &approvalpolicy.RuleNeeds{FPLevel: level, AcceptLevel: level}
}

func tierRule(tenantID shared.ID, tier string) *suppression.Rule {
	r := buildRule(tenantID, suppression.RuleStatusApproved, "semgrep", "sql-injection", nil)
	r.SetPolicy(tier, approvalpolicy.Tier(tier).RequiredApprovals())
	return r
}

type assetByID struct {
	asset.Repository
	a *asset.Asset
}

func (r assetByID) GetByID(_ context.Context, _, id shared.ID) (*asset.Asset, error) {
	if r.a == nil || r.a.ID() != id {
		return nil, shared.ErrNotFound
	}
	return r.a, nil
}

// markingClassifier gives every finding what the enrichment found, and keeps
// back who is announced until asked.
type markingClassifier struct {
	mark       func(*vulnerability.Finding)
	err        error
	incomplete bool
	announced  []shared.ID
}

func (c *markingClassifier) EnrichAndClassifyBatch(ctx context.Context, tid shared.ID, fs []*vulnerability.Finding, as map[shared.ID]*asset.Asset) error {
	announce, err := c.EnrichAndClassifyQuietly(ctx, tid, fs, as)
	if err != nil {
		return err
	}
	announce(ctx, func(*vulnerability.Finding) bool { return true })
	return nil
}

func (c *markingClassifier) EnrichAndClassifyQuietly(_ context.Context, _ shared.ID, fs []*vulnerability.Finding, _ map[shared.ID]*asset.Asset) (func(context.Context, func(*vulnerability.Finding) bool), error) {
	if c.err != nil {
		return nil, c.err
	}
	for _, f := range fs {
		if c.mark != nil {
			c.mark(f)
		}
	}
	return func(_ context.Context, keep func(*vulnerability.Finding) bool) {
		for _, f := range fs {
			if keep(f) {
				c.announced = append(c.announced, f.ID())
			}
		}
	}, map[bool]error{true: vulnerability.ErrPriorityIncomplete}[c.incomplete]
}

type slaSeen struct{ ids []shared.ID }

func (s *slaSeen) ApplyBatch(_ context.Context, _ shared.ID, fs []*vulnerability.Finding) error {
	for _, f := range fs {
		s.ids = append(s.ids, f.ID())
	}
	return nil
}

// decide runs the steps between building new findings and writing them.
func decide(t *testing.T, checker SuppressionChecker, classifier PriorityClassifier, a *asset.Asset, fs ...*vulnerability.Finding) (map[int]shared.ID, *slaSeen) {
	t.Helper()
	p := NewFindingProcessor(&stubFindingRepository{}, nil, assetByID{a: a}, logger.NewNop())
	p.SetSuppressionChecker(checker)
	if classifier != nil {
		p.SetPriorityClassifier(classifier)
	}
	sla := &slaSeen{}
	p.SetSLAApplier(sla)
	return p.classifyAndDecide(context.Background(), fs[0].TenantID(), fs, nil), sla
}

func exceptionFixture(t *testing.T, severity vulnerability.Severity) (*asset.Asset, *vulnerability.Finding) {
	t.Helper()
	a, err := asset.NewAssetWithTenant(shared.NewID(), "app-01", asset.AssetTypeDomain, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateExposure(asset.ExposurePrivate); err != nil {
		t.Fatal(err)
	}
	f, err := vulnerability.NewFinding(a.TenantID(), a.ID(), vulnerability.FindingSourceSAST, "semgrep", severity, "m")
	if err != nil {
		t.Fatal(err)
	}
	f.SetRuleID("sql-injection")
	return a, f
}

func TestExceptionTier_NeededByTheFinding(t *testing.T) {
	const off, serious, always = approvalpolicy.FPLevelOff, approvalpolicy.FPLevelHighAndAbove, approvalpolicy.FPLevelAll
	kev := func(f *vulnerability.Finding) { f.SetIsInKEV(true) }
	for _, tc := range []struct {
		name     string
		level    string
		tier     string
		severity vulnerability.Severity
		mark     func(*vulnerability.Finding)
		jewel    bool
		closed   bool
	}{
		{"serious only, one person, critical", serious, "single", vulnerability.SeverityCritical, nil, false, false},
		{"serious only, one person, low", serious, "single", vulnerability.SeverityLow, nil, false, true},
		{"serious only, one person, low on the known-exploited list", serious, "single", vulnerability.SeverityLow, kev, false, false},
		{"serious only, one person, low on a crown jewel", serious, "single", vulnerability.SeverityLow, nil, true, false},
		{"always, one other person, low", always, "peer", vulnerability.SeverityLow, nil, false, true},
		{"always, one other person, critical", always, "peer", vulnerability.SeverityCritical, nil, false, false},
		{"always, security, critical", always, "security", vulnerability.SeverityCritical, nil, false, true},
		{"off, one person, critical", off, "single", vulnerability.SeverityCritical, nil, false, true},
		{"off, one person, known exploited", off, "single", vulnerability.SeverityLow, kev, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, f := exceptionFixture(t, tc.severity)
			a.SetCrownJewel(tc.jewel)
			rule := tierRule(f.TenantID(), tc.tier)
			checker := &levelChecker{stubSuppressionChecker: stubSuppressionChecker{rules: []*suppression.Rule{rule}}, needs: levels(tc.level)}
			got, _ := decide(t, checker, &markingClassifier{mark: tc.mark}, a, f)
			if closed := len(got) == 1; closed != tc.closed || (f.Status() == vulnerability.FindingStatusFalsePositive) != tc.closed {
				t.Fatalf("closed %v status %s, want closed %v", closed, f.Status(), tc.closed)
			}
		})
	}
}

// The next rule that matches is tried when the first is short of approval.
func TestExceptionTier_NextRuleIsTried(t *testing.T) {
	a, f := exceptionFixture(t, vulnerability.SeverityCritical)
	weak, strong := tierRule(f.TenantID(), "peer"), tierRule(f.TenantID(), "security")
	checker := &levelChecker{stubSuppressionChecker: stubSuppressionChecker{rules: []*suppression.Rule{weak, strong}}, needs: levels(approvalpolicy.FPLevelAll)}
	if got, _ := decide(t, checker, &markingClassifier{}, a, f); got[0] != strong.ID() {
		t.Fatalf("decided by %v, want the rule approved by enough people", got)
	}
}

// Facts that could not be read count as the most serious ones.
func TestExceptionTier_UnknownFactsAreSerious(t *testing.T) {
	a, f := exceptionFixture(t, vulnerability.SeverityLow)
	for name, tc := range map[string]struct {
		classifier PriorityClassifier
		asset      *asset.Asset
	}{
		"classification failed": {&markingClassifier{err: errors.New("down")}, a},
		"asset not read":        {&markingClassifier{}, nil},
		"a source not read":     {&markingClassifier{incomplete: true}, a},
	} {
		checker := &levelChecker{stubSuppressionChecker: stubSuppressionChecker{rules: []*suppression.Rule{tierRule(f.TenantID(), "single")}},
			needs: levels(approvalpolicy.FPLevelHighAndAbove)}
		if got, _ := decide(t, checker, tc.classifier, tc.asset, f); len(got) != 0 {
			t.Errorf("%s: closed", name)
		}
	}
}

// A rule from before tiers were stored: one other person approved it, or its
// author did.
func TestExceptionTier_RuleWithoutTier(t *testing.T) {
	a, f := exceptionFixture(t, vulnerability.SeverityLow)
	byOther := buildRule(f.TenantID(), suppression.RuleStatusApproved, "semgrep", "sql-injection", nil)
	d := ruleData(byOther)
	d.ApprovedBy = &d.RequestedBy
	byAuthor := suppression.ReconstituteRule(d)
	for _, tc := range []struct {
		rule *suppression.Rule
		want int
	}{{byAuthor, 0}, {byOther, 1}} {
		checker := &levelChecker{stubSuppressionChecker: stubSuppressionChecker{rules: []*suppression.Rule{tc.rule}}, needs: levels(approvalpolicy.FPLevelAll)}
		if got, _ := decide(t, checker, &markingClassifier{}, a, f); len(got) != tc.want {
			t.Errorf("tier %s: %d closed, want %d", tc.rule.ApprovedTier(), len(got), tc.want)
		}
	}
}

// A finding a rule closes in this import announces no priority and gets no
// due date; the open one of the same import does both.
func TestExceptionTier_ClosedFindingIsQuiet(t *testing.T) {
	a, closed := exceptionFixture(t, vulnerability.SeverityLow)
	open, err := vulnerability.NewFinding(a.TenantID(), a.ID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityLow, "m")
	if err != nil {
		t.Fatal(err)
	}
	open.SetRuleID("another-rule")
	classifier := &markingClassifier{}
	checker := &levelChecker{stubSuppressionChecker: stubSuppressionChecker{rules: []*suppression.Rule{tierRule(a.TenantID(), "peer")}}, needs: levels(approvalpolicy.FPLevelAll)}
	got, sla := decide(t, checker, classifier, a, closed, open)
	if len(got) != 1 || closed.Status() != vulnerability.FindingStatusFalsePositive {
		t.Fatalf("decisions %v", got)
	}
	want := []shared.ID{open.ID()}
	if !slices.Equal(classifier.announced, want) || !slices.Equal(sla.ids, want) {
		t.Fatalf("announced %v, due dates %v, want only the open finding %v", classifier.announced, sla.ids, want)
	}
}

// The levels are read once per import, only when the organization has active
// rules, before anything is written; an error stops the import.
func TestExceptionTier_LevelsReadOncePerImport(t *testing.T) {
	tenantID := shared.NewID()
	svc := &Service{findingProcessor: NewFindingProcessor(&stubFindingRepository{}, nil, nil, logger.NewNop())}
	checker := &levelChecker{needs: levels(approvalpolicy.FPLevelAll)}
	svc.SetSuppressionChecker(checker)
	if _, err := svc.loadPolicySnapshot(context.Background(), tenantID); err != nil || checker.needsRead != 0 {
		t.Fatalf("no rules: levels read %d times, %v", checker.needsRead, err)
	}
	checker.rules = []*suppression.Rule{tierRule(tenantID, "peer")}
	snap, err := svc.loadPolicySnapshot(context.Background(), tenantID)
	if err != nil || checker.needsRead != 1 || snap.needs == nil {
		t.Fatalf("with rules: levels read %d times, %v", checker.needsRead, err)
	}
	checker.needsErr = errors.New("down")
	if _, err := svc.loadPolicySnapshot(context.Background(), tenantID); err == nil {
		t.Fatal("an import went on without the levels")
	}
}

// The notice about critical findings that wait for a check leaves out what a
// rule closed in the same import.
func TestExceptionTier_ClosedFindingIsNotInTheHeldNotice(t *testing.T) {
	a, closed := exceptionFixture(t, vulnerability.SeverityCritical)
	open, err := vulnerability.NewFinding(a.TenantID(), a.ID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityCritical, "m")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*vulnerability.Finding{closed, open} {
		f.Hold(vulnerability.HoldTimingBased)
	}
	if err := closed.ApplyPlatformTransition(vulnerability.FindingStatusFalsePositive, resolutionSuppressed); err != nil {
		t.Fatal(err)
	}
	var told []shared.ID
	ctx := context.WithValue(context.Background(), screenNoticeKey{}, screenNotice(func(_ context.Context, _ shared.ID, held []vulnerability.HeldFinding) {
		for _, h := range held {
			told = append(told, h.ID)
		}
	}))
	fs := []*vulnerability.Finding{closed, open}
	p := NewFindingProcessor(&stubFindingRepository{}, nil, nil, logger.NewNop())
	p.afterCreate(ctx, a.TenantID(), &Output{}, fs, fs, map[int]struct{}{0: {}, 1: {}}, nil)
	if !slices.Equal(told, []shared.ID{open.ID()}) {
		t.Fatalf("told about %v, want only the open finding %s", told, open.ID())
	}
}
