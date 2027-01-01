package finding

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A version match that no scan confirmed is capped (P2 below 80% confidence,
// P3 on a provider's shared front end). Every path that computes a class must
// apply that cap, or each recompute reads as a raise.

const capCVE = "CVE-2019-11043"

// cappedMatch is a version match on a public asset with EPSS 0.88: uncapped it
// classifies P1.
func cappedMatch(t *testing.T, tenantID shared.ID) (*vulnerability.Finding, *asset.Asset) {
	t.Helper()
	a, err := asset.NewAssetWithTenant(tenantID, "www.example.com", asset.AssetTypeDomain, asset.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateExposure(asset.ExposurePublic); err != nil {
		t.Fatal(err)
	}
	f, err := vulnerability.NewFinding(tenantID, a.ID(), vulnerability.FindingSourceVA, softwarematch.ToolName,
		vulnerability.SeverityMedium, "version match")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetClassification(capCVE, nil, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	confidence := 65
	if err := f.SetConfidence(&confidence); err != nil {
		t.Fatal(err)
	}
	f.SetEPSSScore(0.88)
	return f, a
}

func onSharedFrontEnd(f *vulnerability.Finding) {
	f.SetMetadata("version_match", map[string]any{"hosted_by": "example-cdn"})
}

func newCapSvc(kev KEVRepository, audit PriorityAuditRepository, pub PriorityChangePublisher) *PriorityClassificationService {
	s := NewPriorityClassificationService(nil, nil, emptyEPSS{}, kev, stubRuleRepo{}, audit, logger.NewNop())
	if pub != nil {
		s.SetChangePublisher(pub)
	}
	return s
}

func classifyBatch(t *testing.T, s *PriorityClassificationService, tenantID shared.ID, f *vulnerability.Finding, a *asset.Asset) {
	t.Helper()
	if err := s.EnrichAndClassifyBatch(context.Background(), tenantID, []*vulnerability.Finding{f},
		map[shared.ID]*asset.Asset{a.ID(): a}); err != nil {
		t.Fatal(err)
	}
}

func explainCapped(t *testing.T, f *vulnerability.Finding, a *asset.Asset) *PriorityExplanation {
	t.Helper()
	exp, err := newExplainSvc(&explainFindingRepo{f: f}, &explainAssetRepo{a: a}).
		ExplainFinding(context.Background(), shared.NewID(), shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	return exp
}

func TestExplainFinding_CappedVersionMatchIsNotStale(t *testing.T) {
	f, a := cappedMatch(t, shared.NewID())
	f.SetPriorityClassification(vulnerability.PriorityP2, "capped")

	exp := explainCapped(t, f, a)
	if exp.ComputedClass != "P2" || exp.Class != "P2" || exp.Stale {
		t.Fatalf("computed=%s class=%s stale=%v, want P2, not stale", exp.ComputedClass, exp.Class, exp.Stale)
	}
	if exp.Reason != vulnerability.PotentialCapReason || exp.ComputedReason != vulnerability.PotentialCapReason {
		t.Fatalf("reason = %q, want the cap's", exp.Reason)
	}
}

func TestExplainFinding_SharedHostingCapIsNotStale(t *testing.T) {
	f, a := cappedMatch(t, shared.NewID())
	onSharedFrontEnd(f)
	f.SetPriorityClassification(vulnerability.PriorityP3, vulnerability.SharedHostingCapReason)

	exp := explainCapped(t, f, a)
	if exp.ComputedClass != "P3" || exp.Stale || exp.Reason != vulnerability.SharedHostingCapReason {
		t.Fatalf("computed=%s stale=%v reason=%q, want P3 by the shared hosting cap", exp.ComputedClass, exp.Stale, exp.Reason)
	}
}

func TestExplainFinding_RealDifferenceStaysStale(t *testing.T) {
	f, a := cappedMatch(t, shared.NewID())
	f.SetPriorityClassification(vulnerability.PriorityP3, "older verdict")

	exp := explainCapped(t, f, a)
	if exp.ComputedClass != "P2" || !exp.Stale {
		t.Fatalf("computed=%s stale=%v, want P2 and stale", exp.ComputedClass, exp.Stale)
	}
}

func TestEnrichAndClassify_CappedMatchWritesNoAuditAndNoEvent(t *testing.T) {
	tenantID := shared.NewID()
	f, a := cappedMatch(t, tenantID)
	f.SetPriorityClassification(vulnerability.PriorityP2, "capped")
	audit, pub := &fakePriorityAuditRepo{}, &changeRecorder{}
	svc := newCapSvc(emptyKEV{}, audit, pub)

	for range 2 {
		classifyBatch(t, svc, tenantID, f, a)
		if err := svc.ClassifyFinding(context.Background(), tenantID, f, a); err != nil {
			t.Fatal(err)
		}
	}
	if len(audit.entries) != 0 || len(pub.ids) != 0 || classOf(t, f) != "P2" {
		t.Fatalf("class %s, audit entries %d, events %d, want P2, 0, 0", classOf(t, f), len(audit.entries), len(pub.ids))
	}
}

func TestEnrichAndClassify_FirstClassificationAuditsTheCappedClass(t *testing.T) {
	tenantID := shared.NewID()
	for name, classify := range map[string]func(*PriorityClassificationService, *vulnerability.Finding, *asset.Asset){
		"batch": func(s *PriorityClassificationService, f *vulnerability.Finding, a *asset.Asset) {
			classifyBatch(t, s, tenantID, f, a)
		},
		"single": func(s *PriorityClassificationService, f *vulnerability.Finding, a *asset.Asset) {
			if err := s.ClassifyFinding(context.Background(), tenantID, f, a); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f, a := cappedMatch(t, tenantID)
		audit := &fakePriorityAuditRepo{}
		classify(newCapSvc(emptyKEV{}, audit, nil), f, a)
		if len(audit.entries) != 1 || audit.entries[0].NewClass != vulnerability.PriorityP2 {
			t.Fatalf("%s: audit entries %+v, want one with P2", name, audit.entries)
		}
		if audit.entries[0].Reason != vulnerability.PotentialCapReason {
			t.Fatalf("%s: reason %q, want the cap's", name, audit.entries[0].Reason)
		}
	}
}

func TestEnrichAndClassify_KEVArrivalLiftsTheCapOnce(t *testing.T) {
	tenantID := shared.NewID()
	f, a := cappedMatch(t, tenantID)
	f.SetPriorityClassification(vulnerability.PriorityP2, "capped")
	audit, pub := &fakePriorityAuditRepo{}, &changeRecorder{}
	svc := newCapSvc(kevOf{capCVE}, audit, pub)

	classifyBatch(t, svc, tenantID, f, a)
	classifyBatch(t, svc, tenantID, f, a)
	if classOf(t, f) != "P0" || len(audit.entries) != 1 || len(pub.ids) != 1 {
		t.Fatalf("class %s, audit entries %d, events %d, want P0, 1, 1", classOf(t, f), len(audit.entries), len(pub.ids))
	}
}

func TestEnrichAndClassify_ManualClassAndOtherToolsAreNotCapped(t *testing.T) {
	tenantID := shared.NewID()

	manual, a := cappedMatch(t, tenantID)
	manual.OverridePriorityClass(vulnerability.PriorityP1, "set by a person", shared.NewID())
	classifyBatch(t, newCapSvc(emptyKEV{}, stubAuditRepo{}, nil), tenantID, manual, a)
	if exp := explainCapped(t, manual, a); classOf(t, manual) != "P1" || exp.Class != "P1" || exp.ComputedClass != "P1" || exp.Stale {
		t.Fatalf("manual: stored %s, class %s, computed %s, stale %v", classOf(t, manual), exp.Class, exp.ComputedClass, exp.Stale)
	}

	other, b := criticalReachableFinding(t, tenantID)
	confidence := 65
	if err := other.SetConfidence(&confidence); err != nil {
		t.Fatal(err)
	}
	classifyBatch(t, newCapSvc(emptyKEV{}, stubAuditRepo{}, nil), tenantID, other, b)
	if classOf(t, other) != "P1" {
		t.Fatalf("other tool: %s, want P1", classOf(t, other))
	}
}

// listRepo answers one page of findings to the previews.
type listRepo struct {
	vulnerability.FindingRepository
	findings []*vulnerability.Finding
}

func (r listRepo) List(_ context.Context, _ vulnerability.FindingFilter, _ vulnerability.FindingListOptions,
	page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	return pagination.NewResult(r.findings, int64(len(r.findings)), page), nil
}

// The previews say what a recompute would do, so they cap like one.
func TestPreviews_CappedVersionMatchDoesNotMove(t *testing.T) {
	ctx, tenantID := context.Background(), shared.NewID()
	f, a := cappedMatch(t, tenantID)
	f.SetPriorityClassification(vulnerability.PriorityP2, "capped")
	repo := listRepo{findings: []*vulnerability.Finding{f}}
	assets := &explainAssetRepo{a: a}
	svc := newCapSvc(emptyKEV{}, stubAuditRepo{}, nil)
	svc.findingRepo, svc.assetRepo = repo, assets

	impact, err := svc.PreviewOwnershipFloor(ctx, tenantID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if impact.Changed != 0 {
		t.Errorf("settings preview: %+v, want no change", impact.ClassChanges)
	}

	gov := &AssetRiskGovernance{v: &VulnerabilityService{findingRepo: repo}, prio: svc, assets: assets}
	sim, err := gov.simulate(ctx, tenantID, a, asset.PriorityInputsOf(a))
	if err != nil {
		t.Fatal(err)
	}
	if sim.impact.Raised != 0 || sim.impact.ClassDrops != 0 {
		t.Errorf("asset risk preview: %+v, want no move", sim.impact.Moves)
	}

	rule, err := vulnerability.NewPriorityOverrideRule(tenantID, "raise medium", vulnerability.PriorityP1,
		[]vulnerability.RuleCondition{{Field: "severity", Operator: "in", Value: []any{"medium"}}}, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	result := &DryRunResult{Distribution: map[string]int{}}
	contexts, _ := svc.enrichAndContextualize(ctx, tenantID, repo.findings, map[shared.ID]*asset.Asset{a.ID(): a})
	for _, fc := range contexts {
		svc.tallyDryRun(result, fc, dryRunRules{draft: rule}, 5)
	}
	if result.Matched != 1 || result.Changed != 0 || result.Distribution["P2"] != 1 {
		t.Errorf("rule preview: matched %d changed %d distribution %v, want 1, 0, P2", result.Matched, result.Changed, result.Distribution)
	}
}
