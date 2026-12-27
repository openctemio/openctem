package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type savedRules []*vulnerability.PriorityOverrideRule

func (r savedRules) ListActiveByTenant(context.Context, shared.ID) ([]*vulnerability.PriorityOverrideRule, error) {
	return r, nil
}

// The preview of an edited rule says what the edit does: who enters the rule,
// who leaves it, and nothing for a finding an earlier rule decides
// (docs/specs/priority-rule-edit-preview.md, R3).
func TestDryRunRuleEdit_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	asset := seedPublicAsset(ctx, t, db, tenant)
	for _, severity := range []string{"critical", "critical", "high", "high", "high", "low"} {
		seedFinding(ctx, t, db, tenant, asset, "sca", severity, "new")
	}
	rule := func(id shared.ID, class vulnerability.PriorityClass, severity string, order int) *vulnerability.PriorityOverrideRule {
		return vulnerability.ReconstitutePriorityOverrideRule(vulnerability.PriorityOverrideRuleData{
			ID: id, TenantID: tenant, Name: severity, PriorityClass: class, IsActive: true, EvaluationOrder: order, CreatedAt: time.Now(),
			Conditions: []vulnerability.RuleCondition{{Field: "severity", Operator: "eq", Value: severity}},
		})
	}
	id := shared.NewID()
	run := func(draft *vulnerability.PriorityOverrideRule, saved ...*vulnerability.PriorityOverrideRule) finding.DryRunResult {
		t.Helper()
		log := logger.NewNop()
		s := finding.NewPriorityClassificationService(NewFindingRepository(&DB{DB: db}), NewAssetRepository(&DB{DB: db}),
			fakeEPSSRepo{}, fakeKEVRepo{}, savedRules(saved), fakeAuditRepo{}, log)
		s.SetDataScope(datascope.New(NewDataScopeRepository(&DB{DB: db}), nil, log))
		res, err := s.DryRunRuleEdit(ctx, tenant, draft, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if _, err := db.ExecContext(ctx, `UPDATE findings SET priority_class = CASE WHEN severity = 'critical' THEN 'P0' ELSE 'P3' END WHERE tenant_id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	saved := rule(id, vulnerability.PriorityP0, "critical", 50)

	// Critical findings leave the rule, high ones enter it.
	res := run(rule(id, vulnerability.PriorityP0, "high", 50), saved)
	if res.Matched != 3 || res.Released != 2 || res.Changed != 5 {
		t.Errorf("other conditions: matched %d, released %d, changed %d, want 3, 2, 5", res.Matched, res.Released, res.Changed)
	}
	// Another class for the same findings: they stay, with the new class.
	res = run(rule(id, vulnerability.PriorityP1, "critical", 50), saved)
	if res.Matched != 2 || res.Released != 0 || res.Changed != 2 || res.Distribution["P1"] != 2 {
		t.Errorf("another class: %+v", res)
	}
	// A rule that comes first decides: the edit changes nothing.
	res = run(rule(id, vulnerability.PriorityP1, "critical", 50), rule(shared.NewID(), vulnerability.PriorityP0, "critical", 90), saved)
	if res.Matched != 2 || res.Changed != 0 {
		t.Errorf("an earlier rule: matched %d, changed %d, want 2, 0", res.Matched, res.Changed)
	}
	// Moved in front of it, the draft decides.
	res = run(rule(id, vulnerability.PriorityP1, "critical", 95), rule(shared.NewID(), vulnerability.PriorityP0, "critical", 90), saved)
	if res.Changed != 2 {
		t.Errorf("moved first: changed %d, want 2", res.Changed)
	}
}
