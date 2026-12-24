package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding stored before the rule's text was kept gets it with the next
// report of the same tool, and the rule's text makes no remediation group.
func TestEnrichBatch_FillsRuleTextOnStoredFinding(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewFindingRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	fp := "fp-rule-text-" + shared.NewID().String()

	stored := map[shared.ID]shared.ID{} // tenant -> finding
	for _, owner := range []shared.ID{tenant, other} {
		f, err := vulnerability.NewFinding(owner, seedTestAsset(ctx, t, db, owner), vulnerability.FindingSourceSAST, "Semgrep OSS", vulnerability.SeverityHigh, "Semgrep Finding: x")
		if err != nil {
			t.Fatal(err)
		}
		f.SetFingerprint(fp)
		f.SetRuleID("x")
		f.SetDescription("Semgrep Finding: x")
		if err := repo.Create(ctx, f); err != nil {
			t.Fatalf("create: %v", err)
		}
		stored[owner] = f.ID()
	}

	const advice = "Bind the value. Driver 2.9.1 and later does it for you."
	again, _ := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceSAST, "Semgrep OSS", vulnerability.SeverityHigh, "The value of name goes into the query.")
	again.SetFingerprint(fp)
	again.SetRuleID("x")
	again.SetDescription("Semgrep Finding: x\n\nThe long description.")
	again.SetRecommendation(advice)
	again.SetRemediation(&vulnerability.FindingRemediation{Recommendation: advice, FromRule: true})
	if _, err := repo.EnrichBatchByFingerprints(ctx, tenant, []*vulnerability.Finding{again}, "scan-2"); err != nil {
		t.Fatalf("enrich: %v", err)
	}

	read := func(owner shared.ID) (description, message, recommendation string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT description, message, COALESCE(remediation->>'recommendation', '')
			FROM findings WHERE id = $1 AND tenant_id = $2`, stored[owner].String(), owner.String()).
			Scan(&description, &message, &recommendation); err != nil {
			t.Fatal(err)
		}
		return
	}
	d, m, r := read(tenant)
	if d != again.Description() || m != again.Message() || r != advice {
		t.Fatalf("stored = %q, %q, %q", d, m, r)
	}
	if d, m, r = read(other); d != "Semgrep Finding: x" || m != "Semgrep Finding: x" || r != "" {
		t.Fatalf("another organization's finding changed: %q, %q, %q", d, m, r)
	}

	keys, err := NewFindingRemediationKeyRepository(&DB{DB: db}).KeySources(ctx, tenant, []shared.ID{stored[tenant]})
	if err != nil || len(keys) != 1 {
		t.Fatalf("key sources = %v (%v)", keys, err)
	}
	if keys[0].Input.SolutionText != "" {
		t.Fatalf("the rule's text reached the grouping: %q", keys[0].Input.SolutionText)
	}
}
