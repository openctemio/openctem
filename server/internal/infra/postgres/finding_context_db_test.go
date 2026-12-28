package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A finding stored with a path and a line only gets its lines, and the ones
// around them, from the next report; one without them leaves what is stored.
func TestEnrichBatch_FillsTheLinesAround(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewFindingRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	asset := seedTestAsset(ctx, t, db, tenant)
	seen := func(fingerprint, snippet, around string, start int) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(tenant, asset, vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityLow, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetFingerprint(fingerprint)
		f.SetSnippet(snippet)
		f.SetContextSnippet(around)
		f.SetContextStartLine(start)
		return f
	}
	first, second := "context-1-"+tenant.String(), "context-2-"+tenant.String()
	if err := repo.CreateBatch(ctx, []*vulnerability.Finding{seen(first, "", "", 0), seen(second, "x", "a\nx", 2)}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, want map[string][3]any) {
		t.Helper()
		got, err := repo.GetByFingerprintsBatch(ctx, tenant, []string{first, second})
		if err != nil {
			t.Fatal(err)
		}
		for fp, w := range want {
			f := got[fp]
			if have := [3]any{f.Snippet(), f.ContextSnippet(), f.ContextStartLine()}; have != w {
				t.Errorf("%s: %s: %v, want %v", when, fp, have, w)
			}
		}
	}
	enrich := func(tenant shared.ID, seen ...*vulnerability.Finding) {
		t.Helper()
		if _, err := repo.EnrichBatchByFingerprints(ctx, tenant, seen, "scan"); err != nil {
			t.Fatal(err)
		}
	}
	enrich(tenant, seen(first, "y", "b\ny", 7), seen(second, "x", "", 0))
	want := map[string][3]any{first: {"y", "b\ny", 7}, second: {"x", "a\nx", 2}}
	check("filled", want)
	enrich(tenant, seen(first, "y", "", 0), seen(second, "x", "a\nx", 2))
	check("a report without them", want)
	enrich(seedTestTenant(ctx, t, db), seen(first, "z", "other", 1))
	check("another organization", want)
	enrich(tenant, seen(second, "w", "c\nw", 5))
	want[second] = [3]any{"w", "c\nw", 5}
	check("other lines are reported now", want)
}
