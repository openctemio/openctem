package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// A CVE the vulnerability catalog has no row for is described by the CVE
// corpus (the record the emerging-threat page reads), not by what one scanner
// wrote on a finding: the list shows the corpus severity and score together,
// the same as the emerging-threat page, and falls back to the finding only for
// a CVE the corpus does not know either. Requires DATABASE_URL.
func TestCVEList_SeverityAndScoreComeFromOneRecord_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set to a test database")
	}
	app, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	ctx := context.Background()
	if err := app.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	tenant, asset := shared.NewID(), shared.NewID()
	n := rand.IntN(10000) //nolint:gosec // a test id, not a secret
	inCorpus, unknown := fmt.Sprintf("CVE-2095-%04d1", n), fmt.Sprintf("CVE-2095-%04d2", n)

	for _, s := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'corpus-sev', 'corpus-sev-' || $1::text)`, []any{tenant.String()}},
		{`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'corpus-sev.example.com', 'host', 'public', 'high')`,
			[]any{asset.String(), tenant.String()}},
		{`INSERT INTO cve_records (cve_id, status, description, cvss_score, severity) VALUES ($1, 'published', 'corpus text', 9.8, 'critical')`, []any{inCorpus}},
	} {
		if _, err := app.ExecContext(ctx, s.q, s.args...); err != nil {
			t.Fatalf("seed %.40s: %v", s.q, err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM findings WHERE tenant_id = $1`,
			`DELETE FROM assets WHERE tenant_id = $1`,
			`DELETE FROM tenants WHERE id = $1`,
		} {
			_, _ = app.ExecContext(context.Background(), q, tenant.String())
		}
		_, _ = app.ExecContext(context.Background(), `DELETE FROM cve_records WHERE cve_id = $1`, inCorpus)
	})
	// The scanner's own words: a low finding with a 7.5 score (a label that
	// contradicts the number is what a reader saw).
	for i, c := range []string{inCorpus, unknown} {
		if _, err := app.ExecContext(ctx, `INSERT INTO findings (id, tenant_id, asset_id, cve_id, source, tool_name, message, severity, cvss_score, fingerprint, status)
			VALUES ($1, $2, $3, $4, 'sca', 'corpus-test', 'm', 'low', 7.5, $5, 'new')`,
			shared.NewID().String(), tenant.String(), asset.String(), c, fmt.Sprintf("corpus-sev-%d-%d", n, i)); err != nil {
			t.Fatalf("seed finding: %v", err)
		}
	}

	reader := shared.NewID()
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: reader, IsAdmin: false,
		Scope: &shared.DataScope{TenantID: tenant, UserID: reader, Unrestricted: true}})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := filterspec.ParseValues(map[string][]string{"state": {"open"}}, vulnerability.FindingFields, filterspec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	where, err := filterspec.Compile(vulnerability.WithBranchOnlyDefault(spec), vulnerability.FindingFields, actor)
	if err != nil {
		t.Fatal(err)
	}
	out, err := NewFindingRepository(&DB{DB: app}).ListCVEExposures(ctx, vulnerability.CVEListQuery{
		Where: where, TenantID: tenant, AssetScope: actor.AssetScopeSQL,
		Options: vulnerability.CVEListOptions{Sort: vulnerability.CVEListSort{Key: vulnerability.CVEListSortRisk}, Page: 1, PerPage: 50},
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	seen := 0
	for _, r := range out.Data {
		switch r.CVEID {
		case inCorpus:
			seen++
			if r.Severity != "critical" || r.CVSSScore == nil || *r.CVSSScore != 9.8 {
				t.Errorf("corpus CVE: severity %q cvss %v, want critical 9.8 (the corpus, as on the emerging-threat page)", r.Severity, r.CVSSScore)
			}
			// Known through the corpus: never "Not in the catalog yet" beside
			// an emerging-threat page that shows the corpus description.
			if !r.InCatalog || r.Title != "corpus text" {
				t.Errorf("corpus CVE: in_catalog %v title %q, want true and the corpus description", r.InCatalog, r.Title)
			}
		case unknown:
			seen++
			if r.Severity != "low" || r.CVSSScore == nil || *r.CVSSScore != 7.5 {
				t.Errorf("CVE the corpus does not know: severity %q cvss %v, want the finding's own low 7.5", r.Severity, r.CVSSScore)
			}
			if r.InCatalog || r.Title != "" {
				t.Errorf("unknown CVE: in_catalog %v title %q, want false and no title", r.InCatalog, r.Title)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("saw %d of the 2 CVEs in the list", seen)
	}
}
