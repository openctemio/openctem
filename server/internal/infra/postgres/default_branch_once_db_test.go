package postgres

import (
	"encoding/json"
	"testing"

	"github.com/lib/pq"
)

// The question whether a repository has one default branch is asked once per
// repository, not once per finding that closes
// (docs/architecture/branch-only-findings.md, "Which branch is the default").
func TestClosingAsksForTheDefaultBranchOncePerRepository_DB(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := t.Context()
	b := f.countingBranches(t)
	f.exec(t, `UPDATE repository_branches SET is_default = true, name = 'develop', default_source = 'provider' WHERE id = $1`, b.main)
	f.exec(t, `INSERT INTO repository_branches (repository_id, name, is_default) VALUES ($1, 'main', true)`, f.repoAsset)
	const findings = 40
	ids := make([]string, findings)
	for i := range ids {
		id := f.finding(t, f.repoAsset, "nuclei", "before", &b.main)
		f.occurrence(t, id, b.main, "auto_fixed", "before")
		f.occurrence(t, id, b.release, "auto_fixed", "before")
		ids[i] = id.String()
	}
	// Another organization's rows, which no lookup may read.
	foreign := newCoverageFixture(t)
	fb := foreign.countingBranches(t)
	const others = 2000
	foreign.exec(t, `INSERT INTO findings (id, tenant_id, asset_id, branch_id, source, tool_name, message, severity, fingerprint, status)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, 'dast', 'nuclei', 'm', 'high', $1::uuid::text || i, 'new' FROM generate_series(1, $4::int) i`,
		foreign.tenant, foreign.repoAsset, fb.main, others)
	foreign.exec(t, `INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status)
		SELECT tenant_id, id, branch_id, asset_id, 'open' FROM findings WHERE tenant_id = $1`, foreign.tenant)
	for _, tbl := range []string{"assets", "findings", "finding_branch_occurrences", "repository_branches", "ci_runs"} {
		f.exec(t, "ANALYZE "+tbl)
	}
	for name, st := range map[string]struct {
		query string
		args  []any
	}{
		"default branch":   {resolveRepoCoverageStaleSQL, []any{f.tenant.String(), pq.Array(ids)}},
		"protected branch": {resolveFixedOnEveryCountingBranchSQL, []any{f.tenant.String(), pq.Array(ids), b.release.String()}},
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			var raw []byte
			if err := tx.QueryRowContext(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+st.query, st.args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan planLoops }
			if err := json.Unmarshal(raw, &plans); err != nil {
				t.Fatal(err)
			}
			if got := plans[0].Plan.Rows; got != findings {
				t.Fatalf("closed %v findings, want %d", got, findings)
			}
			if got := plans[0].Plan.scans("odb"); got != 1 {
				t.Errorf("the default branch was looked up %v times for %d findings of one repository, want once", got, findings)
			}
			for _, alias := range []string{"ado", "adf", "adc"} {
				if got := plans[0].Plan.read(alias); got > findings {
					t.Errorf("the lookups in %s read %v rows, want none of another organization", alias, got)
				}
			}
		})
	}
}

// planLoops is the part of an EXPLAIN (ANALYZE, FORMAT JSON) node that tells
// how often it ran.
type planLoops struct {
	Alias   string
	Loops   float64     `json:"Actual Loops"`
	Rows    float64     `json:"Actual Rows"`
	Removed float64     `json:"Rows Removed by Filter"`
	Plans   []planLoops `json:"Plans"`
}

// read is how many rows the nodes on alias looked at.
func (p planLoops) read(alias string) float64 {
	n := 0.0
	if p.Alias == alias {
		n = p.Loops * (p.Rows + p.Removed)
	}
	for _, c := range p.Plans {
		n += c.read(alias)
	}
	return n
}

func (p planLoops) scans(alias string) float64 {
	n := 0.0
	if p.Alias == alias {
		n = p.Loops
	}
	for _, c := range p.Plans {
		n += c.scans(alias)
	}
	return n
}
