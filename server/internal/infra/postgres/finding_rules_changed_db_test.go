package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The last sighting is looked for in the newest runs first. That shortcut must
// name the same run as reading every run of the fingerprint, whatever the
// history: ties in time, runs stored out of order, runs of pull requests,
// forks, other branches, other tools and other repositories in between.
func TestLastSightingShortcutEqualsTheFullRead_DB(t *testing.T) {
	const day = 24 * time.Hour
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		runs int
		step time.Duration // 0: every run at the same time
		ties int           // runs per point in time
	}{
		{"few runs", 7, time.Hour, 1},
		{"exactly the newest 20", 21, time.Hour, 1},
		{"long history", 520, time.Hour, 1},
		{"ties in time", 120, time.Hour, 7},
		{"every run at the same time", 60, 0, 1},
	} {
		for seed := range int64(3) {
			t.Run(fmt.Sprintf("%s/%d", tc.name, seed), func(t *testing.T) {
				rnd := rand.New(rand.NewSource(seed)) //nolint:gosec // a repeatable test history
				f := newCoverageFixture(t)
				type run struct {
					id      string
					at      time.Time
					counts  bool // a push run of this repository
					hasTool bool
				}
				current := shared.NewID().String()
				runs := make([]run, tc.runs)
				for i := range runs {
					runs[i] = run{id: shared.NewID().String(), at: start.Add(time.Duration(i/tc.ties) * tc.step), counts: true, hasTool: true}
				}
				insert := func(r run, version string, kind int) {
					repository, fork, pull, branch, tool := f.repoAsset, false, "", "main", "semgrep"
					switch kind {
					case 1:
						pull = "12"
					case 2:
						fork = true
					case 3:
						branch = "release/1.x"
					case 4:
						tool = "gitleaks"
					case 5:
						repository = f.otherHost
					}
					f.exec(t, `INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, fork, pull_request, created_at, tools)
						VALUES ($1, $2, $3, 'github', 'i', 'r', $4, $5, $6, $7, jsonb_build_array(jsonb_build_object('name', $8::text, 'version', $9::text)))`,
						r.id, f.tenant, repository, branch, fork, pull, r.at, tool, version)
				}
				insert(run{id: current, at: start.Add(100 * day)}, "current", 0)
				// Stored in random order: a late upload is an old run stored last.
				for _, i := range rnd.Perm(len(runs)) {
					kind := 0
					if rnd.Intn(3) == 0 {
						kind = 1 + rnd.Intn(5)
					}
					runs[i].counts = kind != 1 && kind != 2 && kind != 5
					runs[i].hasTool = kind != 4
					insert(runs[i], fmt.Sprintf("run-%d", i), kind)
				}
				newestFirst := slices.Clone(runs)
				slices.SortFunc(newestFirst, func(a, b run) int {
					if c := b.at.Compare(a.at); c != 0 {
						return c
					}
					return strings.Compare(b.id, a.id)
				})
				newestFirst = slices.DeleteFunc(newestFirst, func(r run) bool { return !r.counts })
				sighted := map[string][]string{"never": nil}
				see := func(fp, id string) {
					sighted[fp] = append(sighted[fp], id)
					f.exec(t, `INSERT INTO ci_run_findings (tenant_id, run_id, fingerprint) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, f.tenant, id, f.tenant.String()+fp)
				}
				// Last seen in the 1st, 19th, 20th, 21st, 22nd and the oldest
				// counting run, and in every older one now and then.
				for _, n := range []int{1, 19, 20, 21, 22, len(newestFirst)} {
					if n > len(newestFirst) {
						continue
					}
					fp := fmt.Sprintf("last-seen-in-%d", n)
					see(fp, newestFirst[n-1].id)
					for _, r := range newestFirst[n:] {
						if rnd.Intn(20) == 0 {
							see(fp, r.id)
						}
					}
				}
				for i := range 40 {
					fp := fmt.Sprintf("random-%d", i)
					sighted[fp] = nil
					for range 1 + rnd.Intn(6) {
						see(fp, runs[rnd.Intn(len(runs))].id)
					}
				}
				fps := make([]string, 0, len(sighted))
				for fp := range sighted {
					fps = append(fps, fp)
				}
				for _, fp := range fps {
					// What the newest counting run that saw it carried.
					want, inNewest := sql.NullString{}, false
					for i, r := range newestFirst {
						if slices.Contains(sighted[fp], r.id) {
							want, inNewest = sql.NullString{Valid: true}, i < 20
							if r.hasTool {
								want.String = fmt.Sprintf("run-%d", slices.IndexFunc(runs, func(x run) bool { return x.id == r.id }))
							}
							break
						}
					}
					version := func(expr string) string {
						return `CASE WHEN ` + expr + ` IS NOT NULL THEN COALESCE(` + expr + `->>'version', '') END`
					}
					arg := `($2::text || $5::text)`
					var shortcut, full sql.NullString
					if err := f.db.QueryRowContext(context.Background(), `WITH `+ciRecentRunsCTE+` SELECT `+
						version(ciRecentSightingToolSQL(arg))+`, `+version(ciLastSightingToolSQL(arg)),
						f.tenant.String(), f.tenant.String(), "semgrep", current, fp).Scan(&shortcut, &full); err != nil {
						t.Fatal(err)
					}
					if full != want {
						t.Errorf("%s: full read %+v, want %+v", fp, full, want)
					}
					if inNewest && shortcut != full || !inNewest && shortcut.Valid {
						t.Errorf("%s: shortcut %+v, full read %+v, in the newest 20: %v", fp, shortcut, full, inNewest)
					}
				}
			})
		}
	}
}

// An upload that leaves no stored report (the v1 routes) has a scan id nobody
// can look up. Such a source closes its own findings as before; so does it for
// a row without a scan id.
func TestSourceWithoutStoredReportsStillCloses_DB(t *testing.T) {
	for _, last := range []any{"upload-1", nil} {
		t.Run(fmt.Sprint(last), func(t *testing.T) {
			f := newCoverageFixture(t)
			branch, finding := shared.NewID(), shared.NewID()
			f.exec(t, `INSERT INTO asset_repositories (asset_id) VALUES ($1)`, f.repoAsset)
			f.exec(t, `INSERT INTO repository_branches (id, repository_id, name, is_default) VALUES ($1, $2, 'main', true)`, branch, f.repoAsset)
			f.exec(t, `INSERT INTO findings (id, tenant_id, asset_id, branch_id, source, tool_name, message, severity, fingerprint, status)
				VALUES ($1, $2, $3, $4, 'sast', 'semgrep', 'm', 'high', $5, 'new')`, finding, f.tenant, f.repoAsset, branch, finding.String())
			f.exec(t, `INSERT INTO finding_branch_occurrences (tenant_id, finding_id, branch_id, repository_id, status, last_seen_scan_id)
				VALUES ($1, $2, $3, $4, 'open', $5)`, f.tenant, finding, branch, f.repoAsset, last)
			fixed, err := NewFindingRepository(&DB{DB: f.db}).AutoFixStaleBranchOccurrences(context.Background(), f.tenant, branch, "semgrep", "upload-2")
			if err != nil || len(fixed) != 1 || fixed[0] != finding {
				t.Fatalf("fixed %v, error %v, want the one finding", fixed, err)
			}
		})
	}
}
