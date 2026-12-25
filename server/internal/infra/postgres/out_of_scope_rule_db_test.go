package postgres

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Which reasons hide an asset is decided in one place, the SQL function
// out_of_scope_hides. A query that tests the reason column for NULL decides it
// again: it would hide an asset that only must not be scanned.
var decidesHidingRE = regexp.MustCompile(`(?i)out_of_scope_kind\s*\)?\s+IS\s+(?:NOT\s+)?NULL`)

func TestOutOfScopeRuleHasOnePlace(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	// These ask whether there is a reason at all, hiding or not.
	allowed := map[string]int{
		"internal/infra/postgres/scope_effects_repository.go":     1, // the reconciler visits the organization either way
		"internal/infra/postgres/finding_coverage_autoresolve.go": 1, // nothing scans the asset either way
	}
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if n := len(decidesHidingRE.FindAll(src, -1)); n != allowed[filepath.ToSlash(rel)] {
				t.Errorf("%s tests out_of_scope_kind for NULL %d times: ask out_of_scope_hides(out_of_scope_kind) instead", rel, n)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The function is asked each time a row is read. Stored in an index, a
// constraint or a generated column, its old answer would stay behind when its
// body changes, and nothing would say so.
func TestOutOfScopeRuleIsLive_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "scope_rule_live", "../../../migrations")
	ctx := context.Background()
	stored := func() []string {
		t.Helper()
		rows, err := db.QueryContext(ctx, `
			SELECT pg_describe_object(d.classid, d.objid, d.objsubid) FROM pg_depend d
			WHERE d.refclassid = 'pg_proc'::regclass AND d.refobjid = 'out_of_scope_hides(text)'::regprocedure
			  AND d.classid <> 'pg_trigger'::regclass ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := stored(); len(got) != 0 {
		t.Errorf("out_of_scope_hides is stored in %v; use the plain column there", got)
	}
	// The check sees each kind of stored use.
	for name, ddl := range map[string]string{
		"index predicate":  `CREATE INDEX zz_rule ON assets (id) WHERE out_of_scope_hides(out_of_scope_kind)`,
		"index expression": `CREATE INDEX zz_rule ON assets (out_of_scope_hides(out_of_scope_kind))`,
		"constraint":       `ALTER TABLE scope_effect_state ADD CONSTRAINT zz_rule CHECK (NOT out_of_scope_hides(NULL))`,
		"generated column": `ALTER TABLE scope_effect_state ADD COLUMN zz_rule boolean GENERATED ALWAYS AS (out_of_scope_hides(tenant_id::text)) STORED`,
	} {
		mustExec(t, db, ddl)
		if len(stored()) == 0 {
			t.Errorf("a use in an %s is not seen", name)
		}
		for _, undo := range []string{`DROP INDEX IF EXISTS zz_rule`, `ALTER TABLE scope_effect_state DROP CONSTRAINT IF EXISTS zz_rule`,
			`ALTER TABLE scope_effect_state DROP COLUMN IF EXISTS zz_rule`} {
			mustExec(t, db, undo)
		}
	}
	// PostgreSQL puts the body into the query: the plan names the column, not
	// the function, so the planner can use statistics and partial indexes.
	for _, cond := range []string{"out_of_scope_hides(out_of_scope_kind)", "NOT out_of_scope_hides(out_of_scope_kind)"} {
		var plan string
		if err := db.QueryRowContext(ctx, `EXPLAIN (FORMAT JSON) SELECT id FROM assets WHERE `+cond).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(plan, "out_of_scope_hides") || !strings.Contains(plan, "out_of_scope_kind") {
			t.Errorf("%s is called for every row instead of being part of the query: %s", cond, plan)
		}
	}
}

// Before this rule every reason hid. What was stored then is put right by the
// reconciler's next pass, with no other step: the findings and exposures of an
// asset that only must not be scanned are back, the others stay hidden, and
// the list and its count agree.
func TestOutOfScopeRule_StoredFlagsAreCorrected_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "scope_rule_change", "../../../migrations")
	ctx := context.Background()
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	effects := scopeapp.NewEffects(NewScopeEffectsRepository(&DB{DB: db}), nil, logger.NewNop())

	// The reason of each asset, and whether it hides.
	kinds := map[string]bool{"": false, "do_not_scan": false, "archived": true, "retired": true, "not_ours": true}
	assets, findings, exposures := map[string]string{}, map[string]string{}, map[string]string{}
	for k := range kinds {
		name, status := strings.ReplaceAll("a"+k, "_", "-")+".example.com", "active"
		if k == "archived" {
			status = "archived"
		}
		assets[k] = x.asset(tenant, name, "subdomain", status)
		if k != "" && k != "archived" {
			// Until tomorrow: a permanent one would also close the finding.
			mustExec(t, db, `UPDATE scope_exclusions SET expires_at = now() + interval '1 day' WHERE id = $1`,
				x.exclusion(tenant, "domain", name, k))
		}
		findings[k], exposures[k] = x.finding(tenant, assets[k], "critical"), x.exposure(tenant, assets[k])
	}
	check := func(when string, hides func(kind string) bool) {
		t.Helper()
		if _, err := effects.ReconcileTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		shown := map[string]bool{}
		for k := range kinds {
			if x.kind(assets[k]) != k {
				t.Errorf("%s: the stored reason is %q, want %q: a rule never changes the reason", when, x.kind(assets[k]), k)
			}
			for table, id := range map[string]string{"findings": findings[k], "exposure_events": exposures[k]} {
				if x.hidden(table, id) != hides(k) {
					t.Errorf("%s: %s on a %q asset: hidden is %v, want %v", when, table, k, !hides(k), hides(k))
				}
			}
			shown[findings[k]] = !hides(k)
		}
		where, err := filterspec.Compile(vulnerability.WithFindingDefaults(nil), vulnerability.FindingFields, filterspec.SystemActor(tenant, "test"))
		if err != nil {
			t.Fatal(err)
		}
		repo := NewFindingRepository(&DB{DB: db})
		n, err := repo.CountWhere(ctx, where)
		if err != nil {
			t.Fatal(err)
		}
		want := int64(0)
		for _, s := range shown {
			if s {
				want++
			}
		}
		if n != want {
			t.Errorf("%s: the findings list counts %d, want %d", when, n, want)
		}
	}

	migration, err := filepath.Glob("../../../migrations/*_out_of_scope_hides.up.sql")
	if err != nil || len(migration) != 1 {
		t.Fatalf("migration: %v (%v)", migration, err)
	}
	rule, err := os.ReadFile(migration[0])
	if err != nil {
		t.Fatal(err)
	}
	// An archived asset that must not be scanned, stored the way it was before:
	// under do_not_scan, which hid it as well.
	twoReasons := x.asset(tenant, "both.example.com", "subdomain", "archived")
	mustExec(t, db, `UPDATE scope_exclusions SET expires_at = now() + interval '1 day' WHERE id = $1`,
		x.exclusion(tenant, "domain", "both.example.com", "do_not_scan"))
	hiddenTwice := x.finding(tenant, twoReasons, "critical")
	mustExec(t, db, `CREATE OR REPLACE FUNCTION out_of_scope_hides(kind text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE
		AS $$ SELECT kind IS NOT NULL $$`)
	check("as stored before the rule", func(k string) bool { return k != "" })

	mustExec(t, db, `UPDATE assets SET out_of_scope_kind = 'do_not_scan' WHERE id = $1`, twoReasons)
	mustExec(t, db, string(rule))
	applying := func(want bool) {
		t.Helper()
		if st, err := effects.State(ctx, tenant); err != nil || st.Applying != want {
			t.Errorf("being applied: %v (%v), want %v", st.Applying, err, want)
		}
	}
	applying(true) // the page must not say the lists are right before the pass
	// An installation whose earlier version recorded no pass has no state row at
	// all. The page and the pass must not depend on one.
	mustExec(t, db, `DELETE FROM scope_effect_state WHERE tenant_id = $1`, tenant.String())
	applying(true)
	if due, err := NewScopeEffectsRepository(&DB{DB: db}).TenantsWithScopeEffects(ctx); err != nil || !slices.Contains(due, tenant) {
		t.Errorf("without a state row the scheduled pass leaves the organization out: %v (%v)", due, err)
	}
	if late := x.finding(tenant, assets["do_not_scan"], "low"); x.hidden("findings", late) {
		t.Error("a new finding follows the old rule")
	} else {
		mustExec(t, db, `DELETE FROM findings WHERE id = $1`, late)
	}
	check("after the next pass", func(k string) bool { return kinds[k] })
	applying(false)
	if x.kind(twoReasons) != "archived" || !x.hidden("findings", hiddenTwice) {
		t.Errorf("an archived do-not-scan asset stored as do_not_scan is %q, its finding hidden %v; want archived and hidden",
			x.kind(twoReasons), x.hidden("findings", hiddenTwice))
	}
	if res, err := effects.ReconcileTenant(ctx, tenant); err != nil || res.Copies != 0 || res.Assets.Total() != 0 {
		t.Errorf("a further pass moved %d copies, %+v assets (%v), want none", res.Copies, res.Assets, err)
	}
}

// A machine that is not scanned keeps its findings open: a clean run that
// mentions it (a scan of its parent domain, an exclusion added while the run
// was on) proves nothing about it. Once it may be scanned again, the next
// clean run closes what is gone.
func TestCoverageStale_UnscannedAssetNeverCloses_DB(t *testing.T) {
	f := newCoverageFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	_, earlier := f.run(t, f.scan, "completed", f.host)
	gone := f.finding(t, f.host, "nuclei", earlier, nil)
	cmd, today := f.run(t, f.scan, "completed", f.host)
	f.receipt(t, cmd)
	q := ingestreport.CoverageQuery{CoveredTargets: coverageTargets, AssetIDs: []shared.ID{f.host}, ToolName: "nuclei", ProfileID: f.profile.String(), SeenScanIDs: []string{today}, CommandID: cmd}

	for _, kind := range []string{"do_not_scan", "retired"} {
		f.exec(t, `UPDATE assets SET out_of_scope_kind = $2, out_of_scope_since = now() WHERE id = $1`, f.host, kind)
		if stale, _, err := repo.CoverageStaleFindings(ctx, f.tenant, q); err != nil || len(stale) != 0 {
			t.Errorf("%s: %v would be closed (%v), want none", kind, stale, err)
		}
		// The exclusion came between the decision and the close.
		if closed, err := repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{gone}); err != nil || len(closed) != 0 {
			t.Errorf("%s: %v closed (%v), want none", kind, closed, err)
		}
	}
	if s := f.status(t, gone); s != "new" {
		t.Fatalf("status %s, want new", s)
	}
	f.exec(t, `UPDATE assets SET out_of_scope_kind = NULL, out_of_scope_since = NULL WHERE id = $1`, f.host)
	stale, _, err := repo.CoverageStaleFindings(ctx, f.tenant, q)
	if err != nil || fmt.Sprint(stale) != fmt.Sprint([]shared.ID{gone}) {
		t.Fatalf("back in scope: stale = %v (%v), want %v", stale, err, gone)
	}
}

// Every reason that hides wins over do not scan, whichever came first. When it
// goes, the asset stays out of scope as do not scan and is visible; when do not
// scan goes, it stays hidden.
func TestOutOfScopeRule_AReasonThatHidesWins_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	want := func(when, reason, asset, finding, exposure, kind string, hidden bool) {
		t.Helper()
		x.sync(repo, tenant)
		f, e := x.hidden("findings", finding), x.hidden("exposure_events", exposure)
		if x.kind(asset) != kind || f != hidden || e != hidden {
			t.Errorf("%s, %s: kind %q, finding hidden %v, exposure hidden %v; want %q, %v", reason, when, x.kind(asset), f, e, kind, hidden)
		}
	}
	for _, reason := range []string{"not_ours", "retired", "archived", "decision"} {
		kind := reason
		if reason == "decision" {
			kind = "not_ours"
		}
		zone := strings.ReplaceAll(reason, "_", "-") + ".example.com"
		name := "a." + zone
		asset := x.asset(tenant, name, "subdomain", "active")
		finding, exposure := x.finding(tenant, asset, "high"), x.exposure(tenant, asset)
		// Sets or takes away the reason that hides.
		var exclusion string
		hiding := func(on bool) {
			switch {
			case reason == "archived" && on:
				mustExec(t, db, `UPDATE assets SET status = 'archived' WHERE id = $1`, asset)
			case reason == "archived":
				mustExec(t, db, `UPDATE assets SET status = 'active' WHERE id = $1`, asset)
			case reason == "decision" && on:
				mustExec(t, db, `INSERT INTO asset_attributions (tenant_id, asset_id, state, confidence, decided_at)
					VALUES ($1, $2, 'rejected', 0, now())`, tenant.String(), asset)
			case reason == "decision":
				mustExec(t, db, `DELETE FROM asset_attributions WHERE asset_id = $1`, asset)
			case on:
				exclusion = x.exclusion(tenant, "domain", name, reason)
			default:
				mustExec(t, db, `DELETE FROM scope_exclusions WHERE id = $1`, exclusion)
			}
		}
		doNotScan := x.exclusion(tenant, "domain", "*."+zone, "do_not_scan")
		want("do not scan alone", reason, asset, finding, exposure, "do_not_scan", false)
		hiding(true)
		want("both", reason, asset, finding, exposure, kind, true)
		hiding(false)
		want("the hiding reason gone", reason, asset, finding, exposure, "do_not_scan", false)
		hiding(true)
		mustExec(t, db, `DELETE FROM scope_exclusions WHERE id = $1`, doNotScan)
		want("do not scan gone", reason, asset, finding, exposure, kind, true)
		x.exclusion(tenant, "domain", "*."+zone, "do_not_scan")
		want("do not scan added last", reason, asset, finding, exposure, kind, true)
	}
}
