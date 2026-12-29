package postgres

import (
	"context"
	"testing"
	"time"
)

// A daily EPSS feed moves the percentile of almost every CVE but the score of
// about 1 %. The refresh must write a finding only when its score moved, and
// must not copy the percentile.
func TestRefreshFindingEPSS_WritesOnScoreChangeOnly(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewScoringRepository(&DB{DB: db})

	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)

	same, moved := "CVE-2099-91001", "CVE-2099-91002"
	seedEPSS(ctx, t, db, same, 0.40)
	seedEPSS(ctx, t, db, moved, 0.60)
	seedCVEFinding(ctx, t, db, tenant, asset, same, "new")
	seedCVEFinding(ctx, t, db, tenant, asset, moved, "new")
	// Stored: same score as the catalog but a different percentile; the other
	// finding holds a stale score.
	if _, err := db.ExecContext(ctx, `UPDATE findings SET epss_score = 0.40, epss_percentile = 11 WHERE tenant_id = $1 AND cve_id = $2`, tenant.String(), same); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE findings SET epss_score = 0.10, epss_percentile = 12 WHERE tenant_id = $1 AND cve_id = $2`, tenant.String(), moved); err != nil {
		t.Fatal(err)
	}

	xmin := func(cve string) (x string, score, pct float64) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT xmin::text, epss_score, epss_percentile FROM findings WHERE tenant_id = $1 AND cve_id = $2`, tenant.String(), cve).Scan(&x, &score, &pct); err != nil {
			t.Fatal(err)
		}
		return
	}
	sameBefore, _, _ := xmin(same)

	if _, err := repo.RefreshFindingEPSS(ctx); err != nil {
		t.Fatal(err)
	}

	sameAfter, sameScore, samePct := xmin(same)
	if sameAfter != sameBefore || sameScore != 0.40 || samePct != 11 {
		t.Fatalf("a finding whose score did not move was rewritten: xmin %s -> %s, score %v, percentile %v", sameBefore, sameAfter, sameScore, samePct)
	}
	_, movedScore, movedPct := xmin(moved)
	if movedScore != 0.60 {
		t.Fatalf("moved score not refreshed: %v", movedScore)
	}
	if movedPct != 12 {
		t.Fatalf("percentile must not be copied by the refresh, got %v", movedPct)
	}

	// A second run with nothing new writes nothing.
	movedXmin, _, _ := xmin(moved)
	if _, err := repo.RefreshFindingEPSS(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := xmin(moved); again != movedXmin {
		t.Fatalf("second run rewrote an up-to-date finding: xmin %s -> %s", movedXmin, again)
	}
}

// The catalog keeps six decimals and the finding column five. A full batch of
// scores that differ only in the sixth must be written once, and the refresh
// must end.
func TestRefreshFindingEPSS_EndsOnSixDecimalScores(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewScoringRepository(&DB{DB: db})

	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	const cve = "CVE-2099-91003"
	seedEPSS(ctx, t, db, cve, 0.123456)
	if _, err := db.ExecContext(ctx, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, cve_id)
		SELECT gen_random_uuid(), $1, $2, 'sca', 'epss-test', 'm', 'high', gen_random_uuid()::text, 'new', $3
		FROM generate_series(1, $4::int)`, tenant.String(), asset.String(), cve, epssRefreshBatch); err != nil {
		t.Fatal(err)
	}

	bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := repo.RefreshFindingEPSS(bounded); err != nil {
		t.Fatalf("refresh did not end: %v", err)
	}
	var off int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE tenant_id = $1 AND epss_score IS DISTINCT FROM 0.12346`, tenant.String()).Scan(&off); err != nil {
		t.Fatal(err)
	}
	if off != 0 {
		t.Fatalf("%d findings do not hold the rounded score", off)
	}
}
