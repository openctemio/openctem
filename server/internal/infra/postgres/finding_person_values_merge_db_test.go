package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// What a person set on a finding survives its merge into another one
// (docs/specs/person-values-survive-scan.md, R9).
func TestPersonValues_SurviveAMerge_DB(t *testing.T) {
	db := openSLADB(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: db})
	tenantID := seedTestTenant(ctx, t, db)
	assetID := seedTestAsset(ctx, t, db, tenantID)
	high, low := 9.1, 4.2
	survivor := conflictReport{cve: "CVE-2024-1111", cvss: &high, cwes: []string{"CWE-79"}}.finding(t, tenantID, assetID, "pv-s-"+shared.NewID().String())
	loser := conflictReport{cve: "CVE-2024-1111", cvss: &high, cwes: []string{"CWE-79"}}.finding(t, tenantID, assetID, "pv-l-"+shared.NewID().String())
	for _, f := range []*vulnerability.Finding{survivor, loser} {
		if err := repo.Create(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := repo.GetByID(ctx, tenantID, loser.ID())
	if err != nil {
		t.Fatal(err)
	}
	user := shared.NewID().String()
	if err := stored.ClassifyByPerson(user, "CVE-2024-1111", &low, "", []string{"CWE-79", "CWE-20"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.Update(ctx, stored); err != nil {
		t.Fatal(err)
	}
	if err := repo.db.Transaction(ctx, func(tx *sql.Tx) error {
		return mergeFindingInto(ctx, tx, tenantID.String(), survivor.ID().String(), loser.ID().String(), causeAssetMerge)
	}); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByID(ctx, tenantID, survivor.ID())
	if err != nil {
		t.Fatal(err)
	}
	o := got.DetailOrigins()
	if *got.CVSSScore() != 4.2 || o[vulnerability.DetailCVSS].User != user || !slices.Equal(got.CWEIDs(), []string{"CWE-79", "CWE-20"}) {
		t.Fatalf("survivor score %v cwes %v marks %+v, want the person's 4.2 and CWE-20", *got.CVSSScore(), got.CWEIDs(), o)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2
		AND changes->>'field' = 'merged_details' AND changes->>'merged_from' = $3`,
		tenantID.String(), survivor.ID().String(), loser.ID().String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("merge entries %d, %v; want 1", n, err)
	}
}

// What a person set without a mark survives a merge too: an edit made before
// marks were stored has only its timeline entry, and a finding a person
// entered has not even that (R5, R9). The next report changes neither.
func TestPersonValues_UnmarkedSurviveAMerge_DB(t *testing.T) {
	db := openSLADB(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: db})
	tenantID := seedTestTenant(ctx, t, db)
	assetID := seedTestAsset(ctx, t, db, tenantID)
	user := shared.NewID()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@merge.test', 'person')`, user.String())
	const cve = "CVE-2024-1111"
	// edited: the classification entry the older version wrote, and its result.
	edited := func(f *vulnerability.Finding, score float64, cwes []string) {
		t.Helper()
		exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source)
			SELECT tenant_id, id, 'metadata_updated', 'user', $2, jsonb_build_object('field', 'classification', 'old_cve_id', cve_id, 'new_cve_id', cve_id,
				'old_cvss_score', cvss_score, 'new_cvss_score', $3::numeric, 'old_cwe_ids', cwe_ids, 'new_cwe_ids', $4::text[]), 'api'
			FROM findings WHERE id = $1`, f.ID().String(), user.String(), score, pq.Array(cwes))
		exec(`UPDATE findings SET cvss_score = $2, cwe_ids = $3 WHERE id = $1`, f.ID().String(), score, pq.Array(cwes))
	}
	entered := func(f *vulnerability.Finding) {
		t.Helper()
		exec(`UPDATE findings SET source = 'manual', created_by = $2 WHERE id = $1`, f.ID().String(), user.String())
	}
	for name, tc := range map[string]struct {
		survivor, loser float64 // the scanner's scores
		prepare         func(survivor, loser *vulnerability.Finding)
		score           float64
		cwes            []string // after a later report of CWE-79, CWE-5 and CWE-89
		other           bool     // the merged finding's score is named on the timeline
	}{
		"older edit": {9.1, 8.8, func(_, l *vulnerability.Finding) { edited(l, 4.2, []string{"CWE-79", "CWE-20"}) },
			4.2, []string{"CWE-79", "CWE-20", "CWE-89"}, false},
		"older edit with the same score": {4.2, 8.8, func(_, l *vulnerability.Finding) { edited(l, 4.2, []string{"CWE-79", "CWE-20"}) },
			4.2, []string{"CWE-79", "CWE-20", "CWE-89"}, false},
		"entered by a person": {9.1, 4.2, func(_, l *vulnerability.Finding) { entered(l) },
			4.2, []string{"CWE-79", "CWE-5", "CWE-89"}, false},
		"older edits on both": {9.1, 8.8, func(s, l *vulnerability.Finding) {
			edited(s, 4.2, []string{"CWE-79", "CWE-20"})
			edited(l, 6.1, []string{"CWE-79", "CWE-20"})
		}, 4.2, []string{"CWE-79", "CWE-20", "CWE-89"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			survivorCWEs := []string{"CWE-79"}
			if name == "older edits on both" {
				survivorCWEs = []string{"CWE-79", "CWE-5"}
			}
			fp := "pv-us-" + shared.NewID().String()
			survivor := conflictReport{cve: cve, cvss: &tc.survivor, cwes: survivorCWEs}.finding(t, tenantID, assetID, fp)
			loser := conflictReport{cve: cve, cvss: &tc.loser, cwes: []string{"CWE-79", "CWE-5"}}.finding(t, tenantID, assetID, "pv-ul-"+shared.NewID().String())
			for _, f := range []*vulnerability.Finding{survivor, loser} {
				if err := repo.Create(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
			tc.prepare(survivor, loser)
			if err := repo.db.Transaction(ctx, func(tx *sql.Tx) error {
				return mergeFindingInto(ctx, tx, tenantID.String(), survivor.ID().String(), loser.ID().String(), causeAssetMerge)
			}); err != nil {
				t.Fatal(err)
			}
			high := 9.8
			again := conflictReport{cve: cve, cvss: &high, cwes: []string{"CWE-79", "CWE-5", "CWE-89"}}.finding(t, tenantID, assetID, fp)
			if n, err := repo.EnrichBatchByFingerprints(ctx, tenantID, []*vulnerability.Finding{again}, "again"); err != nil || n != 1 {
				t.Fatalf("next report: %d, %v", n, err)
			}
			got, err := repo.GetByID(ctx, tenantID, survivor.ID())
			if err != nil {
				t.Fatal(err)
			}
			mark := got.DetailOrigins()[vulnerability.DetailCVSS]
			if *got.CVSSScore() != tc.score || !slices.Equal(got.CWEIDs(), tc.cwes) || mark.By != vulnerability.OriginPerson || mark.User != user.String() {
				t.Errorf("score %v cwes %v mark %+v; want %v %v and the person", *got.CVSSScore(), got.CWEIDs(), mark, tc.score, tc.cwes)
			}
			var other bool
			if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2
				AND changes->>'field' = 'merged_details' AND changes->'other'->'cvss' IS NOT NULL)`,
				tenantID.String(), survivor.ID().String()).Scan(&other); err != nil || other != tc.other {
				t.Errorf("the other score on the timeline: %v, %v; want %v", other, err, tc.other)
			}
		})
	}
}

// Each source keeps the weaknesses it reported: none reported is {}, a later
// empty report keeps the list, and an older row says "not recorded" (R10).
func TestSourceRecords_KeepWeaknesses_DB(t *testing.T) {
	db := openSLADB(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: db})
	tenantID := seedTestTenant(ctx, t, db)
	assetID := seedTestAsset(ctx, t, db, tenantID)
	fp := "pv-src-" + shared.NewID().String()
	if err := repo.Create(ctx, conflictReport{}.finding(t, tenantID, assetID, fp)); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	report := func(tool string, cwes []string) {
		t.Helper()
		at = at.Add(time.Minute)
		v := vulnerability.SourceRecordValuesFrom(conflictReport{cwes: cwes}.finding(t, tenantID, assetID, fp), vulnerability.InteropData{}, at)
		src := vulnerability.SourceIdentity{Channel: "upload", Tool: tool}
		if err := repo.StoreSightingData(ctx, tenantID, nil, src, []vulnerability.SourceRecordValues{v}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(tool string) (cwes pq.StringArray) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT cwe_ids FROM finding_source_records WHERE tenant_id = $1 AND tool = $2`,
			tenantID.String(), tool).Scan(&cwes); err != nil {
			t.Fatal(err)
		}
		return cwes
	}
	report("none", nil)
	if got := read("none"); got == nil || len(got) != 0 {
		t.Fatalf("a source without weaknesses is stored as %v, want {}", got)
	}
	report("some", []string{"CWE-79", `CWE-"8,9`})
	report("some", nil)
	if got := read("some"); !slices.Equal(got, []string{"CWE-79", `CWE-"8,9`}) {
		t.Fatalf("weaknesses %v, want the last non-empty list", got)
	}
	report("some", []string{"CWE-20"})
	if got := read("some"); !slices.Equal(got, []string{"CWE-20"}) {
		t.Fatalf("weaknesses %v, want the corrected list", got)
	}
}
