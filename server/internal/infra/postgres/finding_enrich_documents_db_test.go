package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A sighting that changes neither the metadata nor the remediation of a finding
// does not write them back: the triggers that watch them then cost nothing.
func TestEnrichBatch_LeavesUnchangedDocuments_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewFindingRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	asset := seedTestAsset(ctx, t, db, tenant)
	sighting := func(fingerprint string, meta map[string]any) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(tenant, asset, vulnerability.FindingSourceSCA, "trivy", vulnerability.SeverityLow, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetFingerprint(fingerprint)
		f.SetScanID("scan-documents")
		for k, v := range meta {
			f.SetMetadata(k, v)
		}
		return f
	}
	same, grows := "documents-same-"+tenant.String(), "documents-grow-"+tenant.String()
	if err := repo.CreateBatch(ctx, []*vulnerability.Finding{
		sighting(same, map[string]any{"package": "left-pad", "n": 3}), sighting(grows, nil),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE findings SET fix_known = NULL WHERE tenant_id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.EnrichBatchByFingerprints(ctx, tenant, []*vulnerability.Finding{
		sighting(same, map[string]any{"package": "left-pad", "n": 3}),
		sighting(grows, map[string]any{"fixed_versions": []string{"1.3"}}),
	}, "scan-documents"); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		fingerprint string
		want        sql.NullBool
		kept        string
	}{
		{same, sql.NullBool{}, "left-pad"},
		{grows, sql.NullBool{Bool: true, Valid: true}, ""},
	} {
		var (
			got     sql.NullBool
			pkg     string
			scan    string
			counted int
		)
		if err := db.QueryRowContext(ctx, `SELECT fix_known, COALESCE(metadata->>'package', ''), COALESCE(scan_id, ''), occurrence_count
			FROM findings WHERE tenant_id = $1 AND fingerprint = $2`, tenant.String(), c.fingerprint).
			Scan(&got, &pkg, &scan, &counted); err != nil {
			t.Fatal(err)
		}
		if got != c.want || pkg != c.kept {
			t.Errorf("%s: fix_known %+v package %q, want %+v %q", c.fingerprint, got, pkg, c.want, c.kept)
		}
		// The rest of the sighting landed either way.
		if scan != "scan-documents" || counted != 2 {
			t.Errorf("%s: scan %q, seen %d times", c.fingerprint, scan, counted)
		}
	}
}
