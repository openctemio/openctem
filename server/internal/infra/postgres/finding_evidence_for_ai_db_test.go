package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The reader for AI models: this organization only, no retest records, the
// proof first, at most MaxForAI records, the masked copy, the versions a check
// compared (docs/specs/ai-evidence.md).
func TestFindingEvidenceForAI_DB(t *testing.T) {
	ctx := context.Background()
	mine, foreign := newCoverageFixture(t), newCoverageFixture(t)
	repo := NewFindingEvidenceRepository(&DB{DB: mine.db})

	web := mine.finding(t, mine.host, "nuclei", "r1", nil)
	mine.exec(t, `UPDATE findings SET scanner_output = 'the output' WHERE id = $1`, web)
	other := foreign.finding(t, foreign.host, "nuclei", "r1", nil)
	foreign.exec(t, `UPDATE findings SET scanner_output = 'foreign' WHERE id = $1`, other)

	const sealed = "sealed-value-of-a-secret"
	record := func(text, kind string) evidencedom.NewRecord {
		now := time.Now().UTC()
		return evidencedom.NewRecord{Record: evidencedom.Record{ID: shared.NewID(), Origin: evidencedom.OriginDetection, Kind: kind,
			Item: evidencedom.Item{Kind: kind, Text: text}, ContentSHA256: shared.NewID().String(), CapturedAt: now},
			Secrets: []evidencedom.StoredSecret{{Placeholder: "«secret:token#1»", Kind: "token", Ciphertext: sealed, ExpiresAt: now.Add(time.Hour)}}}
	}
	var recs []evidencedom.NewRecord
	for range evidencedom.MaxForAI + 2 {
		recs = append(recs, record("«secret:token#1»", evidencedom.KindHTTPExchange))
	}
	proof := record("proof", evidencedom.KindRawText)
	recs = append(recs, proof)
	if err := repo.InsertForFinding(ctx, mine.tenant, web, recs); err != nil {
		t.Fatal(err)
	}
	mine.exec(t, `UPDATE finding_evidence SET role = 'proof', position = 900 WHERE id = $1`, proof.Record.ID)
	if err := repo.InsertForFinding(ctx, foreign.tenant, other, []evidencedom.NewRecord{record("foreign", evidencedom.KindRawText)}); err != nil {
		t.Fatal(err)
	}

	got, err := repo.ForAI(ctx, mine.tenant, []shared.ID{web, other})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[other]; ok || len(got) != 1 {
		t.Fatalf("%d findings, one of another organization: %v", len(got), ok)
	}
	// The analysis says how much there is when none of it may be sent.
	for _, c := range []struct {
		tenant, finding shared.ID
		want            int
	}{{mine.tenant, web, evidencedom.MaxForAI + 4}, {mine.tenant, other, 0}, {foreign.tenant, other, 2}, {mine.tenant, shared.NewID(), 0}} {
		if n, err := repo.CountForAI(ctx, c.tenant, c.finding); err != nil || n != c.want {
			t.Errorf("%d pieces (%v), want %d", n, err, c.want)
		}
	}
	rec := got[web]
	if rec.Output != "the output" || len(rec.Items) != evidencedom.MaxForAI || rec.Exchanges != evidencedom.MaxForAI+2 || rec.Items[0].ID != proof.Record.ID || rec.Package != nil {
		t.Errorf("output %q, %d records, %d exchanges, first %s", rec.Output, len(rec.Items), rec.Exchanges, rec.Items[0].Item.Text)
	}
	for _, it := range rec.Items {
		if it.Item.Text == sealed {
			t.Error("a stored secret value was read")
		}
	}
	again, err := repo.ForAI(ctx, mine.tenant, []shared.ID{web})
	if err != nil {
		t.Fatal(err)
	}
	for i, it := range again[web].Items {
		if it.ID != rec.Items[i].ID {
			t.Fatal("the order changes between two reads")
		}
	}

	// More findings than one statement takes, each with its own package.
	version := seedPackageVersion(ctx, t, mine.db, "left", "1.0.0")
	ids := make([]shared.ID, 0, forAIBatch+3)
	for range forAIBatch + 3 {
		ids = append(ids, seedPackageFinding(ctx, t, mine.db, mine.tenant, mine.repoAsset, version, "high", "new", `["1.2.0"]`))
	}
	mine.exec(t, `UPDATE findings SET metadata = '{"fixed_versions": "not a list"}' WHERE id = $1`, ids[0])
	if got, err = repo.ForAI(ctx, mine.tenant, ids); err != nil || len(got) != len(ids) {
		t.Fatalf("%d of %d findings: %v", len(got), len(ids), err)
	}
	if p := got[ids[1]].Package; p == nil || p.Installed != "1.0.0" || !slices.Equal(p.Fixed, []string{"1.2.0"}) {
		t.Errorf("package: %+v", p)
	}
	if p := got[ids[0]].Package; p == nil || len(p.Fixed) != 0 {
		t.Errorf("a value that is no list: %+v", p)
	}
	// The version match the platform made.
	matched := mine.finding(t, mine.host, "nuclei", "r1", nil)
	mine.exec(t, `UPDATE findings SET metadata = '{"version_match":{"product":"nginx","version":"1.18.0","range":"before 1.20.1"}}' WHERE id = $1`, matched)
	if got, err = repo.ForAI(ctx, mine.tenant, []shared.ID{matched}); err != nil {
		t.Fatal(err)
	}
	if p := got[matched].Package; p == nil || p.Name != "nginx" || p.Installed != "1.18.0" || !slices.Equal(p.Affected, []string{"before 1.20.1"}) {
		t.Errorf("version match: %+v", p)
	}
}

func TestAffectedRanges(t *testing.T) {
	raw := `[{"ecosystem":"npm","package":"left","introduced":"1.0","fixed":"1.2"},{"package":"left","fixed":"3"},{"package":"right","fixed":"9"}]`
	if got := affectedRanges(raw, "left"); !slices.Equal(got, []string{"from 1.0 to before 1.2", "before 3"}) {
		t.Errorf("%v", got)
	}
	if got := affectedRanges("{}", "left"); got != nil {
		t.Errorf("%v", got)
	}
}
