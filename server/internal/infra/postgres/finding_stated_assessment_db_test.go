package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vex"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A scanner's own status (source "trivy") never replaces an assessment that a
// person, the organization or a document stated: status, reason, text, source,
// time and the statement it came from stay. It fills a finding that has none,
// and a newer statement still replaces an older one.
func TestStatedAssessmentOutlivesAScan_DB(t *testing.T) {
	f := newVEXFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})

	docAt := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)
	document := vulnerability.InteropVEX{Status: "not_affected", Justification: "vulnerable_code_not_present",
		Statement: "The function is not built in", Source: "Example Supplier (vex-2026-1)", AsOf: &docAt}
	// What a Trivy report says of a package with a published fix.
	trivy := vulnerability.InteropVEX{Status: "fixed", Source: "trivy"}

	finding := func() (shared.ID, string) {
		id := f.finding(f.tenant, f.a1, f.v20, "CVE-2021-23337", "sca", "new")
		return id, "fp-" + id.String()
	}
	scan := func(fp string, v vulnerability.InteropVEX) int64 {
		t.Helper()
		n, err := repo.UpdateInteropBatch(ctx, f.tenant, []vulnerability.InteropUpdate{{Fingerprint: fp, Tool: "trivy",
			Data: vulnerability.InteropData{VEX: &v, LocationKey: "pkg:lodash"}}})
		if err != nil {
			t.Fatalf("store the sighting: %v", err)
		}
		return n
	}
	imported := func(id shared.ID, v vulnerability.InteropVEX) {
		t.Helper()
		stored, _, err := repo.ApplyVEXDocument(ctx, f.tenant, []shared.ID{id}, v, nil, "")
		if err != nil || len(stored) != 1 {
			t.Fatalf("store the document's statement: %v %v", stored, err)
		}
	}
	// want compares the whole assessment; a nil AsOf is not compared.
	want := func(t *testing.T, id shared.ID, w vulnerability.InteropVEX) {
		t.Helper()
		d, err := repo.GetInterop(ctx, f.tenant, id)
		if err != nil || d == nil || d.VEX == nil {
			t.Fatalf("no assessment: %+v %v", d, err)
		}
		g := *d.VEX
		if g.Status != w.Status || g.Justification != w.Justification || g.Statement != w.Statement || g.Source != w.Source {
			t.Errorf("assessment = %+v, want %+v", g, w)
		}
		if w.AsOf != nil && (g.AsOf == nil || !g.AsOf.Equal(*w.AsOf)) {
			t.Errorf("time = %v, want %v", g.AsOf, *w.AsOf)
		}
	}

	t.Run("a scan keeps what a document said", func(t *testing.T) {
		id, fp := finding()
		imported(id, document)
		scan(fp, trivy)
		want(t, id, document)
		// The rest of the sighting is stored, and a rescan then writes nothing.
		if d, _ := repo.GetInterop(ctx, f.tenant, id); d.LocationKey != "pkg:lodash" {
			t.Errorf("location key = %q, want the sighting's", d.LocationKey)
		}
		if n := scan(fp, trivy); n != 0 {
			t.Errorf("an identical scan rewrote %d rows, want 0", n)
		}
	})

	t.Run("the same with the source records in one statement", func(t *testing.T) {
		id, fp := finding()
		imported(id, document)
		vals := sourceValues(fp, "a", time.Now().UTC())
		data := vals.Interop
		data.VEX = &trivy
		if err := repo.StoreSightingData(ctx, f.tenant, []vulnerability.InteropUpdate{{Fingerprint: fp, Tool: "trivy", Data: data}},
			vulnerability.SourceIdentity{Channel: "upload", Tool: "trivy"}, []vulnerability.SourceRecordValues{vals}); err != nil {
			t.Fatalf("store sighting data: %v", err)
		}
		want(t, id, document)
	})

	t.Run("a scan keeps what a person said", func(t *testing.T) {
		id, fp := finding()
		imported(id, document)
		now := time.Now().UTC().Truncate(time.Microsecond)
		// document_ref is free text: even "trivy" there is a person's statement.
		st := &vex.Statement{ID: shared.NewID(), TenantID: f.tenant, VulnID: "CVE-2021-23337", ProductID: shared.MustIDFromString(f.product),
			Status: vex.StatusAffected, ActionStatement: "Upgrade in the next release", Origin: "manual", DocumentRef: "trivy",
			CreatedBy: &f.user, UpdatedBy: &f.user, CreatedAt: now, UpdatedAt: now}
		vexRepo := NewVEXStatementRepository(&DB{DB: f.db})
		if err := vexRepo.Create(ctx, st); err != nil {
			t.Fatalf("create the statement: %v", err)
		}
		if _, err := vexRepo.WriteEffects(ctx, f.tenant, []vex.Effect{{FindingID: id, OldStatus: "new", Statement: st}}, vex.InForce{Now: now}); err != nil {
			t.Fatalf("apply the statement: %v", err)
		}
		said := vulnerability.InteropVEX{Status: "affected", Statement: "Upgrade in the next release", Source: "trivy", AsOf: &st.UpdatedAt}
		want(t, id, said) // a person's statement replaces the document's
		scan(fp, trivy)
		want(t, id, said)
		if _, _, stmt := f.state(id); stmt == nil || *stmt != st.ID.String() {
			t.Errorf("statement = %v, want %s", stmt, st.ID)
		}
	})

	t.Run("a source nobody knows, or none, counts as stated", func(t *testing.T) {
		for _, source := range []string{"security team", ""} {
			id, fp := finding()
			v := document
			v.Source = source
			imported(id, v)
			scan(fp, trivy)
			want(t, id, v)
		}
	})

	t.Run("a scan fills an empty assessment and updates its own", func(t *testing.T) {
		id, fp := finding()
		first := trivy
		first.Status = "affected"
		scan(fp, first)
		want(t, id, first)
		scan(fp, trivy)
		want(t, id, trivy)
		imported(id, document)
		want(t, id, document) // a statement replaces a scanner's status
	})

	t.Run("a newer document replaces an older one", func(t *testing.T) {
		newer := docAt.Add(48 * time.Hour)
		next := vulnerability.InteropVEX{Status: "under_investigation", Source: "Example Supplier (vex-2026-2)", AsOf: &newer}
		id, _ := finding()
		imported(id, document)
		imported(id, next)
		want(t, id, next)
		// The same when the statement arrives on a finding of a report (CycloneDX).
		id, fp := finding()
		imported(id, document)
		scan(fp, next)
		want(t, id, next)
	})
}
