package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	vulneventapp "github.com/openctemio/openctem/server/internal/app/vulnevent"
	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The CISA SSVC store and its events: a stream is applied as a whole (changed
// rows upserted, dropped rows removed), an older or truncated one is refused,
// the first apply emits no events, a later rise to poc or active emits one,
// a lowering or a replay emits none, and the tables hold no tenant column.
// Requires DATABASE_URL.
func TestSSVCStoreAndEvents_DB(t *testing.T) {
	db, pdb := openBatchDedupDB(t)
	ctx := context.Background()
	reset := `DELETE FROM vuln_events WHERE vuln_id LIKE 'CVE-2097-%'; DELETE FROM vuln_event_state WHERE vuln_id LIKE 'CVE-2097-%';
		DELETE FROM vuln_event_cursors WHERE name = 'ssvc'; DELETE FROM vuln_ssvc; DELETE FROM vuln_ssvc_state;
		DELETE FROM vulnerability_affected WHERE cve_id LIKE 'CVE-2097-%'; DELETE FROM cve_records WHERE cve_id LIKE 'CVE-2097-%'`
	if _, err := db.ExecContext(ctx, reset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), reset) })

	for _, tbl := range []string{"vuln_ssvc", "vuln_ssvc_state"} {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = $1 AND column_name LIKE '%tenant%'`, tbl).
			Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s has tenant columns: %d %v", tbl, n, err)
		}
	}

	store := NewThreatIntelRepository(pdb).SSVC()
	em := vulneventapp.NewEmitter(NewVulnEventRepository(pdb), logger.NewNop())
	corpus := NewCVECorpusRepository(pdb)
	published := time.Now().UTC().Add(-48 * time.Hour)
	// Ten tracked CVEs in the corpus; the emitter records their state.
	cves := make([]cvecorpus.CVE, 0, 10)
	for i := 1; i <= 10; i++ {
		// A record without a range is not stored (ApplyPage skips it), so each carries one.
		id := fmt.Sprintf("CVE-2097-%04d", i)
		cves = append(cves, cvecorpus.CVE{ID: id, Status: "Analyzed", Published: &published, Severity: "high",
			Ranges: []cvecorpus.Range{{Product: vulnmatch.CPE{Part: "a", Vendor: "acme-ssvc", Product: "widget"},
				Range: vulnmatch.Range{VulnID: id, Scheme: vulnmatch.SchemeSemver, End: "1.0.0"}}}})
	}
	if _, err := corpus.ApplyPage(ctx, cves); err != nil {
		t.Fatal(err)
	}
	if _, err := em.EmitCorpus(ctx); err != nil {
		t.Fatal(err)
	}

	// Before any stream: nothing to compare.
	if n, err := em.EmitSSVC(ctx); err != nil || n != 0 {
		t.Fatalf("no stream yet: %d %v", n, err)
	}
	if _, ok, err := store.Held(ctx); err != nil || ok {
		t.Fatalf("held before any apply: %v %v", ok, err)
	}

	day1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	entry := func(i int, expl string) threatintel.SSVCEntry {
		return threatintel.SSVCEntry{CVEID: fmt.Sprintf("CVE-2097-%04d", i), Exploitation: expl, Automatable: "yes", TechnicalImpact: "total", Updated: day1}
	}
	first := threatintel.SSVCSnapshot{AsOf: day1, Sequence: 5}
	for i := 1; i <= 10; i++ {
		expl := "none"
		if i <= 3 {
			expl = "poc" // already poc at the first apply: baseline, no events
		}
		first.Entries = append(first.Entries, entry(i, expl))
	}
	first.Entries[0].Exploitation = "active"
	if ok, err := store.Replace(ctx, first); err != nil || !ok {
		t.Fatalf("first apply: %v %v", ok, err)
	}
	if asOf, ok, err := store.Held(ctx); err != nil || !ok || !asOf.Equal(day1) {
		t.Fatalf("held: %v %v %v", asOf, ok, err)
	}
	if n, err := em.EmitSSVC(ctx); err != nil || n != 0 {
		t.Fatalf("the first apply must emit no events: %d %v", n, err)
	}

	// An equal data date is not applied.
	if ok, err := store.Replace(ctx, threatintel.SSVCSnapshot{AsOf: day1, Sequence: 6, Entries: first.Entries}); err != nil || ok {
		t.Fatalf("equal data date: %v %v", ok, err)
	}
	// A truncated stream (under 90 percent) is refused and changes nothing.
	short := threatintel.SSVCSnapshot{AsOf: day1.Add(time.Hour), Sequence: 7, Entries: first.Entries[:5]}
	if _, err := store.Replace(ctx, short); !errors.Is(err, threatintel.ErrSSVCShrunk) {
		t.Fatalf("truncated: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_ssvc`).Scan(&n); err != nil || n != 10 {
		t.Fatalf("rows after a refused stream: %d %v", n, err)
	}

	// Next stream: #4 none to poc, #2 poc to active, #3 poc to none (lowered),
	// #10 dropped by CISA.
	day2 := day1.Add(24 * time.Hour)
	next := threatintel.SSVCSnapshot{AsOf: day2, Sequence: 8}
	for i := 1; i <= 9; i++ {
		e := first.Entries[i-1]
		e.Updated = day2
		switch i {
		case 2:
			e.Exploitation = "active"
		case 3:
			e.Exploitation = "none"
		case 4:
			e.Exploitation = "poc"
		}
		next.Entries = append(next.Entries, e)
	}
	if ok, err := store.Replace(ctx, next); err != nil || !ok {
		t.Fatalf("second apply: %v %v", ok, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_ssvc`).Scan(&n); err != nil || n != 9 {
		t.Fatalf("a CVE dropped by the stream must leave the table: %d %v", n, err)
	}
	if n, err := em.EmitSSVC(ctx); err != nil || n != 2 {
		t.Fatalf("two rises (CVE-2097-0002, CVE-2097-0004): %d %v", n, err)
	}
	rows, err := db.QueryContext(ctx, `SELECT vuln_id, detail->>'from', detail->>'to' FROM vuln_events WHERE kind = 'ssvc_raised' ORDER BY vuln_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id, from, to string
		if err := rows.Scan(&id, &from, &to); err != nil {
			t.Fatal(err)
		}
		got = append(got, id+" "+from+">"+to)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"CVE-2097-0002 poc>active", "CVE-2097-0004 none>poc"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	// A replay of the emitter reports nothing; the lowered CVE-2097-0003 is
	// reported again when it rises later.
	if n, err := em.EmitSSVC(ctx); err != nil || n != 0 {
		t.Fatalf("replay: %d %v", n, err)
	}
	day3 := day2.Add(24 * time.Hour)
	third := threatintel.SSVCSnapshot{AsOf: day3, Sequence: 9, Entries: append([]threatintel.SSVCEntry(nil), next.Entries...)}
	third.Entries[2].Exploitation = "poc"
	third.Entries[2].Updated = day3
	if ok, err := store.Replace(ctx, third); err != nil || !ok {
		t.Fatalf("third apply: %v %v", ok, err)
	}
	if n, err := em.EmitSSVC(ctx); err != nil || n != 1 {
		t.Fatalf("a rise after a lowering is reported again: %d %v", n, err)
	}
	// The baseline time stays the first apply's (the later applies did not
	// move it), and every row the later applies changed (all of them were
	// re-dated) is synced after it, so none of them reads as baseline.
	var baseline, changed int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE s.synced_at <= st.first_applied_at),
			count(*) FILTER (WHERE s.synced_at > st.first_applied_at)
		FROM vuln_ssvc s, vuln_ssvc_state st WHERE st.first_applied_at < st.applied_at`).Scan(&baseline, &changed); err != nil {
		t.Fatal(err)
	}
	if baseline != 0 || changed != 9 {
		t.Fatalf("baseline rows %d, changed rows %d: the first apply time moved or no row changed", baseline, changed)
	}
}
