package integration

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"math/big"
	"sort"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/openctemio/contract/transfer/bundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The chunk ledger of the vulnerability feed (RFC-143 §14.3), through the
// real importer, consumer and corpus:
//   - a snapshot identical to the applied one skips every chunk and writes
//     no row (xmin unchanged);
//   - a snapshot with edits writes only the changed records, and the
//     corpus then holds exactly what it publishes;
//   - a delta invalidates the chunks it touched, so a later snapshot that
//     reverts the delta applies them again instead of skipping them;
//   - a chunk applied longer ago than the ledger trusts is applied again;
//   - ids the database collation orders differently from the manifest's
//     byte order ("...1#" against "...10#") are handled byte-wise.
//
//nolint:maintidx // one scenario, release after release
func TestVulnFeedChunkLedger(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	pdb := &postgres.DB{DB: db}
	ctx := context.Background()
	reset := `DELETE FROM feed_checkpoints WHERE feed = 'vulnfeed'; DELETE FROM vuln_catalog_chunks; DELETE FROM vuln_catalog_pending_removals;
		UPDATE threat_intel_sync_status SET is_enabled = true, metadata = '{}'::jsonb WHERE source_name = 'vulnfeed'`
	_, err := db.ExecContext(ctx, reset)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM feed_checkpoints WHERE feed = 'vulnfeed'; DELETE FROM vuln_catalog_chunks; DELETE FROM vuln_catalog_pending_removals;
			UPDATE threat_intel_sync_status SET is_enabled = false, metadata = '{}'::jsonb WHERE source_name = 'vulnfeed'`)
	})

	// Public bookkeeping: no tenant column on the ledger tables.
	var tenantCols int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name IN ('vuln_catalog_chunks', 'vuln_catalog_pending_removals') AND column_name LIKE '%tenant%'`).Scan(&tenantCols))
	assert.Zero(t, tenantCols)

	n, _ := rand.Int(rand.Reader, big.NewInt(900000))
	base := 100000 + n.Int64()
	// Ids 1..12 give "<base>1#..." next to "<base>10#...": byte order and
	// the database collation (which skips punctuation) disagree.
	cve := func(i int) string { return fmt.Sprintf("CVE-2097-%d%d", base, i) }
	vendor := fmt.Sprintf("t143v%d", base)
	prod := func(name string) v2Product {
		return v2Product{Key: "cpe:a:" + vendor + ":" + name, Part: "a", Vendor: vendor, Name: name, CPEVendor: vendor, CPEProduct: name}
	}
	products := []v2Product{prod("alpha"), prod("beta"), prod("gamma")}
	rg := func(id string, p v2Product, end string) v2Range {
		return v2Range{Vuln: id, Product: p.Key, Scheme: "generic", End: end, Source: "nvd"}
	}
	type state struct {
		vulns  []v2Vuln
		ranges []v2Range
	}
	initial := func() state {
		var s state
		for i := 1; i <= 12; i++ {
			id := cve(i)
			s.vulns = append(s.vulns, v2Vuln{ID: id, Status: "Analyzed", Description: "d " + id})
			s.ranges = append(s.ranges, rg(id, products[i%3], "1.0"), rg(id, products[(i+1)%3], "2.0"))
		}
		return s
	}
	ids := func(s state) []string {
		out := make([]string, 0, len(s.vulns))
		for _, v := range s.vulns {
			out = append(out, v.ID)
		}
		return out
	}

	feed := newV2Feed(t)
	corpus := postgres.NewCVECorpusRepository(pdb)
	store := &flakyStore{ChunkStore: corpus}
	ti := postgres.NewThreatIntelRepository(pdb)
	im, err := vulnfeed.NewImporter(vulnfeed.Config{RootKeyID: feed.rootID, BundleDir: feed.dir}, corpus, ti.SyncStatus(),
		postgres.NewSoftwareRepository(pdb), logger.NewNop())
	require.NoError(t, err)
	vulnfeed.SetClockForTest(im, func() time.Time { return feed.now.Add(time.Hour) })
	im = im.WithChunks(store, vulnfeed.Transfer{CacheDir: t.TempDir()})
	// The shared test database may hold other tests' CVEs, which a snapshot
	// withdraws: the guard is exercised by TestVulnFeedChunked.
	vulnfeed.SetRemovalLimitForTest(im, 0, 1<<30)

	var o uint64
	require.NoError(t, db.QueryRowContext(ctx, `SELECT GREATEST((SELECT COALESCE(max(feed_sequence), 0) FROM cve_records),
		(SELECT COALESCE(max(feed_sequence), 0) FROM vulnerability_affected),
		(SELECT COALESCE(max(feed_sequence), 0) FROM cve_feed_products))`).Scan(&o))

	all := initial()
	everyID := ids(all)
	// versions are the row versions (xmin) of every row of this test's data:
	// equal before and after means nothing was written.
	versions := func() map[string]string {
		out := map[string]string{}
		for _, q := range []struct {
			sql string
			arg any
		}{
			{`SELECT 'cve:' || cve_id, xmin::text FROM cve_records WHERE cve_id = ANY($1)`, pq.Array(everyID)},
			{`SELECT 'range:' || range_key, xmin::text FROM vulnerability_affected WHERE cve_id = ANY($1)`, pq.Array(everyID)},
			{`SELECT 'fp:' || product_key, xmin::text FROM cve_feed_products WHERE product_key LIKE 'cpe:a:' || $1 || ':%'`, vendor},
			{`SELECT 'p:' || cpe_product, xmin::text FROM software_products WHERE tenant_id IS NULL AND cpe_vendor = $1`, vendor},
		} {
			func() {
				rows, err := db.QueryContext(ctx, q.sql, q.arg)
				require.NoError(t, err)
				defer rows.Close()
				for rows.Next() {
					var k, v string
					require.NoError(t, rows.Scan(&k, &v))
					out[k] = v
				}
				require.NoError(t, rows.Err())
			}()
		}
		return out
	}
	// holds asserts the corpus holds exactly s for this test's CVEs.
	holds := func(t *testing.T, s state, withdrawn ...string) {
		t.Helper()
		want := make([]string, 0, len(s.ranges))
		for _, r := range s.ranges {
			want = append(want, r.id())
		}
		sort.Strings(want)
		got := queryStrings(t, db, `SELECT range_key FROM vulnerability_affected WHERE cve_id = ANY($1) ORDER BY range_key COLLATE "C"`,
			pq.Array(everyID))
		assert.Equal(t, want, got, "ranges")
		for _, v := range s.vulns {
			var desc, status string
			require.NoError(t, db.QueryRowContext(ctx, `SELECT description, status FROM cve_records WHERE cve_id = $1`, v.ID).Scan(&desc, &status))
			assert.Equal(t, v.Description, desc, v.ID)
			assert.Equal(t, "Analyzed", status, v.ID)
		}
		for _, id := range withdrawn {
			var status string
			require.NoError(t, db.QueryRowContext(ctx, `SELECT status FROM cve_records WHERE cve_id = $1`, id).Scan(&status))
			assert.Equal(t, "Withdrawn", status, id)
		}
	}
	run := func(t *testing.T, seq uint64, s state, delta *v2Release) vulnfeed.Result {
		t.Helper()
		feed.publish(feed.root, v2Release{seq: seq, products: products, vulns: s.vulns, ranges: s.ranges}, delta)
		store.applied = 0
		res, err := im.Run(ctx)
		require.NoError(t, err)
		require.Equal(t, seq, res.Sequence)
		return res
	}
	chunkCount := 3 + 12 + 24 // products, vulns, ranges: one record per chunk

	t.Run("first snapshot applies every chunk", func(t *testing.T) {
		run(t, o+1, all, nil)
		assert.Equal(t, chunkCount, store.applied)
		holds(t, all)
		var ledger int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_catalog_chunks WHERE seen_seq = $1`, o+1).Scan(&ledger))
		assert.Equal(t, chunkCount, ledger)
	})

	t.Run("an identical snapshot skips every chunk and writes nothing", func(t *testing.T) {
		before := versions()
		require.NotEmpty(t, before)
		res := run(t, o+2, all, nil)
		assert.Equal(t, bundle.KindSnapshot, res.Kind)
		assert.Zero(t, store.applied, "every chunk was skipped")
		assert.Equal(t, before, versions(), "no row was rewritten")
		holds(t, all)
	})

	edited := initial()
	t.Run("a snapshot with edits writes only what changed", func(t *testing.T) {
		before := versions()
		edited.vulns[0].Description = "changed"                       // record edit
		edited.ranges[4] = rg(edited.vulns[2].ID, products[0], "9.0") // a range replaced
		gone := edited.vulns[6].ID                                    // a CVE withdrawn with its ranges
		edited.vulns = append(edited.vulns[:6], edited.vulns[7:]...)
		edited.ranges = append(edited.ranges[:12], edited.ranges[14:]...)
		added := fmt.Sprintf("CVE-2097-%d%d", base, 13) // a new CVE
		everyID = append(everyID, added)
		edited.vulns = append(edited.vulns, v2Vuln{ID: added, Status: "Analyzed", Description: "new"})
		edited.ranges = append(edited.ranges, rg(added, products[1], "3.0"))

		run(t, o+3, edited, nil)
		assert.Equal(t, 4, store.applied, "the edited record, the replaced range, the new record and its range")
		holds(t, edited, gone)
		after := versions()
		changed := 0
		for k, v := range before {
			if a, ok := after[k]; ok && a != v {
				changed++
			}
		}
		// The edited CVE, the CVE with the replaced range (synced_at) and the
		// withdrawn CVE; the replaced and the withdrawn ranges are gone.
		assert.Equal(t, 3, changed, "rows rewritten among the rows that existed")
	})

	t.Run("a delta invalidates its chunks; a snapshot reverting it applies them again", func(t *testing.T) {
		d := edited.vulns[3].ID
		delta := &v2Release{base: o + 3, products: []v2Product{products[2]}, vulns: []v2Vuln{{ID: d, Status: "Analyzed", Description: "by delta"}},
			ranges: []v2Range{rg(d, products[2], "7.0")}}
		withDelta := initial()
		withDelta.vulns, withDelta.ranges = nil, nil
		for _, v := range edited.vulns {
			if v.ID == d {
				v.Description = "by delta"
			}
			withDelta.vulns = append(withDelta.vulns, v)
		}
		for _, r := range edited.ranges {
			if r.Vuln != d {
				withDelta.ranges = append(withDelta.ranges, r)
			}
		}
		withDelta.ranges = append(withDelta.ranges, rg(d, products[2], "7.0"))
		res := run(t, o+4, withDelta, delta)
		assert.Equal(t, bundle.KindDelta, res.Kind)
		holds(t, withDelta)

		// The next snapshot publishes the state before the delta: its chunks
		// for d match the ledger digests of snapshot o+3, but the delta
		// changed those records, so they are applied, not skipped.
		run(t, o+5, edited, nil)
		assert.Equal(t, 4, store.applied, "d's record, its two ranges and the product the delta listed")
		holds(t, edited)
	})

	t.Run("a chunk older than the ledger trusts is applied again, writing nothing", func(t *testing.T) {
		_, err := db.ExecContext(ctx, `UPDATE vuln_catalog_chunks SET applied_at = now() - interval '8 days' WHERE stream = 'vulns' AND first_id = $1`,
			edited.vulns[0].ID)
		require.NoError(t, err)
		before := versions()
		run(t, o+6, edited, nil)
		assert.Equal(t, 1, store.applied)
		assert.Equal(t, before, versions(), "re-applying an unchanged chunk writes no row")
		holds(t, edited)
	})

	t.Run("the next snapshot after a v1 page applies every chunk", func(t *testing.T) {
		_, err := corpus.ApplyPage(ctx, nil)
		require.NoError(t, err)
		var ledger int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_catalog_chunks`).Scan(&ledger))
		assert.Zero(t, ledger)
		before := versions()
		run(t, o+7, edited, nil)
		assert.Equal(t, len(edited.vulns)+len(edited.ranges)+len(products), store.applied)
		assert.Equal(t, before, versions(), "unchanged records are not rewritten")
	})

	t.Run("a snapshot whose chunks are not all in the ledger is not finished", func(t *testing.T) {
		smaller := edited
		smaller.vulns = edited.vulns[1:]
		var dropped []v2Range
		for _, r := range edited.ranges {
			if r.Vuln != edited.vulns[0].ID {
				dropped = append(dropped, r)
			}
		}
		smaller.ranges = dropped
		feed.publish(feed.root, v2Release{seq: o + 8, products: products, vulns: smaller.vulns, ranges: smaller.ranges}, nil)
		store.failFinish = true
		_, err := im.Run(ctx)
		require.Error(t, err)
		// As if a chunk had been applied by an importer without the ledger.
		_, err = db.ExecContext(ctx, `DELETE FROM vuln_catalog_chunks WHERE stream = 'vulns' AND seen_seq = $1 AND first_id = $2`, o+8, smaller.vulns[0].ID)
		require.NoError(t, err)
		_, err = im.Run(ctx)
		require.ErrorIs(t, err, cvecorpus.ErrLedgerIncomplete)
		holds(t, edited)
	})

	t.Run("a failure between a chunk's records and its ledger row leaves neither", func(t *testing.T) {
		// The ledger row is written in the chunk's own transaction, after
		// its records. Make that insert fail for one chunk, as a crash right
		// before commit would: the chunk's records must roll back with it,
		// so the ledger never claims a chunk that was not written.
		added := fmt.Sprintf("CVE-2097-%d%d", base, 14)
		everyID = append(everyID, added)
		next := edited
		next.vulns = append(append([]v2Vuln{}, edited.vulns...), v2Vuln{ID: added, Status: "Analyzed", Description: "crash"})
		next.ranges = append(append([]v2Range{}, edited.ranges...), rg(added, products[2], "4.0"))
		// The trigger is DDL: it goes through the schema owner's connection.
		// The app role the importer runs as cannot create objects in the
		// schema (deploy/postgres/least-privilege-roles.sql).
		ddl, err := sql.Open("postgres", testdb.MigratorURL())
		require.NoError(t, err)
		t.Cleanup(func() { _ = ddl.Close() })
		_, err = ddl.ExecContext(ctx, `CREATE OR REPLACE FUNCTION t143_ledger_fail() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN IF NEW.first_id = TG_ARGV[0] THEN RAISE EXCEPTION 'injected ledger failure'; END IF; RETURN NEW; END $$`)
		require.NoError(t, err)
		_, err = ddl.ExecContext(ctx, `CREATE TRIGGER t143_ledger_fail BEFORE INSERT OR UPDATE ON vuln_catalog_chunks
			FOR EACH ROW EXECUTE FUNCTION t143_ledger_fail('`+added+`')`)
		require.NoError(t, err)
		dropTrigger := func() {
			_, _ = ddl.ExecContext(ctx, `DROP TRIGGER IF EXISTS t143_ledger_fail ON vuln_catalog_chunks; DROP FUNCTION IF EXISTS t143_ledger_fail()`)
		}
		t.Cleanup(dropTrigger)

		feed.publish(feed.root, v2Release{seq: o + 9, products: products, vulns: next.vulns, ranges: next.ranges}, nil)
		store.applied = 0
		_, err = im.Run(ctx)
		require.Error(t, err)

		var stored, ledger int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM cve_records WHERE cve_id = $1`, added).Scan(&stored))
		assert.Zero(t, stored, "the chunk's records rolled back with its ledger row")
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_catalog_chunks WHERE first_id = $1`, added).Scan(&ledger))
		assert.Zero(t, ledger, "the ledger does not claim the chunk")

		// The fault clears: the run resumes, applies the chunk and finishes.
		dropTrigger()
		store.applied = 0
		res, err := im.Run(ctx)
		require.NoError(t, err)
		assert.Equal(t, o+9, res.Sequence)
		holds(t, next)
		require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM vuln_catalog_chunks WHERE first_id = $1`, added).Scan(&ledger))
		assert.Equal(t, 1, ledger)
	})
}

// Re-applying the same vulnerability id alias map writes nothing; a changed
// entry is rewritten and a dropped one removed.
func TestVulnIDAliases_WriteOnlyChanges(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	repo := postgres.NewCVECorpusRepository(&postgres.DB{DB: db})
	ctx := context.Background()
	g1, g2, c1, c2 := randomGHSA(t), randomGHSA(t), randomCVE(t), randomCVE(t)
	if _, err := db.ExecContext(ctx, `DELETE FROM vuln_id_aliases`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM vuln_id_aliases WHERE alias_id IN ($1, $2)`, g1, g2) })
	m := []vulnerability.VulnIDAlias{{ID: g1, CVE: c1, Source: "ghsa"}, {ID: g2, CVE: c2, Source: "ghsa"}}
	res, err := repo.ApplyVulnIDAliases(ctx, m, 1, 0.05, 500)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Written)
	xmin := func(id string) string {
		var v string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT xmin::text FROM vuln_id_aliases WHERE alias_id = $1`, id).Scan(&v))
		return v
	}
	x1, x2 := xmin(g1), xmin(g2)
	res, err = repo.ApplyVulnIDAliases(ctx, m, 2, 0.05, 500)
	require.NoError(t, err)
	assert.Zero(t, res.Written, "an unchanged map writes nothing")
	assert.Equal(t, x1, xmin(g1))
	assert.Equal(t, x2, xmin(g2))

	res, err = repo.ApplyVulnIDAliases(ctx, []vulnerability.VulnIDAlias{{ID: g1, CVE: c2, Source: "ghsa"}}, 3, 0.05, 500)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Written)
	assert.Equal(t, 1, res.Removed)
	got, err := repo.ResolveVulnIDAliases(ctx, []string{g1, g2})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{g1: c2}, got)
}
