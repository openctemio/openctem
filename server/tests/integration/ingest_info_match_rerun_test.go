package integration

// A report that met a transient store error runs again as a whole
// (docs/architecture/exposure-taxonomy.md, "When a match cannot be stored").
// Everything the first attempt wrote is met again by the second one, so the
// tables of an organization whose report ran twice hold what they hold after
// one clean run.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The store comes back: the report that ran again files every match once
// and counts them once.
func TestInfoMatchRerun_FilesEveryMatchOnce(t *testing.T) {
	g := newInfoMatchRig(t, nil, nil)
	tn := g.newTenant("nuclei")
	j := g.job(tn)
	matches := infoMatches(5000)
	g.store.downAt.Store(2500)
	if _, err := g.send(j, matches...); !errors.Is(err, ingest.ErrRetryLater) {
		t.Fatalf("want ErrRetryLater, got %v", err)
	}
	if got := g.exposures(tn); got != 2499 {
		t.Fatalf("exposures of the first attempt = %d, want 2499", got)
	}
	g.store.downAt.Store(0)
	if _, err := g.send(j, matches...); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	if e, f, n := g.exposures(tn), g.countFindings(tn, ""), g.stepCount(j); e != 5000 || f != 0 || n != 5000 {
		t.Fatalf("exposures %d findings %d step count %d, want 5000, 0, 5000", e, f, n)
	}
	if n, received := g.receiptsOf(tn); n != 1 || received != 5000 {
		t.Fatalf("receipts: %d receiving %d, want 1 receiving 5000", n, received)
	}
}

// The organization that files info matches as findings is not affected by
// the exposure store at all.
func TestInfoMatchRerun_MatchesAsFindings(t *testing.T) {
	g := newInfoMatchRig(t, nil, nil)
	tn := g.newTenant("nuclei")
	if _, err := g.db.ExecContext(t.Context(), `UPDATE tenants SET settings = '{"easm": {"info_matches_as_findings": true}}' WHERE id = $1`, tn.tenant.String()); err != nil {
		t.Fatal(err)
	}
	g.store.downAt.Store(1)
	if _, err := g.send(g.job(tn), infoMatches(3)...); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if e, f, n := g.exposures(tn), g.countFindings(tn, ""), g.store.lookups.Load(); e != 0 || f != 3 || n != 0 {
		t.Fatalf("exposures %d findings %d lookups %d, want 0, 3, 0", e, f, n)
	}
}

// rerunLeftOut are the columns the comparison leaves out, each with its
// reason. Every other column of every table with a tenant_id is compared, a
// new one too.
var rerunLeftOut = map[string]string{
	"audit_log_chain.chain_position": "a sequence number: the place in the chain of the whole installation",
	"dash_dirty_assets.id":           "a sequence number: the key of the row",
}

// rerunByMeaning are the columns that store one meaning in two forms: the
// first sighting writes one, every later sighting the other, whether a retry
// or the next scan. They are compared by what they mean.
var rerunByMeaning = map[string]string{
	// No tag is an empty list or no value.
	"assets.tags":             "COALESCE(sum(cardinality(tags)), 0)::text",
	"assets.compliance_scope": "COALESCE(sum(cardinality(compliance_scope)), 0)::text",
	// No value reads as the severity: it was never higher.
	"exposure_events.peak_severity": "count(*) FILTER (WHERE COALESCE(peak_severity, severity) <> severity)::text",
}

// rerunColumn is a column and what the comparison reads of it.
type rerunColumn struct{ name, expr string }

// rerunColumns lists every column of every table with a tenant_id: the sum
// of its numbers, how often it is true, or how many rows have a value
// (texts, times, ids and documents differ between two organizations by
// their nature). The first entry of a table is its number of rows.
func (g *infoMatchRig) rerunColumns() map[string][]rerunColumn {
	g.t.Helper()
	rows, err := g.db.QueryContext(g.t.Context(), `
		SELECT c.relname, a.attname, format_type(a.atttypid, NULL)
		FROM pg_class c
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
		  AND EXISTS (SELECT 1 FROM pg_attribute o WHERE o.attrelid = c.oid AND o.attname = 'tenant_id'
			AND o.atttypid = 'uuid'::regtype AND NOT o.attisdropped)
		ORDER BY c.relname, a.attnum`)
	if err != nil {
		g.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	tables, known := map[string][]rerunColumn{}, map[string]bool{}
	for rows.Next() {
		var table, name, kind string
		if err := rows.Scan(&table, &name, &kind); err != nil {
			g.t.Fatal(err)
		}
		full := table + "." + name
		known[full] = true
		if tables[table] == nil {
			tables[table] = []rerunColumn{{table, "count(*)::text"}}
		}
		if rerunLeftOut[full] != "" {
			continue
		}
		q := pq.QuoteIdentifier(name)
		expr := "count(" + q + ")::text"
		switch kind {
		case "smallint", "integer", "bigint", "numeric":
			expr = "COALESCE(sum(" + q + "), 0)::text"
		case "real", "double precision":
			expr = "round(COALESCE(sum(" + q + "), 0)::numeric, 3)::text"
		case "boolean":
			expr = "count(*) FILTER (WHERE " + q + ")::text"
		}
		if e := rerunByMeaning[full]; e != "" {
			expr = e
		}
		tables[table] = append(tables[table], rerunColumn{full, expr})
	}
	if err := rows.Err(); err != nil {
		g.t.Fatal(err)
	}
	if len(tables) < 100 {
		g.t.Fatalf("only %d tables with a tenant_id: the check looks at nothing", len(tables))
	}
	for _, list := range []map[string]string{rerunLeftOut, rerunByMeaning} {
		for c := range list {
			if !known[c] {
				g.t.Errorf("%s has a rule of its own in the comparison and does not exist", c)
			}
		}
	}
	return tables
}

// writeOneOfEach writes the audit entries of the rich report's intake and
// fails, by name, when one is missing or there twice.
func (g *infoMatchRig) writeOneOfEach(tn v2Tenant) {
	g.t.Helper()
	g.writeEntries(tn)
	for _, action := range []string{"sensor.results_quarantined", "ingest.completed"} {
		if n := g.countEntries(tn, action); n != 1 {
			g.t.Fatalf("%d entries %s, want 1; the log has %+v", n, action, g.entries(tn))
		}
	}
}

// footprint is what an organization's rows add up to, column by column, all
// tables at the same moment.
func (g *infoMatchRig) footprint(tables map[string][]rerunColumn, tn v2Tenant) map[string]string {
	g.t.Helper()
	tx, err := g.db.BeginTx(g.t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		g.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	out := map[string]string{}
	for table, cols := range tables {
		var found bool
		if err := tx.QueryRowContext(g.t.Context(), "SELECT EXISTS (SELECT 1 FROM "+pq.QuoteIdentifier(table)+" WHERE tenant_id = $1)", tn.tenant.String()).Scan(&found); err != nil {
			g.t.Fatalf("%s: %v", table, err)
		}
		if !found {
			continue
		}
		exprs, vals, ptrs := make([]string, len(cols)), make([]string, len(cols)), make([]any, len(cols))
		for i := range cols {
			exprs[i], ptrs[i] = cols[i].expr, &vals[i]
		}
		q := "SELECT " + strings.Join(exprs, ", ") + " FROM " + pq.QuoteIdentifier(table) + " WHERE tenant_id = $1"
		if err := tx.QueryRowContext(g.t.Context(), q, tn.tenant.String()).Scan(ptrs...); err != nil {
			g.t.Fatalf("%s: %v", table, err)
		}
		for i, v := range vals {
			out[cols[i].name] = v
		}
	}
	return out
}

// sendRich ingests what a template scanner can report beside info matches:
// a technology and the address of the site, two findings, and an asset of a
// type the tool does not produce (held for review).
func (g *infoMatchRig) sendRich(j infoMatchJob) (*ingest.Output, error) {
	g.t.Helper()
	site := infoMatchSite()
	site.Technologies = techsOf("nginx")
	site.Properties = ctis.Properties{"ip_addresses": []any{"192.0.2.10"}}
	weakness := func(rule, path string, sev ctis.Severity) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "Weakness " + rule, Severity: sev,
			RuleID: rule, AssetRef: "o", Web: &ctis.WebLocation{URL: infoMatchOrigin + path}}
	}
	return g.sendAssets(j, []ctis.Asset{site, {ID: "r", Type: ctis.AssetTypeRepository, Value: "github.com/acme/held"}},
		append(infoMatches(20), weakness("example-weakness", "/admin", ctis.SeverityHigh), weakness("second-weakness", "/login", ctis.SeverityMedium)))
}

type rerunCounts struct{ discovered, exposed, findings atomic.Int32 }

func newRerunRig(t *testing.T, ff *flakyFindings) (*infoMatchRig, *rerunCounts) {
	t.Helper()
	n := &rerunCounts{}
	repos := &v2RigRepos{findings: func(p *postgres.FindingRepository) vulnerability.FindingRepository {
		ff.FindingRepository = p
		return ff
	}}
	g := newInfoMatchRig(t, repos, func(svc *ingest.Service, db *postgres.DB) {
		wireSetReconciliation(svc, db)
		hops := postgres.NewScanHopRepository(db)
		svc.SetStepOutputRecorder(hops)
		svc.SetStepDispositionRecorder(hops)
		svc.SetResultQuarantine(postgres.NewSensorResultRepository(db), sensorresult.DefaultLimits())
		svc.SetCommandReader(postgres.NewCommandRepository(db))
		svc.SetTechnologyRepository(postgres.NewAssetTechnologyRepository(db))
		svc.SetSoftwareRepository(postgres.NewSoftwareRepository(db))
		svc.SetWebEndpointRepository(postgres.NewWebEndpointRepository(db))
		svc.SetRelationshipRepository(postgres.NewAssetRelationshipRepository(db))
		svc.SetAssetStateHistoryRepository(postgres.NewAssetStateHistoryRepository(db))
		svc.SetVantageResolution(postgres.NewNameResolutionRepository(db))
		svc.SetPageChangeNotifier(postgres.NewAssetCoverageRepository(db))
		svc.SetScanAttributionStamper(easmapp.NewScanStamper(postgres.NewAttributionRepository(db), postgres.NewVerifiedDomainNameRepository(db)))
		svc.SetIdentityStore(postgres.NewAssetIdentifierRepository(db, postgres.NewAssetRepository(db)), postgres.NewAssetDedupRepository(db))
		svc.SetAssetsDiscoveredCallback(func(_ context.Context, _ shared.ID, as []*asset.Asset) { n.discovered.Add(int32(len(as))) })       //nolint:gosec // a test's few assets
		svc.SetAssetsExposedCallback(func(_ context.Context, _ shared.ID, as []*asset.Asset) { n.exposed.Add(int32(len(as))) })             //nolint:gosec // a test's few assets
		svc.SetFindingCreatedCallback(func(_ context.Context, _ shared.ID, fs []*vulnerability.Finding) { n.findings.Add(int32(len(fs))) }) //nolint:gosec // a test's few findings
	})
	return g, n
}

// A run interrupted at the exposures, and one interrupted at the findings,
// leave what a clean run leaves: no second row, no counter added twice, no
// second announcement. Another organization's rows do not change.
func TestInfoMatchRerun_LeavesWhatOneRunLeaves(t *testing.T) {
	ff := &flakyFindings{err: &pq.Error{Code: "40P01", Message: "deadlock detected"}}
	g, n := newRerunRig(t, ff)
	bystander := g.newTenant("nuclei")
	g.job(bystander)
	tables := g.rerunColumns()
	before := g.footprint(tables, bystander)

	run := func(interrupt, back func()) (map[string]string, [3]int32) {
		t.Helper()
		tn := g.newTenant("nuclei")
		j := g.job(tn)
		n.discovered.Store(0)
		n.exposed.Store(0)
		n.findings.Store(0)
		if interrupt != nil {
			interrupt()
			if _, err := g.sendRich(j); !errors.Is(err, ingest.ErrRetryLater) {
				t.Fatalf("interrupted run: want ErrRetryLater, got %v", err)
			}
			if c := g.stepCount(j); c != 0 {
				t.Errorf("step info count after the interrupted run = %d, want 0", c)
			}
			back()
		}
		if _, err := g.sendRich(j); err != nil {
			t.Fatalf("run: %v", err)
		}
		// Audit events and the totals of the sensor are written beside the ingest.
		if err := g.svc.WaitBackground(t.Context()); err != nil {
			t.Fatal(err)
		}
		g.writeOneOfEach(tn)
		return g.footprint(tables, tn), [3]int32{n.discovered.Load(), n.exposed.Load(), n.findings.Load()}
	}
	clean, cleanCalls := run(nil, nil)
	if clean["exposure_events"] != "20" || clean["findings"] != "2" || clean["sensor_result_quarantine"] != "1" {
		t.Fatalf("the clean run is not what the test compares with: %v", clean)
	}
	// The second attempt finds the assets of the first one in place, so the
	// receipt says updated instead of created. The sum is the same.
	received := func(f map[string]string) {
		for _, table := range []string{"ingest_receipts", "ingest_receipt_tools", "dash_ingest_day"} {
			c, u := table+".assets_created", table+".assets_updated"
			created, _ := strconv.Atoi(f[c])
			updated, _ := strconv.Atoi(f[u])
			f[c], f[u] = "", strconv.Itoa(created+updated)
		}
	}
	received(clean)
	for name, steps := range map[string][2]func(){
		// Two clean runs agree: what differs below comes from the retry.
		"a second clean run": {},
		"at the exposures":   {func() { g.store.lookups.Store(0); g.store.downAt.Store(10) }, func() { g.store.downAt.Store(0) }},
		"at the findings":    {func() { ff.fails.Store(1) }, func() { ff.fails.Store(0) }},
	} {
		t.Run(name, func(t *testing.T) {
			got, calls := run(steps[0], steps[1])
			received(got)
			keys := maps.Clone(clean)
			maps.Copy(keys, got)
			for _, k := range slices.Sorted(maps.Keys(keys)) {
				if got[k] != clean[k] {
					t.Errorf("%s = %q, after one clean run %q", k, got[k], clean[k])
				}
			}
			if calls != cleanCalls {
				t.Errorf("assets found, assets exposed, findings announced = %v, after one clean run %v", calls, cleanCalls)
			}
		})
	}
	if after := g.footprint(tables, bystander); !maps.Equal(before, after) {
		t.Errorf("another organization's rows changed: %s", fmt.Sprint(before, after))
	}
}

// The audit log cannot be written while an ingest ends and the process stops:
// the ingest does not wait, and its entry is there afterwards.
func TestIngestStop_AuditEntryFollows(t *testing.T) {
	g, _ := newRerunRig(t, &flakyFindings{})
	tn := g.newTenant("nuclei")
	j := g.job(tn)
	// The role of the application may not lock the table; the owner of the schema may.
	hold, err := testdb.OpenMigrator(t).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err := hold.ExecContext(t.Context(), `LOCK TABLE audit_logs IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := g.sendRich(j); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	g.svc.StopBackground(t.Context())
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := g.entries(tn); len(got) != 0 {
		t.Fatalf("%d entries before the worker ran: the test holds nothing back", len(got))
	}
	g.writeEntries(tn)
	if n := g.countEntries(tn, "ingest.completed"); n != 1 {
		t.Fatalf("%d entries of the ingest, want 1", n)
	}
}
