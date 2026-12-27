package integration

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// "This is fixed" is not "I saw this again": a source's fixed statement
// creates no finding, refreshes none and opens none again. It is counted on
// the receipt (docs/specs/source-reported-fixes.md, R1).
func TestReportedFixed_DB(t *testing.T) {
	g := newGoldenRig(t)
	const cve = "CVE-2024-0001"
	seen := func() ctis.Finding {
		return ctis.Finding{AssetRef: "a", Type: ctis.FindingTypeVulnerability, Title: cve + " in product",
			Severity: ctis.SeverityHigh, RuleID: cve,
			Vulnerability: &ctis.VulnerabilityDetails{IDs: []ctis.VulnerabilityID{{Type: "cve", ID: cve}}, PackageName: "product"}}
	}
	fixed := func() ctis.Finding {
		f, at := seen(), time.Now().UTC()
		f.Title, f.Status = "changed by the statement", ctis.FindingStatusResolved
		f.SourceLifecycle = &ctis.SourceLifecycle{State: ctis.SourceStateFixed, LastFixedAt: &at}
		return f
	}
	report := func(t *testing.T, tn v2Tenant, findings ...ctis.Finding) *ingest.Output {
		t.Helper()
		tid := tn.tenant
		out, err := g.svc.Ingest(context.Background(),
			&sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
			ingest.Input{Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "collector"},
				Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
				Assets:   []ctis.Asset{{ID: "a", Type: ctis.AssetTypeHost, Value: tn.tenant.String()[:8] + ".example.com"}},
				Findings: findings}})
		require.NoError(t, err)
		require.Empty(t, out.Errors)
		return out
	}
	// stored is everything kept of the tenant's findings and of who reported them.
	stored := func(t *testing.T, tn v2Tenant) (n int, content string) {
		t.Helper()
		require.NoError(t, g.r.db.QueryRowContext(context.Background(), `SELECT count(*), COALESCE(string_agg(f::text, '|' ORDER BY f.id), '') ||
			COALESCE((SELECT string_agg(s::text, '|' ORDER BY s.finding_id, s.tool) FROM finding_source_records s WHERE s.tenant_id = $1), '')
			FROM findings f WHERE f.tenant_id = $1`, tn.tenant.String()).Scan(&n, &content))
		return n, content
	}
	// counted checks that the statements, and only they, are on the receipt as not allowed.
	counted := func(t *testing.T, out *ingest.Output, statements int) {
		t.Helper()
		require.Equal(t, statements, out.Outcomes[ingestreceipt.OutcomeSourceFixedNotAllowed])
		require.Zero(t, out.FindingsCreated+out.FindingsUpdated+out.FindingsAutoReopened)
		require.Empty(t, out.SightedFingerprints)
	}

	t.Run("open finding stays as it is", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, seen())
		_, before := stored(t, tn)
		counted(t, report(t, tn, fixed()), 1)
		counted(t, report(t, tn, fixed()), 1)
		n, after := stored(t, tn)
		require.Equal(t, 1, n)
		require.Equal(t, before, after)
	})
	t.Run("never reported before", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		counted(t, report(t, tn, fixed()), 1)
		n, _ := stored(t, tn)
		require.Zero(t, n)
	})
	t.Run("closed finding is not opened again", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, seen())
		_, err := g.r.db.ExecContext(context.Background(), `UPDATE findings SET status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed',
			verification = 'covered_scan', resolution_method = 'scan_verified', resolved_at = now() WHERE tenant_id = $1`, tn.tenant.String())
		require.NoError(t, err)
		_, before := stored(t, tn)
		counted(t, report(t, tn, fixed()), 1)
		_, after := stored(t, tn)
		require.Equal(t, before, after)
	})
	t.Run("seen and fixed in one report", func(t *testing.T) {
		// Two installed versions, one of them fixed: the finding is still seen.
		for _, both := range [][]ctis.Finding{{seen(), fixed()}, {fixed(), seen()}} {
			tn := g.r.newTenant("collector")
			out := report(t, tn, both...)
			require.Equal(t, 1, out.FindingsCreated)
			require.Equal(t, 1, out.Outcomes[ingestreceipt.OutcomeSourceFixedNotAllowed])
			var title string
			require.NoError(t, g.r.db.QueryRowContext(context.Background(), `SELECT title FROM findings WHERE tenant_id = $1`, tn.tenant.String()).Scan(&title))
			require.Equal(t, cve+" in product", title)
		}
	})
	t.Run("a past fix of an open finding is a sighting", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		reopened := fixed()
		reopened.Status, reopened.SourceLifecycle.State = ctis.FindingStatusOpen, ctis.SourceStateReopened
		out := report(t, tn, reopened)
		require.Equal(t, 1, out.FindingsCreated)
		require.Zero(t, out.Outcomes[ingestreceipt.OutcomeSourceFixedNotAllowed])
	})
	t.Run("another organization", func(t *testing.T) {
		a, b := g.r.newTenant("collector"), g.r.newTenant("collector")
		report(t, a, seen())
		_, before := stored(t, a)
		counted(t, report(t, b, fixed()), 1)
		_, after := stored(t, a)
		require.Equal(t, before, after)
	})
}

// A fixed statement is not a sighting for coverage either: a complete scan
// closes the finding as one it did not report, by the rules that decide any
// unreported finding. A scan that proves no coverage closes nothing, and the
// statement does not change that.
func TestReportedFixed_CoverageDecides(t *testing.T) {
	for _, tc := range []struct {
		name     string
		coverage ctis.CoverageType
		status   string
		exitCode int
		closes   bool
	}{
		{"complete scan", ctis.CoverageFull, "completed", 0, true},
		{"partial scan", ctis.CoveragePartial, "completed", 0, false},
		{"scan that does not say what it covered", "", "completed", 0, false},
		{"scan that broke off", ctis.CoverageFull, "completed", 1, false},
		{"scan that failed", ctis.CoverageFull, "failed", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := newAbsenceRun(t)
			p := rr.r.scanProfile(rr.tn, "p-default")
			if st := rr.send(rr.r.runCommand(rr.tn, "semgrep", p, "completed", 0), "seen", "fixed"); st.Accepted.Findings != 2 {
				t.Fatalf("baseline: %+v", st)
			}
			row := func() (content string) {
				t.Helper()
				require.NoError(t, rr.r.db.QueryRowContext(context.Background(), `SELECT f::text FROM findings f WHERE tenant_id = $1 AND rule_id = 'fixed'`,
					rr.tn.tenant.String()).Scan(&content))
				return content
			}
			before := row()

			cmd := rr.r.runCommand(rr.tn, "semgrep", p, tc.status, tc.exitCode)
			seg := rr.tn.segment("semgrep", true, v2Finding{rule: "seen", assetRef: "repo"}, v2Finding{rule: "fixed", assetRef: "repo"})
			at := time.Now().UTC()
			seg.Metadata.CoverageType = tc.coverage
			seg.Findings[1].Status = ctis.FindingStatusResolved
			seg.Findings[1].SourceLifecycle = &ctis.SourceLifecycle{State: ctis.SourceStateFixed, LastFixedAt: &at}
			rr.r.sendWhole(rr.tn, rr.r.openAs(rr.tn, shared.NewID().String(), "worker", &cmd, seg), seg)

			require.NotEqual(t, "resolved", rr.statusOf("seen"))
			if tc.closes {
				require.Equal(t, "resolved", rr.statusOf("fixed"))
				return
			}
			require.Equal(t, before, row(), "nothing of the finding changes")
		})
	}
}
