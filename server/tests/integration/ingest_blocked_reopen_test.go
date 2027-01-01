package integration

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// A closed finding is not reopened by a sighting whose own matched answer is
// an edge block page or a rate-limit answer (docs/architecture/held-findings.md,
// "A blocked sighting does not reopen"). The sighting is written on its
// timeline once per report, and a later clean sighting reopens it.
func TestIngest_BlockedSightingDoesNotReopen(t *testing.T) {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	ctx := context.Background()

	const blockPage = `<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>`
	answer := func(status int, body string, headers ...string) []ctis.EvidenceItem {
		resp := &ctis.EvidenceResponse{Status: status, Body: body}
		for i := 0; i+1 < len(headers); i += 2 {
			resp.Headers = append(resp.Headers, ctis.EvidenceHeader{Name: headers[i], Value: headers[i+1]})
		}
		return []ctis.EvidenceItem{{Kind: ctis.EvidenceKindHTTPExchange, Version: 1, HTTP: &ctis.EvidenceHTTP{
			Request:  &ctis.EvidenceRequest{Method: "GET", URL: "https://app.example.com/console/info"},
			Response: resp,
		}}}
	}
	blocked := answer(403, blockPage, "Server", "cloudflare", "Cf-Mitigated", "challenge")
	throttled := answer(429, "slow down", "Retry-After", "60")
	clean := answer(200, "<html><body>server info</body></html>")

	send := func(tn v2Tenant, rule, reportID string, evidence []ctis.EvidenceItem) {
		t.Helper()
		tid := tn.tenant
		agt := &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
		rep := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
			Metadata: ctis.ReportMetadata{ID: reportID, Channel: ctis.ChannelScanner, GeneratedAt: time.Now().UTC()},
			Assets:   []ctis.Asset{{ID: "h", Type: ctis.AssetTypeDomainName, Value: "app.example.com"}},
			Findings: []ctis.Finding{{Type: ctis.FindingTypeVulnerability, Title: "finding " + rule, Severity: ctis.SeverityHigh,
				RuleID: rule, AssetRef: "h", EvidenceItems: evidence}}}
		if err := rep.Validate(); err != nil {
			t.Fatal(err)
		}
		// The sighting comes from a scan command on this host: such a report
		// may reopen what a person resolved, one without a command never does.
		cmd := r.boundScanCommand(tn, "nuclei", "app.example.com")
		out, err := r.svc.Ingest(ctx, agt, ingest.Input{Report: rep, ReportID: reportID, Options: ingest.Options{Binding: ingest.Binding{
			Kind: ingest.BindingCommand, CommandID: &cmd, Targets: []string{"app.example.com"},
			Tool: "nuclei", CommandType: command.CommandTypeScan}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Errors) > 0 {
			t.Fatal(out.Errors)
		}
	}
	// A person fixed and closed it ten days ago.
	closeFinding := func(tn v2Tenant, rule string) {
		t.Helper()
		if _, err := r.db.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = now() - interval '10 days'
			WHERE tenant_id = $1 AND rule_id = $2`, tn.tenant.String(), rule); err != nil {
			t.Fatal(err)
		}
	}
	status := func(tn v2Tenant, rule string) string {
		t.Helper()
		var s string
		if err := r.db.QueryRowContext(ctx, `SELECT status FROM findings WHERE tenant_id = $1 AND rule_id = $2`,
			tn.tenant.String(), rule).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	notes := func(tn v2Tenant, rule string) (n int) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM finding_activities a JOIN findings f ON f.id = a.finding_id
			WHERE a.tenant_id = $1 AND f.tenant_id = $1 AND f.rule_id = $2 AND a.changes->>'reason' = 'seen_behind_block_page'`,
			tn.tenant.String(), rule).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	a, b := r.newTenant(), r.newTenant()
	for _, c := range []struct {
		rule, reason string
		evidence     []ctis.EvidenceItem
	}{
		{"r-blocked", "edge_block_page", blocked},
		{"r-throttled", "throttled_response", throttled},
	} {
		send(a, c.rule, ctis.NewReportID(), clean)
		send(b, c.rule, ctis.NewReportID(), clean)
		closeFinding(a, c.rule)
		closeFinding(b, c.rule)

		report := ctis.NewReportID()
		send(a, c.rule, report, c.evidence)
		if got := status(a, c.rule); got != "resolved" {
			t.Fatalf("%s: a blocked sighting reopened the finding: %s", c.rule, got)
		}
		if n := notes(a, c.rule); n != 1 {
			t.Fatalf("%s: timeline entries = %d, want 1", c.rule, n)
		}
		var reasons string
		if err := r.db.QueryRowContext(ctx, `SELECT a.changes->>'hold_reasons' FROM finding_activities a JOIN findings f ON f.id = a.finding_id
			WHERE a.tenant_id = $1 AND f.rule_id = $2 AND a.changes->>'reason' = 'seen_behind_block_page'`,
			a.tenant.String(), c.rule).Scan(&reasons); err != nil {
			t.Fatal(err)
		}
		if reasons != `["`+c.reason+`"]` {
			t.Fatalf("%s: hold reasons = %s", c.rule, reasons)
		}
		// The sighting itself is recorded on the finding.
		var seenToday bool
		if err := r.db.QueryRowContext(ctx, `SELECT last_seen_at > now() - interval '1 hour' FROM findings WHERE tenant_id = $1 AND rule_id = $2`,
			a.tenant.String(), c.rule).Scan(&seenToday); err != nil {
			t.Fatal(err)
		}
		if !seenToday {
			t.Fatalf("%s: the sighting was not recorded", c.rule)
		}
		// The same report again writes nothing more.
		send(a, c.rule, report, c.evidence)
		if n := notes(a, c.rule); n != 1 {
			t.Fatalf("%s: entries after the same report = %d, want 1", c.rule, n)
		}
		// The other tenant's finding of the same rule is untouched.
		if got, n := status(b, c.rule), notes(b, c.rule); got != "resolved" || n != 0 {
			t.Fatalf("%s: other tenant: status %s, entries %d", c.rule, got, n)
		}
		// A clean sighting reopens it.
		send(a, c.rule, ctis.NewReportID(), clean)
		if got := status(a, c.rule); got == "resolved" {
			t.Fatalf("%s: a clean sighting did not reopen the finding", c.rule)
		}
	}
}
