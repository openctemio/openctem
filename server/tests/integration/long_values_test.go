package integration

// A value longer than its column does not lose a finding: it is stored
// shortened, complete in the source data, and counted on the receipt.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/weburl"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type longScans struct {
	*v2Rig
	tn v2Tenant
}

func newLongScans(t *testing.T) *longScans {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	return &longScans{v2Rig: r, tn: r.newTenant("nuclei")}
}

func (s *longScans) report(fs ...ctis.Finding) *ctis.Report {
	return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
		Assets:   []ctis.Asset{{ID: "web", Type: ctis.AssetTypeDomainName, Value: "www.example.com"}}, Findings: fs}
}

func (s *longScans) send(fs ...ctis.Finding) *ingest.Output {
	s.t.Helper()
	tid := s.tn.tenant
	reporter := &sensor.Sensor{ID: s.tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}
	out, err := s.svc.Ingest(context.Background(), reporter, ingest.Input{Report: s.report(fs...)})
	if err != nil {
		s.t.Fatalf("ingest: %v", err)
	}
	if len(out.Errors) > 0 || len(out.FailedFindings) > 0 {
		s.t.Fatalf("%d findings failed: %.600v", len(out.FailedFindings), out.Errors)
	}
	return out
}

func (s *longScans) text(q string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.db.QueryRowContext(context.Background(), q, append([]any{s.tn.tenant.String()}, args...)...).Scan(&v); err != nil {
		s.t.Fatalf("%v: %s", err, q)
	}
	return v
}

func (s *longScans) want(what, want, q string, args ...any) {
	s.t.Helper()
	if got := s.text(q, args...); got != want {
		s.t.Fatalf("%s: %.300s, want %.300s", what, got, want)
	}
}

// webAt is a web finding as the importers write it: CTIS holds no web.url over
// 2,048 bytes, so a longer address is in the location only.
func webAt(url string) ctis.Finding {
	f := ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "Open redirect", RuleID: "open-redirect", Severity: ctis.SeverityMedium, AssetRef: "web",
		Location: &ctis.FindingLocation{Path: url}}
	if len(url) <= weburl.MaxURLBytes {
		f.Web = &ctis.WebLocation{URL: url, Method: "GET"}
	}
	return f
}

const countFindings = `SELECT count(*)::text FROM findings WHERE tenant_id = $1`

func TestLongAddress_IsStoredWholeAndStopsNothing(t *testing.T) {
	for _, size := range []int{1001, 3000, vulnerability.MaxStoredPathBytes - 200} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			s := newLongScans(t)
			long := "https://www.example.com/" + strings.Repeat("a", size)
			fs := []ctis.Finding{webAt("https://www.example.com/one"), webAt(long + "/one"), webAt(long + "/two"), webAt("https://www.example.com/two")}
			out := s.send(fs...)
			s.want("findings", "4", countFindings)
			for _, f := range fs {
				s.want("the address", "1", `SELECT count(*)::text FROM findings WHERE tenant_id = $1 AND file_path = $2`, f.Location.Path)
			}
			if out.Outcomes["address_shortened"] != 0 {
				t.Fatalf("outcomes %v: a whole address counts as shortened", out.Outcomes)
			}
			s.send(fs...)
			s.want("after the second scan", "4", countFindings)
		})
	}
}

// The address of a hostile or broken producer: over the bound only its first
// part is stored, and two that differ only at the end stay two everywhere.
func TestLongAddress_OverTheBoundStaysApart(t *testing.T) {
	s := newLongScans(t)
	long := "https://www.example.com/" + strings.Repeat("a", 3*vulnerability.MaxStoredPathBytes)
	one, two := webAt(long+"/one"), webAt(long+"/two")
	out := s.send(one, two, webAt("https://www.example.com/x"))
	s.want("findings", "3", countFindings)
	if out.Outcomes["address_shortened"] != 2 || out.Outcomes["complete_value_not_kept"] != 2 {
		t.Fatalf("outcomes %v, want two shortened addresses, not kept whole", out.Outcomes)
	}
	s.want("receipt", "2", `SELECT sum((outcomes->>'address_shortened')::int)::text FROM ingest_receipts WHERE tenant_id = $1`)
	for _, f := range []ctis.Finding{one, two} {
		s.want("stored address and hash", "1", `SELECT count(*)::text FROM findings WHERE tenant_id = $1 AND file_path = $2
			AND source_extra->>'complete.location.path.sha256' = $3`, vulnerability.StoredPath(f.Location.Path), vulnerability.HashText(f.Location.Path))
	}
	s.want("size of the stored key", "true", `SELECT (max(length(identity_key::text)) < 2000)::text FROM findings WHERE tenant_id = $1`)
	s.send(one, two)
	s.want("after the second scan", "3", countFindings)

	// An older server's key: each finding is found again by its own address.
	id, err := shared.IDFromString(s.text(`SELECT DISTINCT asset_id::text FROM findings WHERE tenant_id = $1`))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, f := range []ctis.Finding{one, two} {
		stored := vulnerability.StoredPath(f.Location.Path)
		ids[stored] = s.text(`UPDATE findings SET fingerprint = $3, identity_key = NULL, fingerprint_version = 1
			WHERE tenant_id = $1 AND file_path = $2 RETURNING id::text`, stored, ingest.VersionOneFingerprint(id, &f, &ctis.Tool{Name: "nuclei"}))
		s.want("forgotten keys", "true", `WITH d AS (DELETE FROM finding_fingerprints WHERE tenant_id = $1 AND finding_id = $2::uuid
			AND fingerprint <> $3 RETURNING 1) SELECT (count(*) >= 0)::text FROM d`, ids[stored], ingest.VersionOneFingerprint(id, &f, &ctis.Tool{Name: "nuclei"}))
	}
	// The re-key job cannot make the key from a shortened address: it waits
	// for the next scan, which has the complete one.
	var cand []vulnerability.RekeyCandidate
	if cand, err = postgres.NewFindingRekeyRepository(&postgres.DB{DB: s.db}).ListCandidates(context.Background(), s.tn.tenant, vulnerability.IdentityVersion, "", 10); err != nil || len(cand) != 2 {
		t.Fatalf("%d candidates, %v", len(cand), err)
	}
	for _, c := range cand {
		if _, skip := vulnerability.IdentityFromStored(c.Input); skip != vulnerability.RecomputeSkipNotLossless {
			t.Fatalf("re-keyed from a shortened address (skip %q)", skip)
		}
	}
	s.send(one, two)
	s.want("after the upgrade scan", "3", countFindings)
	for stored, want := range ids {
		s.want("the same finding", want, `SELECT id::text FROM findings WHERE tenant_id = $1 AND file_path = $2 AND fingerprint_version > 1`, stored)
	}
}

func TestLongAddress_AssetMergeKeepsThemApart(t *testing.T) {
	s := newLongScans(t)
	long := "https://www.example.com/" + strings.Repeat("a", 2*vulnerability.MaxStoredPathBytes)
	s.send(webAt(long + "/one"))
	other := s.report(webAt(long + "/two"))
	other.Assets[0].Value = "other.example.com"
	tid := s.tn.tenant
	if out, err := s.svc.Ingest(context.Background(), &sensor.Sensor{ID: s.tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
		ingest.Input{Report: other}); err != nil || len(out.Errors) > 0 {
		t.Fatalf("ingest: %v", err)
	}
	asset := func(name string) string {
		return s.text(`SELECT id::text FROM assets WHERE tenant_id = $1 AND name = $2`, name)
	}
	keep, gone, review := asset("www.example.com"), asset("other.example.com"), shared.NewID().String()
	if _, err := s.db.ExecContext(context.Background(), `INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
		VALUES ($2, $1, 'www.example.com', 'domain', $3, 'www.example.com', ARRAY[$4]::uuid[], ARRAY['other.example.com'], 'pending')`,
		tid.String(), review, keep, gone); err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewAssetDedupRepository(&postgres.DB{DB: s.db}).ApproveAndMerge(context.Background(), tid.String(), review, shared.NewID().String(), nil); err != nil {
		t.Fatal(err)
	}
	s.want("after the merge", "2 on 1", `SELECT count(*) || ' on ' || count(DISTINCT asset_id) FROM findings WHERE tenant_id = $1 AND status <> 'duplicate'`)
}

func TestLongValues_AreStoredShortenedAndKeptWhole(t *testing.T) {
	s := newLongScans(t)
	long := strings.Repeat("r", 300)
	at := func(rule, corr, link string) ctis.Finding {
		f := webAt("https://www.example.com/x")
		f.RuleID, f.CorrelationID, f.HostedViewerURI = rule, corr, link
		return f
	}
	link := "https://www.example.com/view?id=" + strings.Repeat("v", 2010)
	fs := []ctis.Finding{at(long+"1", long+"1", link), at(long+"2", long+"2", "https://www.example.com/v"), at("short", "short", "")}
	out := s.send(fs...)
	s.want("findings", "3", countFindings)
	s.want("rules and correlations", "3 3 300", `SELECT count(DISTINCT rule_id) || ' ' || count(DISTINCT correlation_id) || ' ' || max(length(source_extra->>'complete.rule_id') - 1)
		FROM findings WHERE tenant_id = $1`)
	s.want("the long link", "0 1", `SELECT count(*) FILTER (WHERE hosted_viewer_uri LIKE '%vvv%') || ' ' || count(*) FILTER (WHERE source_extra->>'complete.hosted_viewer_uri' = $2)
		FROM findings WHERE tenant_id = $1`, link)
	if out.Outcomes["value_shortened"] != 2 || out.Outcomes["complete_value_not_kept"] != 0 {
		t.Fatalf("outcomes %v, want two shortened values, both kept whole", out.Outcomes)
	}
	s.send(fs...)
	s.want("after the second scan", "3", countFindings)
}

// The source data has a limit, too: what is cut there says so and is counted,
// and the other source data of the finding does not push it out.
func TestLongValues_OverTheSourceDataLimit(t *testing.T) {
	s := newLongScans(t)
	f := webAt("https://www.example.com/x")
	f.RuleID = strings.Repeat("r", vulnerability.MaxInteropSourceExtraValue+1)
	f.SourceExtra = map[string]string{}
	for i := range 7 { // with the complete rule id, over the limit of the source data
		f.SourceExtra[fmt.Sprintf("a%d", i)] = strings.Repeat("x", vulnerability.MaxInteropSourceExtraValue)
	}
	out := s.send(f)
	if out.Outcomes["value_shortened"] != 1 || out.Outcomes["complete_value_not_kept"] != 1 {
		t.Fatalf("outcomes %v, want one shortened value, not kept whole", out.Outcomes)
	}
	s.want("the kept value", fmt.Sprintf("%d %s", vulnerability.MaxInteropSourceExtraValue, ingest.TruncationMarker),
		`SELECT length(source_extra->>'complete.rule_id') || ' ' || right(source_extra->>'complete.rule_id', length($2)) FROM findings WHERE tenant_id = $1`, ingest.TruncationMarker)
}

func TestLongValues_ReportHeaderDoesNotStopTheReport(t *testing.T) {
	s := newLongScans(t)
	r := s.report(webAt("https://www.example.com/x"))
	r.Tool.Version = strings.Repeat("9", 200)
	f := &r.Findings[0]
	f.Location.Branch = strings.Repeat("b", 400)
	tid := s.tn.tenant
	out, err := s.svc.Ingest(context.Background(), &sensor.Sensor{ID: s.tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}, ingest.Input{Report: r})
	if err != nil || len(out.Errors) > 0 {
		t.Fatalf("ingest: %v %.300v", err, out)
	}
	s.want("findings", "1", countFindings)
}

// Two resources whose long names differ only at the end.
func TestLongValues_ResourceNamesStayApart(t *testing.T) {
	s := newLongScans(t)
	name := strings.Repeat("n", 520)
	at := func(n string) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeMisconfiguration, Title: "Public bucket", RuleID: "S3-1", Severity: ctis.SeverityHigh, AssetRef: "web",
			Location: &ctis.FindingLocation{Path: "main.tf"}, Misconfiguration: &ctis.MisconfigurationDetails{PolicyID: "S3-1", ResourceType: "bucket", ResourceName: n}}
	}
	out := s.send(at(name+"1"), at(name+"2"))
	s.want("names", "2 of 2", `SELECT count(DISTINCT misconfig_resource_name) || ' of ' || count(*) FROM findings WHERE tenant_id = $1`)
	if out.Outcomes["value_shortened"] != 2 {
		raw, _ := json.Marshal(out.Outcomes)
		t.Fatalf("outcomes %s", raw)
	}
	s.want("complete", "2", `SELECT count(DISTINCT source_extra->>'complete.misconfiguration.resource_name')::text FROM findings WHERE tenant_id = $1`)
}
