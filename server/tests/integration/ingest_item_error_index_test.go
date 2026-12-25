package integration

import (
	"context"
	"slices"
	"testing"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// The findings before a refused one leave the report on the way: info
// matches become exposures, a finding of a type the tool does not produce is
// held for review. The item error, the counts and the receipt still name the
// refused finding by its place in the segment the sensor sent.
func TestIngestV2_ItemErrorNamesTheRefusedFinding(t *testing.T) {
	ff := &flakyFindings{err: &pq.Error{Code: "22021", Message: "invalid byte sequence for encoding \"UTF8\""}}
	g, _ := newRerunRig(t, ff)
	tn := g.newTenant("nuclei")
	j := g.job(tn)
	weakness := func(rule, asset string) ctis.Finding {
		return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "Weakness " + rule, Severity: ctis.SeverityHigh,
			RuleID: rule, AssetRef: asset, Web: &ctis.WebLocation{URL: infoMatchOrigin + "/" + rule}}
	}
	seg := func(seq int, findings ...ctis.Finding) *ingestreport.SegmentOutcome {
		t.Helper()
		res, err := g.svc.IngestV2Segment(context.Background(), ingest.Provenance{TenantID: tn.tenant, SensorID: tn.sensor,
			SensorType: string(sensor.SensorTypeWorker), CommandID: &j.command, ReportID: j.report, SegmentSeq: seq},
			&ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"}, Metadata: j.meta,
				Assets:   []ctis.Asset{infoMatchSite(), {ID: "r", Type: ctis.AssetTypeRepository, Value: "github.com/acme/held"}},
				Findings: findings})
		if err != nil {
			t.Fatalf("segment %d: %v", seq, err)
		}
		return &res.Outcome
	}
	seg(0, weakness("known-weakness", "o"))

	ff.fails.Store(1) // the new finding of the next segment is refused
	o := seg(1,
		infoMatch("example-panel", "Example panel"),
		weakness("held-weakness", "r"),
		infoMatch("second-panel", "Second panel"),
		weakness("known-weakness", "o"),
		weakness("refused-weakness", "o"))

	at := func(code string) []string {
		var out []string
		for _, e := range o.Errors {
			if e.Code == code && len(e.Pointer) > len("/findings/") && e.Pointer[:len("/findings/")] == "/findings/" {
				out = append(out, e.Pointer)
			}
		}
		return out
	}
	if got := at(protov2.CodeFindingNotStored); !slices.Equal(got, []string{"/findings/4"}) {
		t.Errorf("not stored: %v, want /findings/4", got)
	}
	if got := at(protov2.CodeHeldForReview); !slices.Equal(got, []string{"/findings/1"}) {
		t.Errorf("held for review: %v, want /findings/1", got)
	}
	if o.AcceptedFindings != 3 || o.QuarantinedFindings != 1 || o.RejectedFindings != 1 {
		t.Errorf("accepted %d, held %d, refused %d, want 3, 1, 1", o.AcceptedFindings, o.QuarantinedFindings, o.RejectedFindings)
	}
	if got := g.one(`SELECT count(*) FROM ingest_receipts WHERE tenant_id = $1
		AND errors @> '[{"index": 4, "code": "store_failed"}]'`, tn.tenant); got != 1 {
		t.Errorf("receipts that name finding 4 = %d, want 1", got)
	}
}
