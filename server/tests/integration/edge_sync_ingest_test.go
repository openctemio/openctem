package integration

// External attack-surface sync (docs/architecture/external-asm-sync.md):
// an edge page's report is evidence, never authority. Against a real
// database: the same exposure seen by an internal scan and by the edge is
// one finding with two source records, and the edge never moves the
// scanner's scan identity; "gone" marks only the edge's own record stale;
// a person's decision stands; the "edge:" tool names are reserved.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

const edgeSender = "edge-link:0190f0aa-0000-7000-8000-000000000001"

func edgeIngest(t *testing.T, svc *ingest.Service, tn v2Tenant, rep *ctis.Report) error {
	t.Helper()
	tid := tn.tenant
	rep.Tool = &ctis.Tool{Name: "edge:openctem.sensor", Version: "0.1.0"}
	rep.Metadata.Channel = ctis.ChannelIntegration
	_, err := svc.Ingest(context.Background(), &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive}, ingest.Input{
		Report: rep, ReportID: uuid.NewString(), CoverageType: ingest.CoverageTypePartial,
		Options: ingest.Options{Binding: ingest.EdgeBinding(), SourceName: edgeSender, SenderName: "eu-west",
			SourceRun: "edge:test:1:0", NoCatalogWrites: true, DeferAutoResolve: true},
	})
	return err
}

type edgeFindingRow struct {
	id, scanID, sensorID, status, channel, observation string
}

func oneFinding(t *testing.T, r *v2Rig, tn v2Tenant) edgeFindingRow {
	t.Helper()
	var (
		f edgeFindingRow
		n int
	)
	if err := r.db.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE tenant_id = $1`, tn.tenant.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("findings: %d, want 1", n)
	}
	if err := r.db.QueryRowContext(context.Background(), `SELECT id::text, COALESCE(scan_id, ''), COALESCE(sensor_id::text, ''), status::text,
		COALESCE(ingest_channel::text, ''), observation_state::text FROM findings WHERE tenant_id = $1`, tn.tenant.String()).
		Scan(&f.id, &f.scanID, &f.sensorID, &f.status, &f.channel, &f.observation); err != nil {
		t.Fatal(err)
	}
	return f
}

func sourceRecords(t *testing.T, r *v2Rig, findingID string) map[string]bool {
	t.Helper()
	rows, err := r.db.QueryContext(context.Background(), `SELECT sender || '|' || tool, stale_at IS NOT NULL FROM finding_source_records WHERE finding_id = $1`, findingID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		var stale bool
		if err := rows.Scan(&k, &stale); err != nil {
			t.Fatal(err)
		}
		out[k] = stale
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEdgeIngest_OneFindingTwoSourcesScanIdentityKept(t *testing.T) {
	r, tn, svc, agt := newOccurrenceRig(t)
	ctx := context.Background()
	if _, err := svc.Ingest(ctx, agt, ingest.Input{Report: occurrenceReport(tn), ReportID: uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	before := oneFinding(t, r, tn)
	if before.sensorID == "" || before.scanID == "" {
		t.Fatalf("internal scan finding without scan identity: %+v", before)
	}

	if err := edgeIngest(t, svc, tn, occurrenceReport(tn)); err != nil {
		t.Fatal(err)
	}
	after := oneFinding(t, r, tn)
	if after.id != before.id {
		t.Fatal("the edge sighting made a second finding")
	}
	if after.scanID != before.scanID || after.sensorID != before.sensorID {
		t.Fatalf("the edge moved the scan identity: scan %q -> %q, sensor %q -> %q",
			before.scanID, after.scanID, before.sensorID, after.sensorID)
	}
	recs := sourceRecords(t, r, after.id)
	if len(recs) != 2 {
		t.Fatalf("source records %v, want the scanner's and the edge's", recs)
	}
	if _, ok := recs[edgeSender+"|edge:openctem.sensor"]; !ok {
		t.Fatalf("no edge source record: %v", recs)
	}

	// "Gone" from the edge: only its own record goes stale; the finding
	// stays open and present, and the scanner's record is untouched.
	repo := postgres.NewFindingRepository(&postgres.DB{DB: r.db})
	host := occurrenceReport(tn).Assets[0].Value
	n, err := repo.MarkEdgeSourceGone(ctx, tn.tenant, edgeSender, []string{host}, nil, "not_seen", time.Now())
	if err != nil || n != 1 {
		t.Fatalf("gone marked %d (%v), want 1", n, err)
	}
	if _, err := repo.MarkEdgeSourceNotSeenSince(ctx, tn.tenant, edgeSender, time.Now().Add(time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}
	gone := oneFinding(t, r, tn)
	if gone.status != before.status || gone.observation != "present" {
		t.Fatalf("edge absence changed the finding: status %q -> %q, observation %q", before.status, gone.status, gone.observation)
	}
	recs = sourceRecords(t, r, gone.id)
	for k, stale := range recs {
		if (k == edgeSender+"|edge:openctem.sensor") != stale {
			t.Errorf("record %s stale=%v", k, stale)
		}
	}
	// Another link's sender, or a non-edge tool, is never marked.
	if n, _ := repo.MarkEdgeSourceGone(ctx, tn.tenant, "edge-link:other", []string{host}, nil, "not_seen", time.Now()); n != 0 {
		t.Errorf("another sender's mark touched %d records", n)
	}
	// A new edge sighting clears its stale mark.
	if err := edgeIngest(t, svc, tn, occurrenceReport(tn)); err != nil {
		t.Fatal(err)
	}
	if recs := sourceRecords(t, r, gone.id); recs[edgeSender+"|edge:openctem.sensor"] {
		t.Error("a new edge sighting left the record stale")
	}
}

func TestEdgeIngest_PersonsDecisionStands(t *testing.T) {
	r, tn, svc, agt := newOccurrenceRig(t)
	ctx := context.Background()
	if _, err := svc.Ingest(ctx, agt, ingest.Input{Report: occurrenceReport(tn), ReportID: uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	f := oneFinding(t, r, tn)
	if _, err := r.db.ExecContext(context.Background(), `UPDATE findings SET status = 'false_positive', resolved_at = now() WHERE id = $1`, f.id); err != nil {
		t.Fatal(err)
	}
	if err := edgeIngest(t, svc, tn, occurrenceReport(tn)); err != nil {
		t.Fatal(err)
	}
	if got := oneFinding(t, r, tn); got.status != "false_positive" {
		t.Fatalf("the edge changed a person's decision: status %q", got.status)
	}
}

func TestEdgeIngest_NewFindingIsIntegrationChannel(t *testing.T) {
	r, tn, svc, _ := newOccurrenceRig(t)
	if err := edgeIngest(t, svc, tn, occurrenceReport(tn)); err != nil {
		t.Fatal(err)
	}
	if f := oneFinding(t, r, tn); f.channel != "integration" || f.sensorID != "" {
		t.Fatalf("edge finding: channel %q sensor %q, want integration and none", f.channel, f.sensorID)
	}
}

func TestEdgeIngest_EdgeToolNamesAreReserved(t *testing.T) {
	_, tn, svc, agt := newOccurrenceRig(t)
	ctx := context.Background()
	// A sensor may not file its report under an edge tool name.
	rep := occurrenceReport(tn)
	rep.Tool = &ctis.Tool{Name: "edge:openctem.sensor"}
	if _, err := svc.Ingest(ctx, agt, ingest.Input{Report: rep}); !errors.Is(err, ingest.ErrToolNotPermitted) {
		t.Fatalf("sensor report under an edge tool name: %v", err)
	}
	// An edge ingest must name an edge tool.
	tid := tn.tenant
	rep = occurrenceReport(tn)
	if _, err := svc.Ingest(ctx, &sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive},
		ingest.Input{Report: rep, Options: ingest.Options{Binding: ingest.EdgeBinding()}}); !errors.Is(err, ingest.ErrToolNotPermitted) {
		t.Fatalf("edge ingest under a scanner's tool name: %v", err)
	}
	// A sensor may not claim the edge binding.
	rep = occurrenceReport(tn)
	rep.Tool = &ctis.Tool{Name: "edge:openctem.sensor"}
	if _, err := svc.Ingest(ctx, agt, ingest.Input{Report: rep, Options: ingest.Options{Binding: ingest.EdgeBinding()}}); err == nil {
		t.Fatal("a sensor ingested under the edge binding")
	}
}

// An edge states what it saw, never a lifecycle: a finding it reports as
// resolved or a false positive is still created open (a person or a
// platform rule decides, never the edge).
func TestEdgeIngest_ReportedStatusIsIgnored(t *testing.T) {
	for _, st := range []ctis.FindingStatus{ctis.FindingStatusResolved, ctis.FindingStatusFalsePositive,
		ctis.FindingStatusAcceptedRisk, ctis.FindingStatusSuppressed} {
		t.Run(string(st), func(t *testing.T) {
			r, tn, svc, _ := newOccurrenceRig(t)
			rep := occurrenceReport(tn)
			rep.Findings[0].Status = st
			if err := edgeIngest(t, svc, tn, rep); err != nil {
				t.Fatal(err)
			}
			f := oneFinding(t, r, tn)
			if f.status != "new" && f.status != "open" {
				t.Fatalf("an edge finding reported as %q was stored as %q, want an open one", st, f.status)
			}
		})
	}
}
