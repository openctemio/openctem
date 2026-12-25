package integration

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// itemErrorRig sends segments of one command whose store refuses every
// finding of a rule named refused-*.
type itemErrorRig struct {
	*infoMatchRig
	job infoMatchJob
}

func newItemErrorRig(t *testing.T) *itemErrorRig {
	t.Helper()
	ff := &flakyFindings{err: &pq.Error{Code: "22021", Message: "invalid byte sequence for encoding \"UTF8\""},
		refuse: map[string]bool{"refused-1": true, "refused-2": true}}
	g, _ := newRerunRig(t, ff)
	r := &itemErrorRig{infoMatchRig: g, job: g.job(g.newTenant("nuclei"))}
	r.segment(0, itemWeakness("known", "o"))
	return r
}

func itemWeakness(rule, asset string) ctis.Finding {
	return ctis.Finding{Type: ctis.FindingTypeVulnerability, Title: "Weakness " + rule, Severity: ctis.SeverityHigh,
		RuleID: rule, AssetRef: asset, Web: &ctis.WebLocation{URL: infoMatchOrigin + "/" + rule}}
}

func (r *itemErrorRig) segment(seq int, findings ...ctis.Finding) ingestreport.SegmentOutcome {
	r.t.Helper()
	tn := r.job.tn
	res, err := r.svc.IngestV2Segment(context.Background(), ingest.Provenance{TenantID: tn.tenant, SensorID: tn.sensor,
		SensorType: string(sensor.SensorTypeWorker), CommandID: &r.job.command, ReportID: r.job.report, SegmentSeq: seq},
		&ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"}, Metadata: r.job.meta,
			Assets:   []ctis.Asset{infoMatchSite(), {ID: "held", Type: ctis.AssetTypeRepository, Value: "github.com/acme/held"}},
			Findings: slices.Clone(findings)})
	if err != nil {
		r.t.Fatalf("segment %d: %v", seq, err)
	}
	return res.Outcome
}

// named resolves the item errors of a code the way the sender does: the
// pointer into the findings it sent, here their rules.
func named(t *testing.T, o ingestreport.SegmentOutcome, code string, sent []ctis.Finding) []string {
	t.Helper()
	var out []string
	for _, e := range o.Errors {
		rest, ok := strings.CutPrefix(e.Pointer, "/findings/")
		if !ok || e.Code != code {
			continue
		}
		at, _, _ := strings.Cut(rest, "/")
		i, err := strconv.Atoi(at)
		if err != nil || i < 0 || i >= len(sent) {
			t.Fatalf("item error %q points outside the %d findings sent", e.Pointer, len(sent))
		}
		out = append(out, sent[i].RuleID)
	}
	return out
}

// receiptErrors are the store failures the job's receipt names, as rules.
func (r *itemErrorRig) receiptErrors(sent []ctis.Finding) []string {
	r.t.Helper()
	rows, err := r.db.QueryContext(r.t.Context(), `SELECT DISTINCT (e->>'index')::int FROM ingest_receipts,
		jsonb_array_elements(errors) e WHERE tenant_id = $1 AND e->>'code' = 'store_failed' ORDER BY 1`, r.job.tn.tenant.String())
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var i int
		if err := rows.Scan(&i); err != nil {
			r.t.Fatal(err)
		}
		if i < 0 || i >= len(sent) {
			r.t.Fatalf("the receipt names finding %d of %d", i, len(sent))
		}
		out = append(out, sent[i].RuleID)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// Findings leave the report on the way to the store: one is refused at the
// door, one is held for review, info matches become exposures. Whatever left
// before it, a finding that cannot be stored is named by its place in the
// segment the sensor sent, and every finding sent is counted once.
func TestIngestV2_ItemErrorNamesTheRefusedFinding(t *testing.T) {
	refused1, refused2 := itemWeakness("refused-1", "o"), itemWeakness("refused-2", "o")
	info := func(n string) ctis.Finding { return infoMatch("panel-"+n, "Example panel "+n) }
	held := itemWeakness("held", "held")
	stored, known := itemWeakness("new", "o"), itemWeakness("known", "o")
	for name, tc := range map[string]struct {
		sent                             []ctis.Finding
		refused, heldRules               []string
		created, updated, exposures, bad int
	}{
		"held first, info matches between, refused last": {
			sent:    []ctis.Finding{held, info("a"), stored, info("b"), known, refused1},
			refused: []string{"refused-1"}, heldRules: []string{"held"}, created: 1, updated: 1, exposures: 2},
		"two refused": {
			sent:    []ctis.Finding{held, info("a"), refused1, stored, info("b"), known, refused2},
			refused: []string{"refused-1", "refused-2"}, heldRules: []string{"held"}, created: 1, updated: 1, exposures: 2},
		"refused at the place the held one had": {
			sent:    []ctis.Finding{info("a"), held, info("b"), known, refused1},
			refused: []string{"refused-1"}, heldRules: []string{"held"}, updated: 1, exposures: 2},
		"one without an asset before them": {
			sent:    []ctis.Finding{itemWeakness("no-asset", "missing"), held, info("a"), known, refused1},
			refused: []string{"refused-1"}, heldRules: []string{"held"}, updated: 1, exposures: 1, bad: 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := newItemErrorRig(t)
			tenant := r.job.tn.tenant
			before := r.countFindings(r.job.tn, "")
			o := r.segment(1, tc.sent...)

			if got := named(t, o, protov2.CodeFindingNotStored, tc.sent); !slices.Equal(got, tc.refused) {
				t.Errorf("not stored: %v, want %v", got, tc.refused)
			}
			if got := named(t, o, protov2.CodeHeldForReview, tc.sent); !slices.Equal(got, tc.heldRules) {
				t.Errorf("held for review: %v, want %v", got, tc.heldRules)
			}
			if got := r.receiptErrors(tc.sent); !slices.Equal(got, tc.refused) {
				t.Errorf("the receipt names %v, want %v", got, tc.refused)
			}

			// What the database holds, then what the sensor is told.
			created := r.countFindings(r.job.tn, "") - before
			if exposures := r.exposures(r.job.tn); created != tc.created || exposures != tc.exposures {
				t.Errorf("created %d findings and %d exposures, want %d and %d", created, exposures, tc.created, tc.exposures)
			}
			refused := len(tc.refused) + tc.bad
			if sum := tc.created + tc.updated + tc.exposures + len(tc.heldRules) + refused; sum != len(tc.sent) {
				t.Fatalf("the case accounts for %d of %d findings", sum, len(tc.sent))
			}
			if o.AcceptedFindings != tc.created+tc.updated+tc.exposures || o.QuarantinedFindings != len(tc.heldRules) || o.RejectedFindings != refused {
				t.Errorf("accepted %d, held %d, refused %d, want %d, %d, %d", o.AcceptedFindings, o.QuarantinedFindings,
					o.RejectedFindings, tc.created+tc.updated+tc.exposures, len(tc.heldRules), refused)
			}
			if sum := o.AcceptedFindings + o.QuarantinedFindings + o.RejectedFindings; sum != len(tc.sent) {
				t.Errorf("accepted + held + refused = %d, want the %d sent", sum, len(tc.sent))
			}
			if got := r.one(`SELECT findings_failed FROM ingest_receipts WHERE tenant_id = $1`, tenant); got != len(tc.refused) {
				t.Errorf("receipt failed = %d, want %d", got, len(tc.refused))
			}
			// receiptsOf fails when a receipt does not account for every finding.
			if n, received := r.receiptsOf(r.job.tn); n != 1 || received != 1+len(tc.sent) {
				t.Errorf("receipts: %d receiving %d, want 1 receiving %d", n, received, 1+len(tc.sent))
			}
		})
	}
}

// The same segment sent a second time is answered the same, error by error:
// the findings refused the first time are named again, in the same order. It
// stays one receipt that names the same findings and creates nothing.
func TestIngestV2_ItemErrorsAreTheSameTheSecondTime(t *testing.T) {
	r := newItemErrorRig(t)
	sent := []ctis.Finding{itemWeakness("held", "held"), infoMatch("panel-a", "Example panel a"), itemWeakness("refused-1", "o"),
		itemWeakness("new", "o"), infoMatch("panel-b", "Example panel b"), itemWeakness("known", "o"), itemWeakness("refused-2", "o")}
	created := `SELECT findings_created FROM ingest_receipts WHERE tenant_id = $1`

	first := r.segment(1, sent...)
	names, n, exposures, findings := r.receiptErrors(sent), r.one(created, r.job.tn.tenant), r.exposures(r.job.tn), r.countFindings(r.job.tn, "")
	for range 5 { // the store names the refused ones in no order
		if again := r.segment(1, sent...); !reflect.DeepEqual(again, first) {
			t.Fatalf("second answer: %+v\nfirst answer:  %+v", again, first)
		}
	}
	if got := r.receiptErrors(sent); !slices.Equal(got, names) {
		t.Errorf("the receipt names %v, was %v", got, names)
	}
	if got := r.one(created, r.job.tn.tenant); got != n {
		t.Errorf("receipt created = %d, was %d", got, n)
	}
	if e, f := r.exposures(r.job.tn), r.countFindings(r.job.tn, ""); e != exposures || f != findings {
		t.Errorf("%d exposures and %d findings, was %d and %d", e, f, exposures, findings)
	}
	if got, _ := r.receiptsOf(r.job.tn); got != 1 {
		t.Errorf("receipts = %d, want 1", got)
	}
}

// A CI job learns by place which results of its own report carry a decision:
// the fingerprints are kept by the place of the finding in the report sent.
func TestIngest_FingerprintsAreKeptByTheSentPlace(t *testing.T) {
	r := newItemErrorRig(t)
	sent := []ctis.Finding{infoMatch("panel-a", "Example panel a"), itemWeakness("first", "o"),
		infoMatch("panel-b", "Example panel b"), itemWeakness("second", "o")}
	out, err := r.send(r.job, sent...)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for i, fps := range out.FingerprintsByIndex {
		for _, fp := range fps {
			var rule string
			if err := r.db.QueryRowContext(t.Context(), `SELECT rule_id FROM findings WHERE tenant_id = $1 AND fingerprint = $2`,
				r.job.tn.tenant.String(), fp).Scan(&rule); err != nil {
				t.Fatal(err)
			}
			got[rule] = i
		}
	}
	if want := map[string]int{"first": 1, "second": 3}; !maps.Equal(got, want) {
		t.Fatalf("places by rule = %v, want %v", got, want)
	}
}
