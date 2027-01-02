//go:build measure

package server

import (
	"slices"
	"testing"
	"time"
)

// TestMeasureReportFixOf200 times one report_fix of 200 findings. Run it on
// this tree and on one without the record (report_fix out of
// mcpRecordedChanges) and compare the medians:
//
//	go test -tags measure -run TestMeasureReportFixOf200 -v ./internal/server/
func TestMeasureReportFixOf200(t *testing.T) {
	r := newMCPRequestRig(t)
	var took []time.Duration
	for range 15 {
		p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
		ids := make([]string, 200)
		for i := range ids {
			ids[i] = r.inProgress(r.assetIn, p.id.String())
		}
		start := time.Now()
		r.act(p, "report_fix", map[string]any{"finding_ids": ids, "note": "patched"})
		took = append(took, time.Since(start))
		if r.statusOf(ids[199]) != "fix_applied" {
			t.Fatalf("not fixed: %s", r.statusOf(ids[199]))
		}
		t.Logf("records: %s", r.aiChanges(p))
	}
	slices.Sort(took)
	t.Logf("median of %d: %s (fastest %s)", len(took), took[len(took)/2], took[0])
}

// TestMeasureUpdateFindings200 times 200 calls of update_findings, which takes
// one finding a call. Compare as above (update_findings out of the list).
func TestMeasureUpdateFindings200(t *testing.T) {
	r := newMCPRequestRig(t)
	var took []time.Duration
	var total time.Duration
	var p mcpPerson
	for i := range 200 {
		if i%50 == 0 { // under the limit of changes of one connection
			p = r.person(r.tenantA, r.slugA, "member", writeScopes...)
		}
		id := r.newFinding(p)
		start := time.Now()
		r.act(p, "update_findings", map[string]any{"finding_ids": []string{id}, "status": "confirmed"})
		d := time.Since(start)
		took, total = append(took, d), total+d
		if r.statusOf(id) != "confirmed" {
			t.Fatalf("call %d not confirmed: %s", i, r.statusOf(id))
		}
	}
	t.Logf("records of the last connection: %s", r.aiChanges(p))
	slices.Sort(took)
	t.Logf("median of %d calls: %s, total %s", len(took), took[len(took)/2], total)
}

// TestMeasureUndoOf200 times one undo_change of 200 changes, the most one call
// takes.
func TestMeasureUndoOf200(t *testing.T) {
	r := newMCPRequestRig(t)
	var took []time.Duration
	for range 5 {
		p := r.person(r.tenantA, r.slugA, "member", writeScopes...)
		ids := make([]string, 200)
		for i := range ids {
			ids[i] = r.inProgress(r.assetIn, p.id.String())
		}
		r.act(p, "report_fix", map[string]any{"finding_ids": ids, "note": "patched"})
		changes := make([]string, len(ids))
		for i, id := range ids {
			changes[i] = r.recordOf(id).id
		}
		start := time.Now()
		out := r.act(p, "undo_change", map[string]any{"change_ids": changes})
		took = append(took, time.Since(start))
		if r.statusOf(ids[199]) != "in_progress" {
			t.Fatalf("not undone: %.600s", out)
		}
	}
	slices.Sort(took)
	t.Logf("median of %d: %s (fastest %s)", len(took), took[len(took)/2], took[0])
}
