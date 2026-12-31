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
