package ingest

import (
	"slices"
	"testing"
)

// The findings that could not be stored come in no order and are counted in
// the report that is left. They are named by the report as it was sent, in
// its order, whatever left it before: here 0 was held, then 1 and 3 became
// exposures.
func TestFailedAsSent(t *testing.T) {
	out := &Output{}
	out.findingsLeft(7, map[int]bool{0: true})
	out.findingsLeft(6, map[int]bool{0: true, 2: true})
	out.findingsLeft(4, nil)
	out.FailedFindings = []FailedFinding{{Index: 3}, {Index: 0}, {Index: 2}}
	out.failedAsSent()

	var got []int
	for _, f := range out.FailedFindings {
		got = append(got, f.Index)
	}
	if want := []int{2, 5, 6}; !slices.Equal(got, want) {
		t.Fatalf("places = %v, want %v", got, want)
	}
}

// A report nothing left keeps its places.
func TestFailedAsSent_NothingLeft(t *testing.T) {
	out := &Output{FailedFindings: []FailedFinding{{Index: 1}, {Index: 0}}}
	out.failedAsSent()
	if a, b := out.FailedFindings[0].Index, out.FailedFindings[1].Index; a != 0 || b != 1 {
		t.Fatalf("places = %d, %d, want 0, 1", a, b)
	}
}
