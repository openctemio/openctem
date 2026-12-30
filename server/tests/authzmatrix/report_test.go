//go:build authzmatrix

package authzmatrix

import (
	"reflect"
	"testing"
)

// A cell the suite could not judge is named, not only counted: a pass with
// hundreds of them does not say which routes were never checked. Needs no
// stack.
func TestSummaryNamesRoutesNotJudged(t *testing.T) {
	results := []result{
		{Method: "POST", Path: "/b", Principal: "p1", Outcome: outInconclusive, Status: 429, Code: "RATE_LIMITED"},
		{Method: "POST", Path: "/b", Principal: "p2", Outcome: outInconclusive, Status: 429, Code: "RATE_LIMITED"},
		{Method: "GET", Path: "/a", Principal: "p1", Outcome: outInconclusive, Detail: "context deadline exceeded"},
		{Method: "GET", Path: "/c", Principal: "p1", Outcome: outUnreachable, Status: 404},
		{Method: "GET", Path: "/d", Principal: "p1", Outcome: outOK, Status: 200},
	}
	want := []notJudged{
		{Outcome: outInconclusive, Route: "GET /a", Cells: 1, First: "context deadline exceeded"},
		{Outcome: outInconclusive, Route: "POST /b", Cells: 2, First: "429 RATE_LIMITED"},
		{Outcome: outUnreachable, Route: "GET /c", Cells: 1, First: "404"},
	}
	if got := summarize(results).NotJudged; !reflect.DeepEqual(got, want) {
		t.Fatalf("not judged = %+v, want %+v", got, want)
	}
}
