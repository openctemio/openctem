//go:build authzmatrix

package authzmatrix

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// The list of unreachable routes only shrinks: a route outside it fails, a line
// whose route is reached fails, and each line names a test that exists. Needs
// no stack.
func TestUnreachableListOnlyShrinks(t *testing.T) {
	list := loadUnreachable(t)
	if len(list) > unreachableCap {
		t.Fatalf("%d unreachable routes listed, at most %d", len(list), unreachableCap)
	}
	for route, l := range list {
		src, err := os.ReadFile(filepath.Join(apiRoot(), l.file))
		if err != nil || !strings.Contains(string(src), "func "+l.test+"(t *testing.T)") {
			t.Errorf("%s: covering test %s not found in %s (%v)", route, l.test, l.file, err)
		}
	}
	got := unreachableProblems([]result{
		{Method: "GET", Path: "/new", Outcome: outUnreachable},
		{Method: "GET", Path: "/listed", Outcome: outUnreachable},
		{Method: "GET", Path: "/back", Outcome: outDeny404},
		{Method: "GET", Path: "/fine", Outcome: outDeny404},
	}, map[string]unreachableLine{"GET /listed": {}, "GET /back": {}})
	want := []string{"GET /back: reached", "GET /new: not reached"}
	if len(got) != len(want) || !strings.HasPrefix(got[0], want[0]) || !strings.HasPrefix(got[1], want[1]) {
		t.Fatalf("problems = %q", got)
	}
}
