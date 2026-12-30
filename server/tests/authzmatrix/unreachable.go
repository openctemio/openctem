//go:build authzmatrix

package authzmatrix

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// unreachableCap is the number of lines testdata/unreachable.tsv may hold.
// It only goes down: a new route the matrix cannot reach needs a fixture.
const unreachableCap = 1

type unreachableLine struct{ why, file, test string }

// loadUnreachable reads the routes allowed to stay unreachable, by
// "METHOD path-template".
func loadUnreachable(t testing.TB) map[string]unreachableLine {
	t.Helper()
	f, err := os.Open(filepath.Join(apiRoot(), "tests", "authzmatrix", "testdata", "unreachable.tsv"))
	if err != nil {
		t.Fatalf("unreachable list: %v", err)
	}
	defer f.Close()
	out := map[string]unreachableLine{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c := strings.Split(line, "\t")
		if len(c) != 4 || strings.TrimSpace(c[1]) == "" {
			t.Fatalf("unreachable list line %d: want 4 tab-separated columns with a reason: %q", n, line)
		}
		out[c[0]] = unreachableLine{why: c[1], file: c[2], test: c[3]}
	}
	return out
}

// unreachableProblems compares a pass with the list: an unreachable route that
// is not listed, and a listed route the pass did reach.
func unreachableProblems(results []result, list map[string]unreachableLine) []string {
	missed := map[string]bool{} // route seen in this pass -> not reached
	for _, r := range results {
		route := r.Method + " " + r.Path
		missed[route] = missed[route] || r.Outcome == outUnreachable
	}
	var out []string
	for route, m := range missed {
		_, listed := list[route]
		switch {
		case m && !listed:
			out = append(out, route+": not reached by any principal and not in testdata/unreachable.tsv; give it a fixture")
		case !m && listed:
			out = append(out, route+": reached; remove its line from testdata/unreachable.tsv and lower unreachableCap")
		}
	}
	sort.Strings(out)
	return out
}
