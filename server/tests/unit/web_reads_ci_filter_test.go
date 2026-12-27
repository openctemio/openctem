package unit

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Several tests in this module read files of the web console (page routes,
// permission constants, translation catalogs, fixtures). A pull request that
// changes only web files skips the Go jobs of API CI, so such a test can break
// develop unseen. API CI therefore runs ./tests/unit when a web file under one
// of the prefixes in .github/api-reads-web.txt changes.
//
// This test finds every web path the Go tests read, written as a string literal
// ("../web/src/..." or filepath.Join("..", "web", "src", ...)), and fails when
// one lies outside those prefixes: add the prefix to the file.

const webReadsFilter = ".github/api-reads-web.txt"

var (
	// "../../web/src/lib/x.json", "../web/src/", ... (a path in one literal)
	webReadLiteralRE = regexp.MustCompile(`"(?:\.\./)+web(/[^"]*)?"`)
	// filepath.Join(.., "..", "web", "src", "lib", ...) (a path in segments)
	webReadJoinRE = regexp.MustCompile(`"\.\."\s*,\s*"web"((?:\s*,\s*"[^"]*")*)`)
	segmentRE     = regexp.MustCompile(`"([^"]*)"`)
)

// webReadsOf returns the web paths (relative to the repository root, "web/...")
// that the Go source text reads.
func webReadsOf(src string) []string {
	var out []string
	for _, m := range webReadLiteralRE.FindAllStringSubmatch(src, -1) {
		out = append(out, "web"+m[1])
	}
	for _, m := range webReadJoinRE.FindAllStringSubmatch(src, -1) {
		p := "web"
		for _, s := range segmentRE.FindAllStringSubmatch(m[1], -1) {
			p += "/" + s[1]
		}
		out = append(out, p)
	}
	return out
}

func webReadsFilterPrefixes(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "..", filepath.FromSlash(webReadsFilter)))
	if err != nil {
		t.Fatalf("the list of web paths API CI runs the unit tests for: %v", err)
	}
	var prefixes []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefixes = append(prefixes, line)
	}
	return prefixes
}

func TestWebReadsOf_FindsBothForms(t *testing.T) {
	got := webReadsOf(`a := "../../../web/src/lib/i18n/x.json"
	b := filepath.Join("..", "..", "web", "src", "config", "y.ts")
	c := filepath.Join(root, "..", "web")`)
	want := []string{"web/src/lib/i18n/x.json", "web/src/config/y.ts", "web"}
	if len(got) != len(want) {
		t.Fatalf("found %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("found %v, want %v", got, want)
		}
	}
}

func TestWebReadsAreCoveredByTheCIFilter(t *testing.T) {
	prefixes := webReadsFilterPrefixes(t)
	covered := func(p string) bool {
		for _, pre := range prefixes {
			if strings.HasPrefix(p+"/", pre) || strings.HasPrefix(p, pre) {
				return true
			}
		}
		return false
	}

	// Reads the literals cannot show: the page route walk of the saved-view
	// test builds its directories from a bare "web" root.
	reads := map[string]string{
		"web/src/app":         "tests/unit/saved_view_pages_coverage_test.go",
		"web/console/src/app": "tests/unit/saved_view_pages_coverage_test.go",
	}
	self := "web_reads_ci_filter_test.go"
	root := repoRoot(t)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") || d.Name() == self {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, p := range webReadsOf(string(raw)) {
			if p != "web" {
				reads[p] = filepath.ToSlash(rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(reads) < 8 {
		t.Fatalf("found %d web reads; the scan lost the tests", len(reads))
	}
	for p, file := range reads {
		if !covered(p) {
			t.Errorf("%s reads %s, which API CI does not watch: add a prefix for it to %s", file, p, webReadsFilter)
		}
	}
}
