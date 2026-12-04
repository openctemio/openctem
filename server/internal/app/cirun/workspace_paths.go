package cirun

import (
	"strings"

	"github.com/openctemio/ctis/v2"
)

// A CI job scans its checkout, and many tools write the file paths of their
// results as the job saw them: absolute, under the runner's build directory
// ("/builds/group/project/src/a.py", "/home/runner/work/api/api/src/a.py",
// "D:\a\api\api\src\a.py", "file:///builds/group/project/src/a.py"). The
// finding key is built from the path, so the same result would be a new
// finding whenever the build directory changes (a GitLab shell or docker
// runner puts the concurrency slot in it: ".../builds/<runner>/0/..." then
// ".../1/..."), and never the finding a scan of the same repository from
// any other source keyed on "src/a.py". Before ingest, every path of a run's
// report is made relative to the repository when it can be: a relative
// path is cleaned ("./src/a.py", "src\a.py" become "src/a.py"); an absolute
// path is cut after the checkout directory, found by the repository's own
// path (GitLab: ".../<group>/<project>/", GitHub Actions:
// ".../<repo>/<repo>/"). An absolute path that names neither is kept as it
// is: nothing else tells where the checkout ends.

// relativizeWorkspacePaths rewrites the file paths of a run's report to be
// repository-relative where it can (see above) and returns how many it
// changed. repository is the run's canonical repository ("host/group/x").
func relativizeWorkspacePaths(report *ctis.Report, repository string) int {
	if report == nil {
		return 0
	}
	markers := checkoutMarkers(repository)
	n := 0
	fix := func(p *string) {
		if *p == "" {
			return
		}
		if r := workspaceRelative(*p, markers); r != *p {
			*p, n = r, n+1
		}
	}
	fixLoc := func(l *ctis.FindingLocation) {
		if l != nil {
			fix(&l.Path)
		}
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		fixLoc(f.Location)
		for _, l := range f.RelatedLocations {
			fixLoc(l)
		}
		if f.DataFlow != nil {
			for _, steps := range [][]ctis.DataFlowLocation{f.DataFlow.Sources, f.DataFlow.Intermediates, f.DataFlow.Sinks, f.DataFlow.Sanitizers} {
				for j := range steps {
					fix(&steps[j].Path)
				}
			}
		}
		for _, st := range f.Stacks {
			if st == nil {
				continue
			}
			for _, fr := range st.Frames {
				if fr != nil {
					fixLoc(fr.Location)
				}
			}
		}
	}
	for i := range report.Dependencies {
		for j := range report.Dependencies[i].Locations {
			fix(&report.Dependencies[i].Locations[j].Path)
		}
	}
	return n
}

// checkoutMarkers are the directory sequences that end a CI checkout of
// repository: "/<path>/" (GitLab's "<builds dir>/<group>/<project>") and
// "/<name>/<name>/" (GitHub Actions' "<work dir>/<repo>/<repo>").
func checkoutMarkers(repository string) []string {
	repository = strings.Trim(strings.TrimSpace(repository), "/")
	i := strings.Index(repository, "/")
	if i < 0 {
		return nil
	}
	repoPath := strings.Trim(repository[i+1:], "/")
	if repoPath == "" {
		return nil
	}
	out := []string{"/" + repoPath + "/"}
	name := repoPath[strings.LastIndex(repoPath, "/")+1:]
	if twice := "/" + name + "/" + name + "/"; twice != out[0] {
		out = append(out, twice)
	}
	return out
}

// workspaceRelative returns p relative to the checkout when it can, else p.
func workspaceRelative(p string, markers []string) string {
	c, abs := ctis.FlowPath(p)
	switch {
	case c == "":
		// Not a file path (another URI scheme, "..", control characters).
		return p
	case !abs:
		return c
	}
	for _, m := range markers {
		if i := strings.Index(c, m); i >= 0 {
			if rest := c[i+len(m):]; rest != "" {
				return rest
			}
		}
	}
	// A Windows checkout's directories may differ in case from the
	// repository's name. The match folds ASCII letters only, byte for byte,
	// so every index is an index of c itself: Unicode case mapping can change
	// a string's byte length (U+023A is two bytes, its lower case three), and
	// an index found in strings.ToLower(c) would cut c in the wrong place or
	// past its end.
	for _, m := range markers {
		if i := indexFoldASCII(c, m); i >= 0 {
			if rest := c[i+len(m):]; rest != "" {
				return rest
			}
		}
	}
	return p
}

// indexFoldASCII is strings.Index with ASCII letters compared without
// case; every other byte must be equal. The result is an index of s (or -1).
func indexFoldASCII(s, sub string) int {
	n := len(sub)
	if n == 0 {
		return 0
	}
	for i := 0; i+n <= len(s); i++ {
		if equalFoldASCII(s[i:i+n], sub) {
			return i
		}
	}
	return -1
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
