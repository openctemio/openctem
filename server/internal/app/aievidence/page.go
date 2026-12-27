package aievidence

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var (
	namedPathRE = regexp.MustCompile("(?:^|[\\s\"'(`])(/[A-Za-z0-9._~%{}:*-]+(?:/[A-Za-z0-9._~%{}:*-]*)*)")
	// systemPath is a file of a machine, not a page.
	systemPath = map[string]bool{"etc": true, "proc": true, "sys": true, "dev": true, "var": true, "usr": true, "opt": true,
		"home": true, "root": true, "tmp": true, "bin": true, "sbin": true, "lib": true, "mnt": true, "run": true, "windows": true}
)

// otherPage reports that the recorded request asks for another page than the
// finding is about. The address of the finding counts; without one, the paths
// its title names. Nothing named: false.
func otherPage(f *vulnerability.Finding, requested string) bool {
	asked, err := url.Parse(strings.TrimSpace(requested))
	if err != nil {
		return true
	}
	if u, err := url.Parse(f.FilePath()); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return !samePage(u.Path, asked.Path)
	}
	named := false
	for _, m := range namedPathRE.FindAllStringSubmatch(f.Title(), -1) {
		p := strings.TrimRight(m[1], ".:")
		if systemPath[strings.ToLower(pathParts(p)[0])] {
			continue
		}
		if samePage(p, asked.Path) {
			return false
		}
		named = true
	}
	return named
}

func pathParts(p string) []string { return strings.Split(strings.Trim(p, "/"), "/") }

// samePage compares without case and the last slash. "{id}", ":id" and "*"
// stand for any part, and the application may lie in a folder.
func samePage(named, asked string) bool {
	a, b := pathParts(named), pathParts(asked)
	if len(a) > len(b) || a[0] == "" && b[0] != "" {
		return false
	}
	b = b[len(b)-len(a):]
	for i := range a {
		if !strings.ContainsAny(a[i], "{:*") && !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}
