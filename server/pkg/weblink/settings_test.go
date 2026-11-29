package weblink

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// legacySourceRe reads the redirect sources of the web's legacy routes.
var legacySourceRe = regexp.MustCompile(`source:\s*'([^']+)'`)

// settingsLiteralRe finds a web settings link in Go source: a string literal
// that starts with /settings/.
var settingsLiteralRe = regexp.MustCompile(`"(/settings/[^"\s]*)"`)

// legacySources returns the source paths of web/src/config/legacy-routes.ts.
// A source with a parameter (":path*", ":id(...)") matches by its prefix.
func legacySources(t *testing.T) (exact map[string]bool, prefixes []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", "config", "legacy-routes.ts"))
	if err != nil {
		t.Fatalf("read the web's legacy routes: %v", err)
	}
	exact = map[string]bool{}
	for _, m := range legacySourceRe.FindAllStringSubmatch(string(raw), -1) {
		src := m[1]
		if i := strings.Index(src, "/:"); i >= 0 {
			prefixes = append(prefixes, src[:i+1])
			continue
		}
		exact[src] = true
	}
	if len(exact) == 0 {
		t.Fatal("no legacy route source found: the file moved or its format changed")
	}
	return exact, prefixes
}

func isLegacy(link string, exact map[string]bool, prefixes []string) bool {
	path := link
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSuffix(path, "/")
	if exact[path] {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(path+"/", p) {
			return true
		}
	}
	return false
}

// Every web settings link the server emits is a current route: a link to an
// old page only works through the web's redirect, and lands on the page's
// first tab instead of the section it meant. The API's own route
// registrations (/api/v1/tenants/{tenant}/settings/...) are not web links.
func TestServerLinksAreCurrentRoutes(t *testing.T) {
	exact, prefixes := legacySources(t)
	if !isLegacy("/settings/authentication#two-factor", exact, prefixes) {
		t.Fatal("detector self-check: /settings/authentication is a legacy source")
	}
	for _, link := range []string{SignIn, SignInTwoFactor, SignInEmailVerify, SignInIPAllowlist, SignInSingleSignOn, SignInVerifiedDomains, SignInSSOApprovals, FindingApprovals} {
		if isLegacy(link, exact, prefixes) {
			t.Errorf("weblink constant %q is a legacy route", link)
		}
	}

	root := filepath.Join("..", "..")
	skip := filepath.Join(root, "internal", "infra", "http", "routes")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == skip || d.Name() == "testdata" || d.Name() == "migrations" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range settingsLiteralRe.FindAllStringSubmatch(string(src), -1) {
			if isLegacy(m[1], exact, prefixes) {
				t.Errorf("%s: %q is a legacy web route; link the current page (pkg/weblink)", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
