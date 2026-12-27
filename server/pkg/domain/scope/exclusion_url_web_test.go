package scope

import (
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/webpath"

	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func urlExclusion(t *testing.T, pattern string) *Exclusion {
	t.Helper()
	// As stored: older entries may have a "*" in the host.
	now := time.Now()
	return ReconstituteExclusion(shared.NewID(), shared.NewID(), ExclusionTypeURL, pattern, "test", StatusActive, nil, "approver", &now, "requester", now, now)
}

func TestURLExclusion_WebDenyPath(t *testing.T) {
	for _, c := range []struct{ pattern, host, want string }{
		{"https://app.example.com/admin/*", "app.example.com", "/admin"},
		{"https://app.example.com/admin", "APP.example.com", "/admin"},
		{"https://app.example.com:8443/Admin/", "app.example.com", "/admin"},
		{"*://*.example.com/a/../admin*", "app.example.com", "/admin"},
		{"https://app.example.com/a/*/private", "app.example.com", "/a"},
		{"https://app.example.com/search?q=*", "app.example.com", "/search"},
		{"https://app.example.com/my%20docs/*", "app.example.com", "/my%20docs"},
		{"https://app.example.com/a%2fb/*", "app.example.com", "/a/b"},
		{"https://app.example.com/what%3fnow/*", "app.example.com", "/what"},
		{"https://[2001:db8::1]/x/*", "2001:0db8::1", "/x"},
		{"https://*/admin/*", "app.example.com", "/admin"},
		{"https://app.example.com/admin/*", "api.example.com", ""},
		{"https://app.example.com/*", "app.example.com", ""},
		{"https://app.example.com/*.pdf", "app.example.com", ""},
		{"https://app.example.com/x#top", "app.example.com", ""},
		{"ftp://app.example.com/x", "app.example.com", ""},
	} {
		got, ok := urlExclusion(t, c.pattern).WebDenyPath(c.host)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s on %s: %q %v, want %q", c.pattern, c.host, got, ok, c.want)
		}
	}
}

// Everything a pattern excludes under its host is refused by the deny path a
// sensor compares requests with.
func TestURLExclusion_DenyPathHoldsWhatThePatternExcludes(t *testing.T) {
	for pattern, paths := range map[string][]string{
		"https://app.example.com/admin/*":      {"/admin", "/admin/", "/admin/x", "/ADMIN/x/y", "/%61dmin/x"},
		"https://app.example.com/admin*":       {"/admin", "/administrator", "/admin.php"},
		"https://app.example.com/a/*/private":  {"/a/b/private", "/a/b/c/private"},
		"https://app.example.com/my%20docs/*":  {"/my%20docs/a", "/My%20Docs"},
		"https://app.example.com/search?q=a*":  {"/search"},
		"https://app.example.com/report":       {"/report", "/report/"},
		"https://app.example.com/a/../admin/*": {"/admin/x"},
	} {
		deny, ok := urlExclusion(t, pattern).WebDenyPath("app.example.com")
		if !ok {
			t.Errorf("%s has no deny path", pattern)
			continue
		}
		for _, p := range paths {
			clean, err := webpath.CleanPath(p)
			if err != nil {
				t.Fatal(err)
			}
			if _, denied := webpath.Denied(clean, JobDenyPaths(deny)); !denied {
				t.Errorf("%s: %s is not refused by %q", pattern, p, deny)
			}
		}
	}
}

// A path that cannot be read is excluded, and the reason says so.
func TestURLExclusion_UnreadablePath(t *testing.T) {
	e := urlExclusion(t, "https://app.example.com/admin")
	for value, want := range map[string]bool{
		"https://app.example.com/x/%zz": true, "https://app.example.com/admin/x": false, "https://app.example.com/login": false,
		"https://api.example.com/%zz": false,
	} {
		ref := e.RefFor(value)
		if ref.PathUnreadable != want || ref.Pattern != "https://app.example.com/admin" {
			t.Errorf("%s: %+v, want path_unreadable %v", value, ref, want)
		}
		r := NewRefusal(value, RefusalExcluded, &ref, 7)
		if strings.Contains(r.Message, "cannot be read") != want || (len(r.Fixes) == 0) != want {
			t.Errorf("%s: %q, fixes %v", value, r.Message, r.Fixes)
		}
	}
	if ref := urlExclusion(t, "https://app.example.com/%zz").RefFor("https://app.example.com/%zz"); ref.PathUnreadable {
		t.Error("the entry names this very URL")
	}
}

func TestURLExclusion_NamesNoPath(t *testing.T) {
	for pattern, want := range map[string]bool{
		"https://app.example.com/*.pdf": true, "https://app.example.com/*/private": true, "https://app.example.com/?q=*": true,
		"https://app.example.com/*": false, "https://app.example.com": false, "https://app.example.com*": false,
		"https://app.example.com/files/*.pdf": false, "https://api.example.com/*.pdf": false,
	} {
		if got := urlExclusion(t, pattern).NamesNoPath(WebSite{"https", "app.example.com", "443"}); got != want {
			t.Errorf("%s: %v, want %v", pattern, got, want)
		}
	}
}

func TestURLExclusion_CoversSite(t *testing.T) {
	for _, c := range []struct {
		pattern, target string
		want            []string // the covered sites
	}{
		{"https://app.example.com/*", "app.example.com", []string{"https://app.example.com"}},
		{"https://app.example.com", "app.example.com", []string{"https://app.example.com"}},
		{"https://app.example.com/", "https://app.example.com/login", []string{"https://app.example.com"}},
		{"http://app.example.com/*", "app.example.com", []string{"http://app.example.com"}},
		{"*://app.example.com/*", "app.example.com", []string{"http://app.example.com", "https://app.example.com"}},
		{"*://*.example.com/*", "app.example.com:443", []string{"https://app.example.com"}},
		{"https://app.example.com:443/*", "app.example.com:443", []string{"https://app.example.com"}},
		{"https://app.example.com:8443/*", "app.example.com:8443", []string{"https://app.example.com:8443"}},
		{"https://app.example.com:8443/*", "app.example.com", nil},
		{"https://app.example.com/*", "app.example.com:8443", nil},
		{"https://app.example.com/*", "http://app.example.com", nil},
		{"https://app.example.com/*.pdf", "app.example.com", []string{"https://app.example.com"}},
		{"https://app.example.com*", "app.example.com", []string{"https://app.example.com"}},
		{"https://192.0.2.7/*", "192.0.2.7", []string{"https://192.0.2.7"}},
		{"https://[2001:db8::1]/*", "2001:0db8::1", []string{"https://[2001:0db8::1]"}},
		{"https://app.example.com/admin/*", "app.example.com", nil},
		{"https://app.example.com/admin", "app.example.com", nil},
		{"https://app.example.com/x?id=7", "app.example.com", nil},
		{"https://192.0.2.7/*", "192.0.2.0/24", nil},
		{"https://app.example.com/*", "*.example.com", nil},
	} {
		e := urlExclusion(t, c.pattern)
		var got []string
		for _, s := range WebSites(c.target) {
			if e.CoversSite(s) {
				got = append(got, s.String())
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("%s, target %s: covers %q, want %q", c.pattern, c.target, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s, target %s: covers %q, want %q", c.pattern, c.target, got, c.want)
			}
		}
	}
}

// What an exclusion means to a tool that asks only a few known paths. A pattern
// that cannot be read counts as covering them.
func TestURLExclusion_MayCoverPath(t *testing.T) {
	for pattern, want := range map[string]bool{
		"https://app.example.com/*": true, "https://app.example.com": true, "https://app.example.com/*.ico": true,
		"https://app.example.com/?q=*": true, "https://app.example.com/%zz": true, "https://app.example.com/*%zz": true,
		"https://user@app.example.com/*.pdf": true,
		"https://app.example.com/*.pdf":      false, "https://app.example.com/*/private": false,
	} {
		if got := urlExclusion(t, pattern).MayCoverPath("/", "/favicon.ico"); got != want {
			t.Errorf("%s: %v, want %v", pattern, got, want)
		}
	}
	if !urlExclusion(t, "https://app.example.com/*.pdf").MayCoverPath("/files/A.pdf") {
		t.Error("a path the pattern names is not covered")
	}
}

// A range has no web site of its own; an exclusion can name one of its addresses.
func TestURLExclusion_WebHostIn(t *testing.T) {
	in, _ := ipset.Parse("203.0.113.0/28")
	for pattern, want := range map[string]bool{
		"https://203.0.113.7": true, "https://203.0.113.7:8443/admin": true, "https://203.0.113.*/x": true, "*://*/admin": true,
		"https://203.0.113.16/admin": false, "https://app.example.com/admin": false, "https://*.example.com": false,
	} {
		if got := urlExclusion(t, pattern).WebHostIn(in); got != want {
			t.Errorf("%s: %v, want %v", pattern, got, want)
		}
	}
	for _, target := range []string{"203.0.113.7/32", "203.0.113.7-203.0.113.7"} {
		if s := WebSites(target); len(s) != 2 || s[0].Host != "203.0.113.7" {
			t.Errorf("%s: sites %v, want those of its one address", target, s)
		}
	}
}
