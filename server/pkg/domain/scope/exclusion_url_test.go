package scope

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestURLExclusion_SamePlaceInAnySpelling(t *testing.T) {
	for _, c := range []struct {
		pattern      string
		covers, free []string
	}{
		{"https://app.example.com/admin/*",
			[]string{
				"https://app.example.com/admin/x", "https://app.example.com/admin", "https://app.example.com/admin/", "HTTPS://APP.Example.com/Admin/x",
				"https://app.example.com:443/admin/x", "https://app.example.com:0443/admin/x", "https://app.example.com./admin/x",
				"https://user@app.example.com/admin/x", "https://user:p@ss@app.example.com/admin/x", "https://app.example.com/admin/x?a=1#b", "https://app.example.com/admin?a=1",
				"https://app.example.com/a/../admin/x", "https://app.example.com//admin/x", "https://app.example.com/./admin/x", "https://app.example.com/%61dmin/x",
				"https://app.example.com/admin;v=1/x", "https://app.example.com/admin/x;v=1", "https://app.example.com/admin;v=1", "https://app.example.com/admin;", "https://app.example.com/admin%3Bv=1/x",
				"https://app.example.com/;v=1/admin/x", "https://app.example.com/a/..;/admin/x", "https://app.example.com/a/..;v=1/admin/x", "https://app.example.com/.;/admin/x", "https://app.example.com/a;v=1%2f..%2fadmin/x",
				"https://app.example.com/a%2f..%2fadmin/x", `https://app.example.com\admin\x`, "https://app.example.com/admin/%zz", "https://app.example.com/%zz",
			},
			[]string{
				"http://app.example.com/admin/x", "https://app.example.com:8443/admin/x", "https://app.example.com/administrator", "https://app.example.com/", "https://app.example.com",
				"https://app.example.com/administrator;v=1/x", "https://app.example.com/x;/admin", "https://app.example.com/x;admin", "https://app.example.com/x?p=;/admin",
				"https://app.example.com/x/admin/y", "https://app.example.com.evil.test/admin/x", "https://notapp.example.com/admin/x", "https://app.example.com@evil.test/admin/x",
				"https://evil.test/?u=https://app.example.com/admin/x", "https://evil.test/%zz", "app.example.com", "app.example.com:443", "ftp://app.example.com/admin/x", "",
			}},
		{"https://app.example.com/admin",
			[]string{"https://app.example.com/admin", "https://app.example.com/admin/", "https://app.example.com:443/admin?x=1", "https://app.example.com/admin/x", "https://app.example.com/Admin/x/y?z=1"},
			[]string{"https://app.example.com/admins", "https://app.example.com/administrator", "https://app.example.com/administrator/x", "https://app.example.com/x/admin", "http://app.example.com/admin/x"}},
		{"https://app.example.com/admin/", []string{"https://app.example.com/admin", "https://app.example.com/admin/x"}, []string{"https://app.example.com/administrator"}},
		{"https://app.example.com/files/report.pdf", []string{"https://app.example.com/files/report.pdf?v=2", "https://app.example.com/files/report.pdf/x"},
			[]string{"https://app.example.com/files/report.pdf2", "https://app.example.com/files", "https://app.example.com/files/other.pdf"}},
		{"*://app.example.com/*",
			[]string{"https://app.example.com/", "https://app.example.com", "http://app.example.com/x", "http://app.example.com:80/x", "https://app.example.com:443"},
			[]string{"http://app.example.com:443/x", "https://app.example.com:8443/", "https://api.example.com/"}},
		{"*://app.example.com:8443/*", []string{"https://app.example.com:8443/x", "http://app.example.com:8443/"}, []string{"https://app.example.com/x"}},
		{"https://app.example.com", []string{"https://app.example.com/", "https://app.example.com:443", "https://app.example.com/?q=1", "https://app.example.com/x/y"},
			[]string{"http://app.example.com/x", "https://app.example.com:8443/x", "https://api.example.com/", "https://app.example.com.evil.test/x"}},
		{"https://app.example.com/", []string{"https://app.example.com", "https://app.example.com/x/y"}, []string{"http://app.example.com/", "https://app.example.com:8443/"}},
		{"https://app.example.com:8443", []string{"https://app.example.com:8443/x"}, []string{"https://app.example.com/x"}},
		{"https://app.example.com/a*z", []string{"https://app.example.com/abcz", "https://app.example.com/a/b/z", "https://app.example.com:443/a/z/", "https://app.example.com/a/z/more"}, []string{"https://app.example.com/ab"}},
		{"https://app.example.com/*/private/*", []string{"https://app.example.com/v1/private/x", "https://app.example.com/v1/private"}, []string{"https://app.example.com/v1/public"}},
		{"https://app.example.com/x?id=7", []string{"https://app.example.com/x?id=7", "https://app.example.com:443/x?ID=7"}, []string{"https://app.example.com/x", "https://app.example.com/x?id=8", "https://app.example.com/x/y?id=7", "https://app.example.com/x/y"}},
		{"https://bücher.example/*", []string{"https://xn--bcher-kva.example/x", "https://BÜCHER.example/x"}, []string{"https://bucher.example/x"}},
		{"https://xn--bcher-kva.example/*", []string{"https://bücher.example/x"}, nil},
		{"https://[2001:db8::1]/*", []string{"https://[2001:DB8:0::1]:443/x"}, []string{"https://[2001:db8::2]/x"}},
		{"https://203.0.113.7/*", []string{"https://203.0.113.7:443/", "https://[::ffff:203.0.113.7]/x"}, []string{"https://203.0.113.70/"}},
		{"https://app.example.com/a;v=1", []string{"https://app.example.com/a;v=1", "https://app.example.com:443/a;v=1/x"}, []string{"https://app.example.com/a", "https://app.example.com/a;v=2"}},
		{"https://app.example.com/%zz", []string{"https://app.example.com/%zz"}, []string{"https://app.example.com/x"}},
	} {
		for want, values := range map[bool][]string{true: c.covers, false: c.free} {
			for _, v := range values {
				if got := MatchesExclusionPattern(ExclusionTypeURL, c.pattern, v); got != want {
					t.Errorf("%s, %s: excluded %v, want %v", c.pattern, v, got, want)
				}
			}
		}
	}
}

// Whatever the text comparison excludes stays excluded. The other pairs that
// are excluded are listed by what the value writes differently (go test -v).
//
// The pairs are a full cross product, nothing is random or left out: every
// scheme, host and path below as a pattern (3 x 9 x 19 = 513), each compared
// with every scheme, host and path of a value (5 x 12 x 20 = 1,200), which is
// 615,600 pairs. The lists hold the spellings a pattern or a URL can have, and
// near misses ("notapp.example.com", "/administrator"). An entry for "/admin"
// never matches "/administrator", and one with a query never matches a path
// under its own.
func TestURLExclusion_NothingStopsBeingExcluded(t *testing.T) {
	shapes := map[string]int{}
	pairs, before, after := 0, 0, 0
	for _, scheme := range []string{"https://", "http://", "*://"} {
		for _, host := range []string{"app.example.com", "APP.example.com", "app.example.com:443", "app.example.com:8443", "app.example.com.", "*.example.com", "app*.example.com", "[2001:db8::1]", "bücher.example"} {
			for _, path := range []string{"", "/", "/*", "/admin", "/admin/", "/admin/*", "/Admin*", "/a*n/x", "/*/x", "/*x", "/a*b*c", "/a/../admin", "/report.pdf", "/x?id=*", "/x#top", "/a%20b", "/%zz", "*", "*/admin"} {
				pattern := scheme + host + path
				for _, vs := range []string{"https://", "http://", "HTTPS://", "ftp://", ""} {
					for _, vh := range []string{"app.example.com", "App.example.com", "app.example.com:443", "app.example.com:80", "app.example.com:8443", "app.example.com.", "user:pw@app.example.com", "x.example.com", "notapp.example.com", "app.example.com.evil.test", "[2001:DB8::1]", "xn--bcher-kva.example"} {
						for _, vp := range []string{"", "/", "/admin", "/admin/", "/ADMIN/x", "/admin/x/y", "/administrator", "/report.pdf/x", "/a/../admin/x", "//admin", "/%61dmin", "/x", "/x?id=7", "/x/y?id=7", "/x#top", "/a b", "/a%20b", "/%zz", "/v1/x", "/abc"} {
							value := vs + vh + vp
							pairs++
							o, n := matchWildcard(pattern, value), MatchesExclusionPattern(ExclusionTypeURL, pattern, value)
							if o {
								before++
							}
							if n {
								after++
							}
							if o && !n {
								t.Errorf("%s no longer excludes %s", pattern, value)
							}
							if n && slices.Contains([]string{"/admin", "/admin/", "/admin/*", "/a/../admin"}, path) && vp == "/administrator" {
								t.Errorf("%s excludes %s", pattern, value)
							}
							if n && strings.Contains(path, "?") && vp == "/x/y?id=7" {
								t.Errorf("%s excludes %s", pattern, value)
							}
							if n && !o {
								shapes[urlShape(pattern, vh, vp)]++
							}
						}
					}
				}
			}
		}
	}
	names := make([]string, 0, len(shapes))
	for s, n := range shapes {
		names = append(names, fmt.Sprintf("%6d %s", n, s))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	t.Logf("%d pairs, excluded %d before and %d now; newly excluded by shape:\n%s", pairs, before, after, strings.Join(names, "\n"))
}

func urlShape(pattern, host, path string) string {
	var s []string
	add := func(on bool, name string) {
		if on {
			s = append(s, name)
		}
	}
	add(strings.HasPrefix(pattern, "*://"), "any scheme")
	add(strings.HasPrefix(pattern[strings.Index(pattern, "://")+3:], "*."), "names under a host")
	add(strings.Count(strings.TrimSuffix(strings.TrimPrefix(pattern, "*://"), "/*"), "*") > 1, "several stars")
	add(strings.HasSuffix(host, ":443") || strings.HasSuffix(host, ":80") || strings.Contains(pattern, ":443"), "default port")
	add(strings.Contains(host, "@"), "user info")
	add(strings.HasSuffix(host, ".") || strings.Contains(pattern, "com./") || strings.HasSuffix(pattern, "com."), "trailing dot")
	add(strings.Contains(host, "xn--"), "punycode")
	add(strings.ContainsAny(path, "?#"), "query or fragment")
	add(strings.Contains(path, "%zz"), "path that cannot be normalized")
	add(strings.Contains(path, "..") || strings.HasPrefix(path, "//") || strings.Contains(path, "%61") || strings.Contains(path, " ") || strings.Contains(path, "%20") || strings.Contains(pattern, ".."), "path spelling")
	add(path == "" || strings.HasSuffix(path, "/") || strings.HasSuffix(pattern, "/"), "final slash")
	if len(s) == 0 {
		return "other: " + pattern + " and " + host + path
	}
	return strings.Join(s, ", ")
}

func BenchmarkURLExclusion(b *testing.B) {
	for name, value := range map[string]string{"same host": "https://app.example.com:443/a/../admin/x", "other host": "https://shop.example.com/admin/x", "a name": "shop.example.com"} {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				MatchesExclusionPattern(ExclusionTypeURL, "https://app.example.com/admin/*", value)
			}
		})
	}
}
