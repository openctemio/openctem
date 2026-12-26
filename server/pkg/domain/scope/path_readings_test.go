package scope

import (
	"testing"
	"time"
)

// A path exclusion covers its path with parameters in it, as a URL exclusion
// does, for a URL target and for one request.
func TestPathExclusion_PathParameters(t *testing.T) {
	e := &Exclusion{exclusionType: ExclusionTypePath, pattern: PathRulePattern("app.example.com", "/admin"),
		web: &WebRule{PathPrefix: "/admin", Testing: TestingBlocked}}
	for path, want := range map[string]bool{
		"/admin;v=1":          true,
		"/admin;v=1/x":        true,
		"/admin%3Bv=1/x":      true,
		"/a/..;/admin/x":      true,
		"/a/..;v=1/Admin":     true,
		"/a%2f..%2fadmin/x":   true,
		"/administrator;v=1":  false,
		"/x;/admin":           false,
		"/x;admin":            false,
		"/public;p=1/reports": false,
	} {
		if got := e.matchesWebURL("https://app.example.com" + path); got != want {
			t.Errorf("target %s: excluded %v, want %v", path, got, want)
		}
		if got := e.BlocksWeb("app.example.com", path, "GET", time.Now()); got != want {
			t.Errorf("request %s: blocked %v, want %v", path, got, want)
		}
	}
}
