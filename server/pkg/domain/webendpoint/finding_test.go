package webendpoint

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testneed"
)

func TestObserveFinding_ThePathAFindingProves(t *testing.T) {
	obs, err := ObserveFinding(FindingURL{URL: "https://Blog.example.com:443/wp-content/plugins/demo-plugin/readme.txt?ver=1.2&key=SECRET", StatusCode: 200})
	if err != nil {
		t.Fatal(err)
	}
	if obs.Origin != "https://blog.example.com" || obs.PathTemplate != "/wp-content/plugins/demo-plugin/readme.txt" || obs.Method != "ANY" {
		t.Fatalf("got %s %s %s", obs.Origin, obs.Method, obs.PathTemplate)
	}
	if strings.Join(obs.Sources, ",") != SourceDAST || !obs.FromFinding || obs.Evidence != nil {
		t.Fatalf("source %v from finding %v evidence %v", obs.Sources, obs.FromFinding, obs.Evidence)
	}
	// No parameter of the query reaches the observation: not a value, not a name.
	if len(obs.Params) != 0 || strings.Contains(obs.ExamplePath, "SECRET") || strings.Contains(obs.ExamplePath, "key") {
		t.Fatalf("params %v example %q", obs.Params, obs.ExamplePath)
	}
	// The method the finding names keys the endpoint like the finding's web
	// location does (the link resolves on this hash).
	post, err := ObserveFinding(FindingURL{URL: "https://blog.example.com/xmlrpc.php", Method: "post"})
	if err != nil || post.Method != "POST" {
		t.Fatalf("post: %v %+v", err, post)
	}
	for _, s := range []int{0, 200, 204, 301, 302, 401, 403} {
		if _, err := ObserveFinding(FindingURL{URL: "https://blog.example.com/admin", StatusCode: s}); err != nil {
			t.Errorf("status %d: %v", s, err)
		}
	}
}

func TestObserveFinding_RefusesPayloadsAndUnprovenPaths(t *testing.T) {
	payload := map[string]FindingURL{
		"parameter finding":     {URL: "https://a.example.com/search?q=x", Parameter: true},
		"traversal":             {URL: "https://a.example.com/cgi-bin/../../etc/passwd"},
		"encoded dot segment":   {URL: "https://a.example.com/cgi-bin/.%2e/.%2e/etc/passwd"},
		"upper encoded dots":    {URL: "https://a.example.com/x/%2E%2E/etc/passwd"},
		"single dot segment":    {URL: "https://a.example.com/./admin"},
		"encoded slash":         {URL: "https://a.example.com/files/..%2fetc%2fpasswd"},
		"double encoding":       {URL: "https://a.example.com/x/%252e%252e/y"},
		"script in path":        {URL: "https://a.example.com/%3Cscript%3Ealert(1)%3C/script%3E"},
		"quote in path":         {URL: "https://a.example.com/item/1'%20OR%201=1"},
		"template expression":   {URL: "https://a.example.com/%24%7B7*7%7D"},
		"crlf":                  {URL: "https://a.example.com/%0d%0aSet-Cookie:x=1"},
		"back slash":            {URL: "https://a.example.com/a%5c..%5cwin.ini"},
		"semicolon":             {URL: "https://a.example.com/a;cat%20/etc/passwd"},
		"malformed escape":      {URL: "https://a.example.com/a%zz"},
		"null byte":             {URL: "https://a.example.com/index.php%00.txt"},
		"brackets in a segment": {URL: "https://a.example.com/a[0]"},
	}
	for name, f := range payload {
		if _, err := ObserveFinding(f); !errors.Is(err, ErrPayload) && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	for _, s := range []int{404, 410, 400, 405, 500, 503} {
		if _, err := ObserveFinding(FindingURL{URL: "https://a.example.com/nothing-here", StatusCode: s}); !errors.Is(err, ErrNotProven) {
			t.Errorf("status %d: err = %v, want ErrNotProven", s, err)
		}
	}
	for name, f := range map[string]FindingURL{
		"not a web URL":  {URL: "ftp://a.example.com/x"},
		"no scheme":      {URL: "a.example.com/x"},
		"user info":      {URL: "https://user:pw@a.example.com/x"},
		"unknown method": {URL: "https://a.example.com/x", Method: "BREW"},
	} {
		if _, err := ObserveFinding(f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := ObserveFinding(FindingURL{URL: "https://a.example.com/backup.zip"}); !errors.Is(err, ErrStatic) {
		t.Errorf("static: err = %v, want ErrStatic", err)
	}
}

func TestPayloadPath_PlainPathsPass(t *testing.T) {
	for _, p := range []string{"/", "/.env", "/.git/config", "/wp-json/wp/v2/users", "/api/v1/orders/42",
		"/~user/index.html", "/a-b_c.d", "/s%C3%A1ch/1", "/user@example.com", "/a+b,c=d:e!f$g&h*i"} {
		if PayloadPath(p) {
			t.Errorf("%q read as a payload", p)
		}
	}
}

func TestAlertCandidates_NoneForAFindingsEndpoint(t *testing.T) {
	obs, err := ObserveFinding(FindingURL{URL: "https://a.example.com/.git/config"})
	if err != nil {
		t.Fatal(err)
	}
	if obs.CatalogKey == "" {
		testneed.Skipf(t, "the catalog has no entry for /.git/config")
	}
	if c := AlertCandidates([]Observation{obs}, nil, map[string]string{obs.TemplateHash: "id"}); len(c) != 0 {
		t.Fatalf("alerts %v, want none: the finding is announced itself", c)
	}
}
