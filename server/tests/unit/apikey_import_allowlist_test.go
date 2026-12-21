package unit

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// An import-only API key (issue #4899) reaches exactly two routes: sending a
// finding upload and reading its result. Every other route of the API, reads
// included, refuses it. This walks every route the source registers (the
// same parser as the authorization coverage test), so a new route can never
// become reachable by an import key without changing the allow-list itself.
func TestImportOnlyAPIKey_ReachesOnlyTheUploadRoutes(t *testing.T) {
	routes := parseRoutes(t)
	if len(routes) < 100 {
		t.Fatalf("parsed only %d routes: the parser is broken", len(routes))
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	const id = "0196a3c4-1b2c-7d3e-8f40-123456789abc"

	var reached []string
	writes, reads := 0, 0
	for _, r := range routes {
		p := param.ReplaceAllString(r.path, id)
		if middleware.ImportKeyRouteAllowed(r.method, p) {
			reached = append(reached, r.method+" "+strings.TrimSuffix(param.ReplaceAllString(r.path, "{id}"), "/"))
			continue
		}
		switch r.method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			reads++
		default:
			writes++
		}
	}
	sort.Strings(reached)
	want := middleware.ImportKeyRoutes()
	sort.Strings(want)
	if strings.Join(reached, "\n") != strings.Join(want, "\n") {
		t.Fatalf("an import-only key reaches:\n  %s\nwant exactly:\n  %s",
			strings.Join(reached, "\n  "), strings.Join(want, "\n  "))
	}
	if writes == 0 || reads == 0 {
		t.Fatalf("refused writes=%d reads=%d: expected both", writes, reads)
	}
	t.Logf("import-only key: %d routes allowed, %d write and %d read routes refused", len(reached), writes, reads)
}

func TestImportKeyRouteAllowed_PathTricks(t *testing.T) {
	const id = "0196a3c4-1b2c-7d3e-8f40-123456789abc"
	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, "/api/v1/findings/imports", true},
		{http.MethodPost, "/api/v1/findings/imports/", true},
		{http.MethodGet, "/api/v1/findings/imports/" + id + "/result", true},
		{http.MethodGet, "/api/v1/findings/imports", false},                            // list of receipts
		{http.MethodGet, "/api/v1/findings/imports/" + id, false},                      // receipt
		{http.MethodGet, "/api/v1/findings/imports/" + id + "/items", false},           // per-finding rows
		{http.MethodGet, "/api/v1/findings/imports/" + id + "/actions", false},         // per-finding rows
		{http.MethodPut, "/api/v1/findings/imports", false},                            // other method
		{http.MethodDelete, "/api/v1/findings/imports/" + id + "/result", false},       // other method
		{http.MethodPost, "/api/v1/findings/imports/../bulk/status", false},            // dot segments
		{http.MethodPost, "/api/v1/findings/imports/x/../../" + id + "/status", false}, // dot segments
		{http.MethodPost, "/api/v1/findings", false},
		{http.MethodPost, "/api/v1/assets", false},
		{http.MethodGet, "/api/v1/findings", false},
		{http.MethodGet, "/api/v1/assets", false},
		{http.MethodGet, "/api/v1/findings/imports/../" + id + "/result", false},
		{http.MethodGet, "/api/v1/findings/imports/a%2Fb/result", false},
		{http.MethodGet, "/api/v1/findings/imports//result", false},
		{http.MethodPost, "/api/v1/findings/imports/" + id, false},
	}
	for _, c := range cases {
		if got := middleware.ImportKeyRouteAllowed(c.method, c.path); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.method, c.path, got, c.want)
		}
	}
}
