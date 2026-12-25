package routes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// scanReadPosts are the routes under /scans that take a body and change
// nothing: they need no audit entry.
var scanReadPosts = []string{ //nolint:gochecknoglobals // test table
	"POST /api/v1/scans/search",
	"POST /api/v1/scans/schedule-preview",
	"POST /api/v1/scans/workflow-preview",
	"POST /api/v1/scans/quick/preview",
	"POST /api/v1/scans/approval-preview",
}

// scanWrite calls one writing route: by whom, and what is sent. prepare
// returns the path under /api/v1/scans and the body.
type scanWrite struct {
	by      func(w *scanWorld) policyUser
	prepare func(w *scanWorld, by policyUser) (path, body string)
}

func byMember(w *scanWorld) policyUser { return w.member }
func byAdmin(w *scanWorld) policyUser  { return w.admin }

// onScan sends body to a fresh scan of the caller in the given status.
func onScan(status, suffix, body string) func(*scanWorld, policyUser) (string, string) {
	return func(w *scanWorld, by policyUser) (string, string) {
		return "/" + w.scan(by, status, scanVisible) + suffix, body
	}
}

func onScans(status, path string) func(*scanWorld, policyUser) (string, string) {
	return func(w *scanWorld, by policyUser) (string, string) {
		return path, `{"scan_ids":["` + w.scan(by, status, scanVisible) + `","` + w.scan(by, status, scanVisible) + `"]}`
	}
}

func scanWrites() map[string]scanWrite {
	return map[string]scanWrite{
		"POST /api/v1/scans": {byMember, func(*scanWorld, policyUser) (string, string) {
			return "/", `{"name":"World created","scan_type":"single","scanner_name":"dnsx","targets":["` + scanVisible + `"]}`
		}},
		"PUT /api/v1/scans/{id}":           {byMember, onScan("active", "", `{"description":"edited"}`)},
		"DELETE /api/v1/scans/{id}":        {byMember, onScan("active", "", "")},
		"POST /api/v1/scans/{id}/activate": {byMember, onScan("paused", "/activate", "")},
		"POST /api/v1/scans/{id}/pause":    {byMember, onScan("active", "/pause", "")},
		"POST /api/v1/scans/{id}/disable":  {byMember, onScan("active", "/disable", "")},
		"POST /api/v1/scans/{id}/trigger":  {byMember, onScan("active", "/trigger", "")},
		"POST /api/v1/scans/{id}/clone":    {byMember, onScan("active", "/clone", `{"name":"World cloned"}`)},
		"POST /api/v1/scans/{id}/save": {byMember, func(w *scanWorld, by policyUser) (string, string) {
			id := w.scan(by, "active", scanVisible)
			w.exec(`UPDATE scans SET ad_hoc = TRUE WHERE id = $1`, id)
			return "/" + id + "/save", `{"name":"World saved"}`
		}},
		"POST /api/v1/scans/{id}/take-ownership": {byAdmin, func(w *scanWorld, by policyUser) (string, string) {
			id := w.scan(by, "active", scanVisible)
			w.exec(`UPDATE scans SET created_by = NULL WHERE id = $1`, id)
			return "/" + id + "/take-ownership", ""
		}},
		"POST /api/v1/scans/bulk/activate": {byMember, onScans("paused", "/bulk/activate")},
		"POST /api/v1/scans/bulk/pause":    {byMember, onScans("active", "/bulk/pause")},
		"POST /api/v1/scans/bulk/disable":  {byMember, onScans("active", "/bulk/disable")},
		"POST /api/v1/scans/bulk/delete":   {byMember, onScans("active", "/bulk/delete")},
		"POST /api/v1/scans/import": {byMember, func(*scanWorld, policyUser) (string, string) {
			return "/import", `{"name":"World imported","scan_type":"single","scanner_name":"dnsx","targets":["` + scanVisible + `"],"schedule_type":"manual","version":"1.0"}`
		}},
		"POST /api/v1/scans/quick": {byMember, func(*scanWorld, policyUser) (string, string) {
			return "/quick", `{"targets":["` + scanVisible + `"],"scanner_name":"dnsx"}`
		}},
		"POST /api/v1/scans/{id}/approval": {byMember, func(w *scanWorld, by policyUser) (string, string) {
			return "/" + w.intrusiveScan(by, scanVisible) + "/approval", `{"justification":"quarterly"}`
		}},
		"POST /api/v1/scans/{id}/emergency-run": {byAdmin, func(w *scanWorld, by policyUser) (string, string) {
			return "/" + w.intrusiveScan(by, scanVisible) + "/emergency-run", `{"reason":"incident"}`
		}},
	}
}

// Every route that changes a scan writes an audit entry, and every entry
// names the caller. The routes are read from the router, so a new writing
// route fails here until it has a case.
func TestScanRoutes_EveryChangeNamesThePerson_DB(t *testing.T) {
	w := newScanWorld(t)
	w.governance()
	cases := scanWrites()

	var routes []string
	err := chi.Walk(w.srv.Config.Handler.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(route, "/")
		if method != http.MethodGet && (route == "/api/v1/scans" || strings.HasPrefix(route, "/api/v1/scans/")) {
			routes = append(routes, method+" "+route)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) < len(cases) {
		t.Fatalf("only %d routes found: %v", len(routes), routes)
	}
	slices.Sort(routes)
	for _, route := range routes {
		if slices.Contains(scanReadPosts, route) {
			continue
		}
		t.Run(route, func(t *testing.T) {
			c, ok := cases[route]
			if !ok {
				t.Fatalf("%s changes scans and has no case: add one, its audit entry must name the person", route)
			}
			w.t = t
			method, _, _ := strings.Cut(route, " ")
			by := c.by(w)
			path, body := c.prepare(w, by)
			w.requireNamed(t, by, method, "/api/v1/scans"+path, body, http.StatusOK)
		})
	}
	w.t = t
	// An export leaves the platform: it is a read that is recorded.
	w.requireNamed(t, w.member, http.MethodGet, "/api/v1/scans/"+w.scan(w.member, "active", scanVisible)+"/export", "", http.StatusOK)
}

// requireNamed sends the request and checks the audit entries it wrote: at
// least one, each with the caller as its actor. want is http.StatusOK for any
// successful answer.
func (w *scanWorld) requireNamed(t *testing.T, by policyUser, method, path, body string, want int) []auditRow {
	t.Helper()
	before := len(w.auditRows(w.org, ""))
	if want == http.StatusOK {
		w.send(by, method, path, body)
	} else {
		w.expect(by, method, path, body, want)
	}
	rows := w.auditRows(w.org, "")[before:]
	if len(rows) == 0 {
		t.Fatalf("%s %s wrote no audit entry", method, path)
	}
	for _, r := range rows {
		if r.actor != by.id {
			t.Errorf("%s %s: entry %s names %q, want the caller %q", method, path, r.action, r.actor, by.id)
		}
	}
	return rows
}

// A refused target is recorded with the person who asked, on every way in.
func TestScanRoutes_RefusedTargetNamesThePerson_DB(t *testing.T) {
	w := newScanWorld(t)
	w.asset(scanBlocked)
	for name, c := range map[string]struct{ path, body string }{
		"create":  {"/scans", `{"name":"World refused","scan_type":"single","scanner_name":"dnsx","targets":["` + scanBlocked + `"]}`},
		"quick":   {"/scans/quick", `{"targets":["` + scanBlocked + `"],"scanner_name":"dnsx"}`},
		"clone":   {"/scans/" + w.scan(w.admin, "active", scanBlocked) + "/clone", `{"name":"World refused copy"}`},
		"command": {"/commands", `{"type":"scan","payload":{"scanner":"dnsx","targets":["` + scanBlocked + `"]}}`},
	} {
		t.Run(name, func(t *testing.T) {
			w.t = t
			rows := w.requireNamed(t, w.admin, http.MethodPost, "/api/v1"+c.path, c.body, http.StatusBadRequest)
			if !slices.ContainsFunc(rows, func(r auditRow) bool { return r.action == "scan.target_refused" }) {
				t.Fatalf("no refusal entry: %+v", rows)
			}
		})
	}
}

// Each scan of a bulk action has its own entry with the person; a person of
// another organization and a viewer change nothing and leave nothing.
func TestScanRoutes_BulkActionsNameThePerson_DB(t *testing.T) {
	w := newScanWorld(t)
	for action, c := range map[string]struct{ from, entry string }{
		"pause":    {"active", "scan_config.paused"},
		"disable":  {"active", "scan_config.disabled"},
		"activate": {"paused", "scan_config.activated"},
		"delete":   {"active", "scan_config.deleted"},
	} {
		t.Run(action, func(t *testing.T) {
			w.t = t
			a, b := w.scan(w.member, c.from, scanVisible), w.scan(w.member, c.from, scanVisible)
			body := `{"scan_ids":["` + a + `","` + b + `"]}`
			path := "/api/v1/scans/bulk/" + action

			w.expect(w.viewer, http.MethodPost, path, body, http.StatusForbidden)
			var res struct {
				Successful []string `json:"successful"`
			}
			_ = json.Unmarshal([]byte(w.expect(w.otherOwner, http.MethodPost, path, body, http.StatusOK)), &res)
			if len(res.Successful) != 0 || w.scanStatus(a) != c.from {
				t.Fatalf("another organization changed %v, status %s", res.Successful, w.scanStatus(a))
			}
			w.requireNamed(t, w.member, http.MethodPost, path, body, http.StatusOK)
			rows := w.auditRows(w.org, "scan_config.")
			for _, id := range []string{a, b} {
				requireAudited(t, rows, id, []auditRow{{action: c.entry, actor: w.member.id}})
			}
		})
	}
}
