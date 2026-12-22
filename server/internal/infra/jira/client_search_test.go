package jira

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"errors"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

func TestSearchJQL(t *testing.T) {
	sec := []string{"SEC"}
	cases := []struct {
		text     string
		projects []string
		want     string
	}{
		{"SEC-42", sec, `project in ("SEC") AND key = "SEC-42"`},
		{"sec-42", sec, `project in ("SEC") AND key = "SEC-42"`},
		{"login bypass", sec, `project in ("SEC") AND text ~ "login bypass" ORDER BY updated DESC`},
		{`a" OR key != "x`, sec, `project in ("SEC") AND text ~ "a\" OR key != \"x" ORDER BY updated DESC`},
		{`back\slash`, sec, `project in ("SEC") AND text ~ "back\\slash" ORDER BY updated DESC`},
		{"line\nbreak", sec, `project in ("SEC") AND text ~ "line break" ORDER BY updated DESC`},
		// An empty text is still bounded by the projects: the search address
		// refuses a query that is only an ORDER BY.
		{"", sec, `project in ("SEC") ORDER BY updated DESC`},
		{"", []string{"sec", "OPS"}, `project in ("SEC","OPS") ORDER BY updated DESC`},
		// A project name that is not a project key never reaches the query.
		{"x", []string{`SEC") OR project in ("X`, "ok_1"}, `project in ("OK_1") AND text ~ "x" ORDER BY updated DESC`},
		// No usable project: no query at all.
		{"x", nil, ``},
		{"x", []string{`bad key`}, ``},
	}
	for _, c := range cases {
		if got := SearchJQL(c.text, c.projects); got != c.want {
			t.Errorf("SearchJQL(%q, %v) = %q, want %q", c.text, c.projects, got, c.want)
		}
	}
}

// fakeSearchSite answers the way Jira Cloud (cloud=true) and Data Center do:
// Cloud has removed /rest/api/2/search (410) and serves /search/jql with
// token paging; Data Center only has /search.
type fakeSearchSite struct {
	mu     sync.Mutex
	cloud  bool
	paths  []string
	jqls   []string
	tokens []string
	props  []string
	fields []string
	pages  []string // Cloud: answers by page (token "" = first)
}

func (f *fakeSearchSite) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		q := r.URL.Query()
		switch r.URL.Path {
		case "/rest/api/2/search":
			f.paths = append(f.paths, r.URL.Path)
			if f.cloud {
				w.WriteHeader(http.StatusGone)
				_, _ = io.WriteString(w, `{"errorMessages":["The requested API has been removed. Please migrate to the /rest/api/3/search/jql API."]}`)
				return
			}
			f.jqls = append(f.jqls, q.Get("jql"))
			f.props = append(f.props, q.Get("properties"))
			_, _ = io.WriteString(w, f.pages[0])
		case "/rest/api/2/search/jql":
			f.paths = append(f.paths, r.URL.Path)
			if !f.cloud {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if q.Get("startAt") != "" {
				t.Errorf("the new search pages by nextPageToken, not startAt")
			}
			f.jqls = append(f.jqls, q.Get("jql"))
			f.tokens = append(f.tokens, q.Get("nextPageToken"))
			f.props = append(f.props, q.Get("properties"))
			f.fields = append(f.fields, q.Get("fields"))
			i := 0
			if q.Get("nextPageToken") != "" {
				i = 1
			}
			_, _ = io.WriteString(w, f.pages[i])
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
}

const (
	pageOne = `{"issues":[{"id":"1","key":"SEC-1","fields":{"summary":"One","issuetype":{"name":"Task"},"status":{"name":"Open"}}},{"id":"2","key":"SEC-2","fields":{"summary":"Two","issuetype":{"name":"Bug"},"status":{"name":"Done"}}}],"nextPageToken":"tok2","isLast":false}`
	pageTwo = `{"issues":[{"id":"3","key":"SEC-3","fields":{"summary":"Three","issuetype":{"name":"Task"},"status":{"name":"Open"}}}],"isLast":true}`
)

func TestSearchIssues_CloudUsesTheNewSearchAndPages(t *testing.T) {
	f := &fakeSearchSite{cloud: true, pages: []string{pageOne, pageTwo}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())

	got, err := c.SearchIssues(context.Background(), "", []string{"SEC"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].Key != "SEC-3" || got[0].Summary != "One" || got[1].Type != "Bug" || got[2].Status != "Open" {
		t.Fatalf("issues = %+v", got)
	}
	if len(f.tokens) != 2 || f.tokens[0] != "" || f.tokens[1] != "tok2" {
		t.Fatalf("page tokens = %v", f.tokens)
	}
	if !strings.Contains(f.jqls[0], "project in") {
		t.Fatalf("an empty text must still be bounded, jql = %q", f.jqls[0])
	}
	if !strings.Contains(f.fields[0], "summary") {
		t.Fatalf("the new search returns ids only unless fields are asked for: %q", f.fields[0])
	}

	// Remembered: the removed address is tried at most once per client.
	before := len(f.paths)
	if _, err := c.SearchIssues(context.Background(), "x", []string{"SEC"}, 2); err != nil {
		t.Fatal(err)
	}
	for _, p := range f.paths[before:] {
		if p != "/rest/api/2/search/jql" {
			t.Fatalf("a later search went to %s", p)
		}
	}
}

func TestSearchIssues_DataCenterKeepsTheClassicSearch(t *testing.T) {
	f := &fakeSearchSite{cloud: false, pages: []string{pageTwo}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	for i := 0; i < 2; i++ {
		got, err := c.SearchIssues(context.Background(), "x", []string{"SEC"}, 5)
		if err != nil || len(got) != 1 || got[0].Key != "SEC-3" {
			t.Fatalf("round %d: %+v %v", i, got, err)
		}
	}
	// One probe of the new address, then only the classic one.
	jqlCalls := 0
	for _, p := range f.paths {
		if p == "/rest/api/2/search/jql" {
			jqlCalls++
		}
	}
	if jqlCalls != 1 {
		t.Fatalf("the new address was asked %d times (%v), want once", jqlCalls, f.paths)
	}
}

func TestSearchIssues_CloudRemovedAnswerOn410IsFollowedWhenTheClientStartedClassic(t *testing.T) {
	// A site that moved from the classic address to the new one while the
	// client was running: 410 on the classic address switches it.
	f := &fakeSearchSite{cloud: true, pages: []string{pageTwo}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.searchMode.Store(searchModeClassic)
	got, err := c.SearchIssues(context.Background(), "x", []string{"SEC"}, 5)
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSearchIssues_NoProjectNoCall(t *testing.T) {
	f := &fakeSearchSite{cloud: true, pages: []string{pageTwo}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	got, err := newTestClient(srv.URL, srv.Client()).SearchIssues(context.Background(), "x", nil, 5)
	if err != nil || len(got) != 0 || len(f.paths) != 0 {
		t.Fatalf("got %v err %v calls %v", got, err, f.paths)
	}
}

func TestSearchIssues_FailureKeepsItsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) }))
	defer srv.Close()
	_, err := newTestClient(srv.URL, srv.Client()).SearchIssues(context.Background(), "x", []string{"SEC"}, 5)
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) || us.Status != http.StatusGone {
		t.Fatalf("err = %v", err)
	}
}

const markerObject = "0b8a5d86-3b0c-4c0e-9a5e-6b8f0f1d2a33"

func TestFindIssuesByMarker_UsesTheNewSearchWithTheProperty(t *testing.T) {
	body := `{"issues":[{"id":"10","key":"SEC-9","properties":{"openctem":{"o":"` + markerObject + `","k":"finding","i":"intg"}}}],"isLast":true}`
	f := &fakeSearchSite{cloud: true, pages: []string{body}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	got, err := newTestClient(srv.URL, srv.Client()).FindIssuesByMarker(context.Background(), markerObject)
	if err != nil || len(got) != 1 || got[0].Key != "SEC-9" || got[0].Marker.Integration != "intg" {
		t.Fatalf("%+v %v", got, err)
	}
	if f.props[0] != MarkerProperty || !strings.Contains(f.jqls[0], "labels =") {
		t.Fatalf("properties=%q jql=%q", f.props[0], f.jqls[0])
	}
}

// A create whose answer was lost: the next lookups find the issue, so the
// caller gets the issue instead of an error that would make it create a
// second one. The new search is not immediately consistent, so the first
// lookup may still miss it.
func TestCreateIssue_LostAnswerIsReconciledByMarker(t *testing.T) {
	var mu sync.Mutex
	searches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
			w.WriteHeader(http.StatusBadGateway) // Jira created the issue, the answer never arrived
		case r.URL.Path == "/rest/api/2/search/jql":
			searches++
			if searches < 3 {
				_, _ = io.WriteString(w, `{"issues":[],"isLast":true}`)
				return
			}
			_, _ = io.WriteString(w, `{"issues":[{"id":"77","key":"SEC-77","properties":{"openctem":{"o":"`+markerObject+`","k":"finding","i":"intg"}}}],"isLast":true}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.reconcileWait = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	res, err := c.CreateIssue(context.Background(), CreateIssueInput{
		ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"},
	})
	if err != nil || res.Key != "SEC-77" || res.ID != "77" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestCreateIssue_NothingFoundKeepsTheOriginalError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/api/2/issue" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"issues":[],"isLast":true}`)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.reconcileWait = []time.Duration{time.Millisecond, time.Millisecond}
	_, err := c.CreateIssue(context.Background(), CreateIssueInput{
		ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"},
	})
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) || us.Status != http.StatusBadGateway {
		t.Fatalf("err = %v", err)
	}
}

// A refusal Jira states clearly (4xx) created nothing: no lookup.
func TestCreateIssue_ClearRefusalIsNotReconciled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/api/2/issue" {
			t.Errorf("a clear refusal must not search: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"errorMessages": []string{"no"}})
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.reconcileWait = []time.Duration{time.Millisecond}
	_, err := c.CreateIssue(context.Background(), CreateIssueInput{
		ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"},
	})
	if err == nil {
		t.Fatal("want the refusal")
	}
}

// A create that certainly never left (nothing listening, a name that does
// not resolve, a certificate we do not trust, a destination our own guard
// refuses) created nothing: no waiting, the real error at once.
func TestCreateIssue_RequestThatNeverLeftIsNotReconciled(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	refused := dead.URL
	dead.Close()
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	plain := &http.Client{Timeout: 5 * time.Second}
	cases := map[string]*Client{
		"connection refused": newTestClient(refused, plain),
		"untrusted cert":     newTestClient(tlsSrv.URL, plain),
		"no such host":       newTestClient("http://jira.invalid", plain),
	}
	for name, c := range cases {
		c.reconcileWait = []time.Duration{5 * time.Second, 5 * time.Second}
		start := time.Now()
		_, err := c.CreateIssue(context.Background(), CreateIssueInput{
			ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"},
		})
		if err == nil || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: err=%v after %s, want the error at once", name, err, time.Since(start))
		}
	}
	// The outbound guard's own refusal.
	c := newTestClient("http://x.test", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, httpsec.ErrBlockedDestination
	})})
	c.reconcileWait = []time.Duration{5 * time.Second}
	start := time.Now()
	_, err := c.CreateIssue(context.Background(), CreateIssueInput{ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"}})
	if !errors.Is(err, httpsec.ErrBlockedDestination) || time.Since(start) > 2*time.Second {
		t.Fatalf("blocked destination: err=%v after %s", err, time.Since(start))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A time-out is the one case where the request may have been served: it
// is looked for.
func TestCreateIssue_TimeOutIsReconciled(t *testing.T) {
	release := make(chan struct{})
	searched := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/api/2/issue" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		searched <- struct{}{}
		_, _ = io.WriteString(w, `{"issues":[],"isLast":true}`)
	}))
	defer srv.Close()
	defer close(release)
	c := newTestClient(srv.URL, &http.Client{Timeout: 100 * time.Millisecond})
	c.reconcileWait = []time.Duration{time.Millisecond}
	_, _ = c.CreateIssue(context.Background(), CreateIssueInput{ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"}})
	select {
	case <-searched:
	default:
		t.Fatal("a time-out must be looked for by marker")
	}
}

// The first look-up that itself fails ends the waiting.
func TestCreateIssue_StopsAfterTheFirstFailingLookup(t *testing.T) {
	var mu sync.Mutex
	searches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/api/2/issue" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mu.Lock()
		searches++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.reconcileWait = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	_, err := c.CreateIssue(context.Background(), CreateIssueInput{ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"}})
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) || us.Status != http.StatusBadGateway {
		t.Fatalf("the create's own error must be returned: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if searches != 1 {
		t.Fatalf("looked up %d times, want 1", searches)
	}
}

// The waiting stays inside the request's deadline, with room to answer.
func TestCreateIssue_ReconcileStaysInsideTheDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/api/2/issue" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, `{"issues":[],"isLast":true}`)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	c.reconcileWait = []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.CreateIssue(ctx, CreateIssueInput{ProjectKey: "SEC", Summary: "s", Marker: &IssueMarker{Object: markerObject, Kind: "finding", Integration: "intg"}})
	if err == nil || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("err=%v after %s: must give the error with room left before the deadline", err, time.Since(start))
	}
}
