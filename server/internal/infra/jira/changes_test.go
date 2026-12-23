package jira

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// The answers follow the examples of Jira's published API description.

func TestChangedIssues_AsksOnlyIdAndTimeWithARelativeWindow(t *testing.T) {
	var jql, fields string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/api/2/search/jql" {
			t.Errorf("address %s", r.URL.Path)
		}
		jql, fields = r.URL.Query().Get("jql"), r.URL.Query().Get("fields")
		_, _ = io.WriteString(w, `{"issues":[{"id":"10007","key":"SEC-7","fields":{"updated":"2026-03-29T01:59:59.250+0100"}}],"isLast":true}`)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	got, err := c.ChangedIssues(context.Background(), []string{"OPS", "SEC"}, 17, 500)
	if err != nil {
		t.Fatal(err)
	}
	if jql != `project in ("OPS", "SEC") AND updated >= "-17m" ORDER BY updated ASC, key ASC` || fields != "updated" {
		t.Fatalf("jql = %s, fields = %s", jql, fields)
	}
	// The second before a daylight saving change, read with its own offset.
	if len(got) != 1 || !got[0].Updated.Equal(time.Date(2026, 3, 29, 0, 59, 59, 250e6, time.UTC)) {
		t.Fatalf("got %+v", got)
	}
	if _, err := c.ChangedIssues(context.Background(), []string{`SEC") OR project = "HR`}, 17, 500); err == nil {
		t.Fatal("a project key that is none entered the query")
	}
}

// A long list is read to its end although each page holds fewer than asked,
// on both search addresses.
func TestChangedIssues_LongList(t *testing.T) {
	const n = 1230
	issue := func(i int) string {
		return fmt.Sprintf(`{"id":"%d","key":"SEC-%d","fields":{"updated":"2026-12-22T09:00:00.000+0000"}}`, 10000+i, i+1)
	}
	page := func(from, size int) string {
		var out []string
		for i := from; i < min(from+size, n); i++ {
			out = append(out, issue(i))
		}
		return strings.Join(out, ",")
	}
	for name, h := range map[string]http.HandlerFunc{
		"cloud": func(w http.ResponseWriter, r *http.Request) {
			from, _ := strconv.Atoi(r.URL.Query().Get("nextPageToken"))
			token := ""
			if from+40 < n {
				token = fmt.Sprintf(`,"nextPageToken":"%d"`, from+40)
			}
			_, _ = fmt.Fprintf(w, `{"issues":[%s]%s}`, page(from, 40), token)
		},
		"data center": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rest/api/2/search" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			from, _ := strconv.Atoi(r.URL.Query().Get("startAt"))
			_, _ = fmt.Fprintf(w, `{"total":%d,"startAt":%d,"issues":[%s]}`, n, from, page(from, 500))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			got, err := newTestClient(srv.URL, srv.Client()).ChangedIssues(context.Background(), []string{"SEC"}, 17, 5000)
			if err != nil || len(got) != n || got[n-1].ID != strconv.Itoa(10000+n-1) {
				t.Fatalf("read %d of %d (%v)", len(got), n, err)
			}
		})
	}
}

func TestIssueHistories_Bulk(t *testing.T) {
	page := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/rest/api/2/issue/bulkfetch":
			_, _ = io.WriteString(w, `{"issueErrors":[{"id":"x"}],"issues":[{"id":"10007","key":"NEW-7","fields":{
				"status":{"id":"10","name":"Done","statusCategory":{"key":"done"}},"issuetype":{"id":"10001"},"resolution":{"name":"Fixed"}}}]}`)
		case "/rest/api/2/changelog/bulkfetch":
			if f, _ := json.Marshal(body["fieldIds"]); string(f) != `["status","resolution","assignee"]` {
				t.Errorf("fields %s", f)
			}
			page++
			if page == 1 {
				_, _ = io.WriteString(w, `{"issueChangeLogs":[{"issueId":"10007","changeHistories":[{"id":"1","created":1492070429,
					"author":{"accountId":"a1","displayName":"Dev"},"items":[{"field":"status","fieldId":"status","from":"1","fromString":"To Do","to":"3","toString":"In Progress"}]}]}],"nextPageToken":"p2"}`)
				return
			}
			if body["nextPageToken"] != "p2" {
				t.Errorf("token %v", body["nextPageToken"])
			}
			_, _ = io.WriteString(w, `{"issueChangeLogs":[{"issueId":"10007","changeHistories":[
				{"id":"2","created":1492070430500,"items":[{"field":"status","to":"10","toString":"Done"}]},
				{"id":"3","created":"2026-12-22T09:00:00.000+0700","items":[{"field":"resolution","toString":"Fixed"}]}]}]}`)
		default:
			t.Errorf("address %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	got, err := newTestClient(srv.URL, srv.Client()).IssueHistories(context.Background(), []string{"10007", "10008"})
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	h := got[0]
	if h.Key != "NEW-7" || h.TypeID != "10001" || h.Status.Category != "done" || h.Resolution != "Fixed" || len(h.Entries) != 3 {
		t.Fatalf("ticket = %+v", h)
	}
	for i, want := range []time.Time{time.Unix(1492070429, 0), time.UnixMilli(1492070430500), time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)} {
		if !h.Entries[i].At.Equal(want) {
			t.Fatalf("entry %d at %s, want %s", i, h.Entries[i].At, want)
		}
	}
	if h.Entries[0].Author.ID() != "a1" || h.Entries[0].Items[0].To != "3" {
		t.Fatalf("entry = %+v", h.Entries[0])
	}
}

// A site without the bulk addresses is read ticket by ticket.
func TestIssueHistories_OneByOne(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/api/2/issue/10007" || r.URL.Query().Get("expand") != "changelog" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"id":"10007","key":"SEC-7","fields":{"status":{"id":"3","name":"In Progress","statusCategory":{"key":"indeterminate"}},"issuetype":{"id":"1"},"resolution":null},
			"changelog":{"histories":[{"id":"2","created":"2026-12-22T09:01:00.000+0000","items":[]},{"id":"1","created":"2026-12-22T09:00:00.000+0000","items":[]}]}}`)
	}))
	defer srv.Close()
	got, err := newTestClient(srv.URL, srv.Client()).IssueHistories(context.Background(), []string{"10007", "10008"})
	if err != nil || len(got) != 1 || len(got[0].Entries) != 2 || got[0].Entries[0].ID != "1" || got[0].Resolution != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestReadingClockAccountAndComments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/api/2/serverInfo":
			_, _ = io.WriteString(w, `{"serverTime":"2020-03-31T16:43:50.000+1100","serverTimeZone":"Australia/Sydney"}`)
		case r.URL.Path == "/rest/api/2/myself":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/rest/api/2/status":
			_, _ = io.WriteString(w, `[{"id":"10","statusCategory":{"key":"done"}}]`)
		case strings.HasSuffix(r.URL.Path, "/comment"):
			_, _ = io.WriteString(w, `{"comments":[{"id":"71","body":"x","created":"2026-12-22T09:00:00.000+0000","updated":"2026-12-22T09:00:00.000+0000","jsdPublic":false}]}`)
		}
	}))
	defer srv.Close()
	c := newTestClient(srv.URL, srv.Client())
	ctx := context.Background()
	if at, err := c.ServerTime(ctx); err != nil || !at.Equal(time.Date(2020, 3, 31, 5, 43, 50, 0, time.UTC)) {
		t.Fatalf("server time %s %v", at, err)
	}
	var us *httpsec.UpstreamStatusError
	if _, err := c.Myself(ctx); !errors.As(err, &us) || us.Status != http.StatusUnauthorized {
		t.Fatalf("a refused login: %v", err)
	}
	if cats, err := c.StatusCategories(ctx); err != nil || cats["10"] != "done" {
		t.Fatalf("%v %v", cats, err)
	}
	if cs, err := c.IssueComments(ctx, "10007", 100); err != nil || len(cs) != 1 || cs[0].JSDPublic == nil || *cs[0].JSDPublic {
		t.Fatalf("%+v %v", cs, err)
	}
}

func TestRetryAfter(t *testing.T) {
	h := func(v string) http.Header { return http.Header{"Retry-After": []string{v}} }
	for v, want := range map[string]time.Duration{"17": 17 * time.Second, "7200": 2 * time.Hour, "9999999": 24 * time.Hour, "": 30 * time.Second, "soon": 30 * time.Second} {
		if got := retryAfter(h(v)); got != want {
			t.Errorf("%q = %s, want %s", v, got, want)
		}
	}
	if got := retryAfter(h(time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat))); got < 80*time.Second || got > 91*time.Second {
		t.Errorf("a date = %s", got)
	}
}
