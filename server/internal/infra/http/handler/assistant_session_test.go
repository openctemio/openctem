package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A person who lost access to many records still opens the conversation: what
// the lists do not return is asked for one by one only so many times, and the
// rest counts as not theirs to read.
func TestPersonSession_ManyClosedRecordsAreABoundedNumberOfReads(t *testing.T) {
	lists, singles := 0, 0
	s := &personSession{read: func(_ context.Context, target string) (json.RawMessage, error) {
		if strings.Contains(target, "?") {
			lists++
			return json.RawMessage(`{"data":[]}`), nil
		}
		singles++
		return nil, shared.ErrNotFound
	}}
	refs := make([]assistantapp.Ref, 1000)
	for i := range refs {
		refs[i] = assistantapp.Ref{Type: assistantapp.RefFinding, ID: fmt.Sprintf("cccccccc-0000-4000-8000-%012d", i)}
	}
	got, err := s.Records(context.Background(), refs)
	if err != nil || len(got) != 0 {
		t.Fatalf("records %d, %v", len(got), err)
	}
	if lists != 20 || singles != maxSingleReads {
		t.Errorf("%d list reads and %d single reads, want 20 and %d", lists, singles, maxSingleReads)
	}
}

// Scenario 28: a source's title, severity and asset are the record's own.
func TestPersonSession_ASourceCarriesTheRecordsOwnFacts(t *testing.T) {
	const id = "cccccccc-0000-4000-8000-000000000001"
	row := `{"id":"` + id + `","title":"Outdated TLS","display_title":"Outdated TLS on web-01","severity":"high","sla_deadline":"2027-01-05T10:00:00Z","asset":{"id":"x","name":"web-01"}}`
	for _, tc := range []struct{ name, list, one string }{{"from the list", `{"data":[` + row + `]}`, ""}, {"by itself", `{"data":[]}`, row}} {
		t.Run(tc.name, func(t *testing.T) {
			s := &personSession{read: func(_ context.Context, target string) (json.RawMessage, error) {
				if strings.Contains(target, "?") {
					return json.RawMessage(tc.list), nil
				}
				return json.RawMessage(tc.one), nil
			}}
			ref := assistantapp.Ref{Type: assistantapp.RefFinding, ID: id}
			got, err := s.Records(context.Background(), []assistantapp.Ref{ref})
			want := assistantapp.Record{Label: "Outdated TLS", Href: "/findings/" + id, Severity: "high", Asset: "web-01", Due: time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC)}
			if err != nil || got[ref] != want {
				t.Fatalf("%+v, %v; want %+v", got[ref], err, want)
			}
		})
	}
}

// Text a person typed is refused in every place a filter can hold it, also when
// nothing is sent by the console today.
func TestPageFilter_RefusesText(t *testing.T) {
	for _, q := range []string{"q=x", "severity=high&q=x", "asset_name=web", "tool_name=x", "file_path_contains=x", "cve_id=CVE-2024-1", "nonsense=1", "severity=worst", "%zz"} {
		if got, err := pageFilter(q); err == nil {
			t.Errorf("%s: accepted as %q", q, got)
		}
	}
	got, err := pageFilter("state=open&severity=high,critical&sort=-severity&page=3")
	if err != nil || got != "severity=high,critical; state=open" {
		t.Errorf("%q %v", got, err)
	}
}

// Scenario 33: the page fills in its own defaults, so the link says what the
// counted list left open. Without it, "3 resolved" opened a list of open ones.
func TestFindingsPage_SaysWhatThePageWouldAssume(t *testing.T) {
	for _, tc := range []struct{ list, want string }{
		{"informational=false&practice_not=compliance&state=open", "informational=false&practice_not=compliance&state=open"},
		{"practice_not=compliance&severity=high&state=open", "practice_not=compliance&severity=high&state=open"},
		{"practice_not=compliance&status=resolved", "informational=true&practice_not=compliance&state=all&status=resolved"},
		{"compliance_result=fail&state=open", "compliance_result=fail&informational=true&practice=all&state=open"},
		{"practice=compliance&severity=high&state=open", "practice=compliance&severity=high&state=open"},
		{"informational=true&practice_not=compliance&state=open", "practice_not=compliance&severity=info&state=open"},
		{"informational=false&practice_not=compliance&severity=high&state=open", "practice_not=compliance&severity=high&state=open"},
		// The page has no such list.
		{"informational=false&practice_not=compliance&severity=high,info&state=open", ""},
		{"informational=true&practice_not=compliance&severity=high&state=open", ""},
		{"practice=aspm,infra&severity=high&state=open", ""},
		{"practice_not=cloud&severity=high&state=open", ""},
	} {
		q, err := url.ParseQuery(tc.list)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := url.QueryUnescape(strings.TrimPrefix(findingsPage(q), "/findings?")); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.list, got, tc.want)
		}
		if got := q.Encode(); strings.Contains(got, "all") {
			t.Errorf("%s was changed to %s", tc.list, got)
		}
	}
}

// The page hides pentest findings still being written, so a count with them has
// no link.
func TestPersonSession_TheListIsCountedAsThePageShowsIt(t *testing.T) {
	for _, tc := range []struct {
		name, query, extra string
		total              int
		want               string
	}{
		{"same number", "practice_not=compliance&severity=high&state=open", "&status_not=draft,in_review", 3, "/findings?practice_not=compliance&severity=high&state=open"},
		{"another number", "practice_not=compliance&severity=high&state=open", "&status_not=draft,in_review", 2, ""},
		{"a status is named", "practice_not=compliance&severity=high&state=all&status=draft", "", 3, "/findings?practice_not=compliance&severity=high&state=all&status=draft"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked string
			s := &personSession{read: func(_ context.Context, target string) (json.RawMessage, error) {
				asked, _ = url.QueryUnescape(target)
				return json.RawMessage(fmt.Sprintf(`{"total":%d}`, tc.total)), nil
			}}
			if got := s.sameList(context.Background(), `{"total":3,"console_list":"`+tc.query+`"}`); got != tc.want {
				t.Errorf("link %q, want %q", got, tc.want)
			}
			if (tc.extra != "") != strings.Contains(asked, "status_not=draft,in_review") {
				t.Errorf("asked %s", asked)
			}
		})
	}
}
