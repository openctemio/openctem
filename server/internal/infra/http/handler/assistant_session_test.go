package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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

// The console names the filter fields it may send (page-filter-fields.ts): the
// same as the server takes, so the panel says truly what is not used.
func TestPageFilterFields_TheConsoleKnowsThem(t *testing.T) {
	src, err := os.ReadFile("../../../../../web/src/features/assistant/lib/page-filter-fields.ts")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, f := range vulnerability.FindingFields.Fields() {
		if PageFilterField(f) {
			want = append(want, f.Name)
		}
	}
	slices.Sort(want)
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^  '([a-z0-9_]+)',$`).FindAllStringSubmatch(string(src), -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Errorf("page-filter-fields.ts lists\n%q\nthe server takes\n%q", got, want)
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
