package jira

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type searchClient struct {
	linkClient
	asked    []string
	projects []string
	calls    int
	result   []IssueRef
	err      error
}

func (c *searchClient) SearchIssues(_ context.Context, text string, projects []string, _ int) ([]IssueRef, error) {
	c.calls++
	c.asked = append(c.asked, text)
	c.projects = projects
	return c.result, c.err
}

func newSearchService(c *searchClient) *SyncService {
	s := NewSyncService(nil, c, logger.NewNop())
	configured(s)
	return s
}

func TestSearchIssues_OnlyTheProjectsUsedForTickets(t *testing.T) {
	c := &searchClient{result: []IssueRef{
		{Key: "SEC-1", Summary: "a"}, {Key: "MAP-2", Summary: "b"},
		{Key: "HIDDEN-3", Summary: "must not be shown"},
	}}
	s := newSearchService(c)
	got, err := s.SearchIssues(context.Background(), shared.NewID(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.projects, ",") != "MAP,NEW,SEC" {
		t.Fatalf("projects asked = %v, want the default project, routes and mappings", c.projects)
	}
	if len(got) != 2 || got[0].Key != "SEC-1" || got[1].Key != "MAP-2" {
		t.Fatalf("got %+v: an issue of another project must be dropped even if the site returned it", got)
	}
}

func TestSearchIssues_ExactKeyOutsideTheProjectsLooksLikeNoIssue(t *testing.T) {
	// The site is asked only within the used projects, so a key elsewhere
	// answers like a key that does not exist: an empty list, no error.
	c := &searchClient{}
	s := newSearchService(c)
	got, err := s.SearchIssues(context.Background(), shared.NewID(), "HIDDEN-3")
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v err %v", got, err)
	}
	for _, p := range c.projects {
		if p == "HIDDEN" {
			t.Fatal("the project of the typed key must not be added to the search")
		}
	}
}

func TestSearchIssues_NoProjectsUsedNoSearch(t *testing.T) {
	c := &searchClient{result: []IssueRef{{Key: "SEC-1"}}}
	s := NewSyncService(nil, c, logger.NewNop())
	m := DefaultMappingConfig()
	m.DefaultProjectKey = ""
	s.SetMappingResolver(fixedMapping(m))
	got, err := s.SearchIssues(context.Background(), shared.NewID(), "x")
	if err != nil || len(got) != 0 || c.calls != 0 {
		t.Fatalf("got %+v err %v calls %d", got, err, c.calls)
	}
}

func TestSearchIssues_FailureIsSaidInPlainWords(t *testing.T) {
	cases := map[int]string{
		http.StatusGone:            "does not support",
		http.StatusUnauthorized:    "refused",
		http.StatusTooManyRequests: "limiting",
		http.StatusBadGateway:      "could not be searched",
	}
	for status, want := range cases {
		c := &searchClient{err: &httpsec.UpstreamStatusError{Provider: "jira", Status: status}}
		_, err := newSearchService(c).SearchIssues(context.Background(), shared.NewID(), "x")
		var refused *TrackerRefusedError
		if !errors.As(err, &refused) || errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), want) {
			t.Fatalf("status %d: err = %v, want a plain sentence with %q", status, err, want)
		}
		if strings.Contains(err.Error(), "HTTP") || strings.Contains(err.Error(), "jira returned") {
			t.Fatalf("status %d: the sentence names the transport: %v", status, err)
		}
	}
}

type failingFinder struct {
	recordingClient
	err error
}

func (f *failingFinder) FindIssuesByMarker(context.Context, IssueMarker) ([]MarkedIssue, error) {
	return nil, f.err
}

// A tracker that refuses the look-up before a create must not end as an
// internal error for the person who pressed the button: a plain sentence
// with what to do, the cause kept for retry decisions.
func TestFindMarked_TrackerRefusalIsAPlainSentenceNotAnInternalError(t *testing.T) {
	cause := &httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusGone}
	s := NewSyncService(nil, nil, logger.NewNop())
	m := &IssueMarker{Object: shared.NewID().String(), Kind: MarkerKindFinding, Integration: shared.NewID().String()}
	_, err := s.findMarked(context.Background(), &failingFinder{err: cause}, m, "SEC", nil)
	var refused *TrackerRefusedError
	if !errors.As(err, &refused) || errors.Is(err, shared.ErrValidation) || errors.Is(err, shared.ErrInternal) {
		t.Fatalf("err = %v, want the tracker's refusal, which is neither the person's mistake nor an internal error", err)
	}
	var us *httpsec.UpstreamStatusError
	if !errors.As(err, &us) || us.Status != http.StatusGone {
		t.Fatalf("the cause must stay visible to retry logic: %v", err)
	}
	if !strings.Contains(err.Error(), "update OpenCTEM") || strings.Contains(err.Error(), "HTTP 410") {
		t.Fatalf("not a plain sentence: %v", err)
	}

	// A failure that is not the tracker's answer is left as it was.
	plain := errors.New("database down")
	_, err = s.findMarked(context.Background(), &failingFinder{err: plain}, m, "SEC", nil)
	var refused2 *TrackerRefusedError
	if errors.As(err, &refused2) || !errors.Is(err, plain) {
		t.Fatalf("a non-tracker failure must not be reworded: %v", err)
	}
}

// An outage, a refused account or a rate limit of the tracker is the
// tracker's state, never the person's mistake: it must not read as an
// invalid destination, and a rate limit keeps its Retry-After for the job
// runner.
func TestTrackerRefusal_IsNotAnInvalidDestination(t *testing.T) {
	for _, cause := range []error{
		&httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusServiceUnavailable},
		&httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusUnauthorized},
		&httpsec.UpstreamStatusError{Provider: "jira", Status: http.StatusTooManyRequests},
		&RetryAfterError{After: 45 * time.Second},
	} {
		err := trackerRefusal(fmt.Errorf("create jira ticket: %w", cause))
		if got := failureCode(err); got != "tracker_error" {
			t.Errorf("failureCode(%v) = %q, want tracker_error", cause, got)
		}
		if errors.Is(err, shared.ErrValidation) {
			t.Errorf("%v: a tracker refusal must not be a validation error", cause)
		}
	}
	err := trackerRefusal(&RetryAfterError{After: 45 * time.Second})
	var ra *RetryAfterError
	if !errors.As(err, &ra) || ra.After != 45*time.Second {
		t.Fatalf("Retry-After must stay reachable: %v", err)
	}
	if !strings.Contains(err.Error(), "limiting") {
		t.Fatalf("a rate limit is worded as one: %v", err)
	}
	// What is the person's mistake stays so.
	if failureCode(fmt.Errorf("%w: bad project", shared.ErrValidation)) != "invalid_destination" {
		t.Fatal("a validation error is still an invalid destination")
	}
}
