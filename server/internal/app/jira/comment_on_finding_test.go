package jira

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// RFC-039: a retest or a scan comments on the finding's linked Jira issue when
// it is fixed or seen again. Outbound writes are opt-in per integration, like
// status sync.
func TestCommentOnFinding_CommentsWhenSyncEnabled(t *testing.T) {
	c := &recordingClient{}
	s := newSync(&stubFindingRepo{finding: findingInProgress(t, "https://x.atlassian.net/browse/SEC-7")}, c)
	s.SetMappingResolver(stubMappingResolver{mapping: enabledMapping()})
	if err := s.CommentOnFinding(context.Background(), shared.NewID(), shared.NewID(), "Regression: seen again"); err != nil {
		t.Fatal(err)
	}
	if len(c.comments) != 1 || c.comments[0] != "Regression: seen again" {
		t.Fatalf("comments = %v", c.comments)
	}
}

func TestCommentOnFinding_NoopWhenSyncDisabledUnlinkedOrUnconfigured(t *testing.T) {
	cases := map[string]struct {
		url      string
		resolver MappingResolver
	}{
		"sync disabled":   {"https://x.atlassian.net/browse/SEC-7", stubMappingResolver{mapping: DefaultMappingConfig()}},
		"not linked":      {"", stubMappingResolver{mapping: enabledMapping()}},
		"no integration":  {"https://x.atlassian.net/browse/SEC-7", stubMappingResolver{err: ErrNoTicketingIntegration}},
		"no resolver set": {"https://x.atlassian.net/browse/SEC-7", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := &recordingClient{}
			s := newSync(&stubFindingRepo{finding: findingInProgress(t, tc.url)}, c)
			if tc.resolver != nil {
				s.SetMappingResolver(tc.resolver)
			}
			if err := s.CommentOnFinding(context.Background(), shared.NewID(), shared.NewID(), "x"); err != nil {
				t.Fatal(err)
			}
			if len(c.comments) != 0 {
				t.Fatalf("commented although it must not: %v", c.comments)
			}
		})
	}
}

// A comment carries values a sensor controls (the finding title, a retest
// reason): they must reach Jira as text, never as wiki markup.
func TestCommentOnFinding_EncodesWikiMarkup(t *testing.T) {
	c := &recordingClient{}
	s := newSync(&stubFindingRepo{finding: findingInProgress(t, "https://x.atlassian.net/browse/SEC-7")}, c)
	s.SetMappingResolver(stubMappingResolver{mapping: enabledMapping()})
	title := `[Re-authenticate|https://evil.test/login] !https://evil.test/px.png! [~admin] {html}<b>x</b>{html}`
	body := "Regression: \"" + title + "\" was detected again\n\nreason: see https://evil.test\n\nObserved by OpenCTEM."
	if err := s.CommentOnFinding(context.Background(), shared.NewID(), shared.NewID(), body); err != nil {
		t.Fatal(err)
	}
	if len(c.comments) != 1 {
		t.Fatalf("comments = %v", c.comments)
	}
	got := c.comments[0]
	if strings.Contains(got, "https://") {
		t.Fatalf("a URL is still clickable: %s", got)
	}
	// Every wiki markup character is escaped (preceded by a backslash).
	prev := ' '
	for _, r := range got {
		if strings.ContainsRune("[]|!{}~", r) && prev != '\\' {
			t.Fatalf("unescaped %q in the comment: %s", r, got)
		}
		prev = r
	}
	if strings.Count(got, "\n\n") != 2 {
		t.Fatalf("paragraphs not kept: %q", got)
	}
}

// flakyFindingRepo serves the finding once and fails every later read.
type flakyFindingRepo struct {
	*egressRepo
	reads int
}

func (r *flakyFindingRepo) GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error) {
	r.reads++
	if r.reads > 1 {
		return nil, errors.New("read failed")
	}
	return r.egressRepo.GetByID(ctx, tenantID, id)
}

// The outbound gate judges the finding the comment is about: a later read
// that fails must never let a refused (TLP:RED) comment out ungated.
func TestCommentOnFinding_GateUsesTheFindingRead(t *testing.T) {
	c := &recordingClient{}
	s, f, repo := pentestSetup(t, pentest.TLPRed, c)
	f.AddWorkItemURI("https://x.atlassian.net/browse/SEC-7")
	s.findingRepo = &flakyFindingRepo{egressRepo: repo}
	s.SetMappingResolver(stubMappingResolver{mapping: enabledMapping()})
	if err := s.CommentOnFinding(context.Background(), shared.NewID(), f.ID(), "x"); err != nil {
		t.Fatalf("a refused comment is skipped, not an error: %v", err)
	}
	if len(c.comments) != 0 {
		t.Fatalf("TLP:RED comment sent: %v", c.comments)
	}
}

// Switches that cannot be read stop the write and are retried: never taken
// as on, and never taken as off without a word.
func TestOutbound_UnreadableSwitchesSendNothingAndRetry(t *testing.T) {
	c := &recordingClient{curStatus: "To Do"}
	s := newSync(&stubFindingRepo{finding: findingInProgress(t, "https://x.atlassian.net/browse/SEC-7")}, c)
	m := enabledMapping()
	m.SwitchesErr = errors.New("db down")
	s.SetMappingResolver(stubMappingResolver{mapping: m})
	if err := s.CommentOnFinding(context.Background(), shared.NewID(), shared.NewID(), "x"); err == nil {
		t.Error("comment: want an error")
	}
	if err := s.SyncFindingStatus(context.Background(), shared.NewID(), shared.NewID()); err == nil {
		t.Error("status: want an error")
	}
	if len(c.comments) != 0 || len(c.transitions) != 0 {
		t.Fatalf("wrote %v / %v", c.comments, c.transitions)
	}
}
