package jira

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/retest"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// announceTo runs a real announcement through the real comment path and
// returns the comment the tracker received, as a reader sees it: without the
// backslashes of the wiki encoding, which would hide a leaked value from a
// plain text comparison.
func announceTo(t *testing.T, f *vulnerability.Finding, detail string) string {
	t.Helper()
	c := &recordingClient{}
	repo := &stubFindingRepo{finding: f}
	s := newSync(repo, c)
	s.SetMappingResolver(stubMappingResolver{mapping: enabledMapping()})
	retest.NewChangeAnnouncer(repo, s, nil, logger.NewNop()).Announce(context.Background(), retest.Change{
		TenantID: f.TenantID(), FindingID: f.ID(), Kind: retest.ChangeFixRejected, Source: "retest", Detail: detail,
	})
	if len(c.comments) != 1 {
		t.Fatalf("comments = %q", c.comments)
	}
	return strings.ReplaceAll(c.comments[0], `\`, "")
}

// linkedFinding is a finding of the given source that already has a ticket.
func linkedFinding(t *testing.T, source vulnerability.FindingSource, title string) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, title)
	if err != nil {
		t.Fatal(err)
	}
	f.SetTitle(title)
	f.AddWorkItemURI("https://x.atlassian.net/browse/SEC-7")
	return f
}

// A check result comment follows the content rules of the ticket itself.
func TestAnnounce_CommentFollowsTheContentRules(t *testing.T) {
	const detail = "matched row 7 for a@example.com"

	t.Run("data exposure", func(t *testing.T) {
		f := linkedFinding(t, vulnerability.FindingSourceDAST, "Customer list exposes a@example.com")
		if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
			t.Fatal(err)
		}
		got := announceTo(t, f, detail)
		if strings.Contains(got, "a@example.com") || strings.Contains(got, "Customer list") || strings.Contains(got, "matched row") {
			t.Errorf("comment carries the finding's text:\n%s", got)
		}
		if !strings.Contains(got, "Data exposure finding") || !strings.Contains(got, "Fix did not hold") {
			t.Errorf("comment does not say what happened:\n%s", got)
		}
	})

	t.Run("secret", func(t *testing.T) {
		f := linkedFinding(t, vulnerability.FindingSourceSecret, "AWS key in config.yaml")
		got := announceTo(t, f, "still valid for account build-bot")
		if strings.Contains(got, "build-bot") || !strings.Contains(got, "AWS key in config.yaml") {
			t.Errorf("comment:\n%s", got)
		}
	})

	t.Run("full content keeps the detail", func(t *testing.T) {
		f := linkedFinding(t, vulnerability.FindingSourceDAST, "Exposed admin panel")
		if got := announceTo(t, f, "template matched again"); !strings.Contains(got, "template matched again") {
			t.Errorf("comment lost its reason:\n%s", got)
		}
	})
}

// Secrets are removed from a comment whoever wrote its text.
func TestCommentOnFinding_RemovesSecrets(t *testing.T) {
	const token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	f := linkedFinding(t, vulnerability.FindingSourceDAST, "Exposed admin panel")
	if got := announceTo(t, f, "request sent Authorization: Bearer "+token+" and matched"); strings.Contains(got, token) {
		t.Errorf("comment carries the token:\n%s", got)
	}
}

func TestTicketDescription_LocationCarriesNoRequestData(t *testing.T) {
	f := linkedFinding(t, vulnerability.FindingSourceDAST, "Exposed admin panel")
	if err := f.SetDataExposureRisk(vulnerability.DataExposureRiskHigh); err != nil {
		t.Fatal(err)
	}
	f.SetLocation("https://app.example.com/u?mail=a@example.com", 0, 0, 0, 0)
	if got := ticketDescription(f, ticketing.DataFlowSection{}); strings.Contains(got, "mail") || strings.Contains(got, "a@example.com") || !strings.Contains(got, "app.example.com/u") {
		t.Errorf("description:\n%s", got)
	}
}
