package jira

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ticketing"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestJira_LinkBesideASecret(t *testing.T) {
	finding := func(text string) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle("title")
		f.SetDescription(text)
		return f
	}
	s := &SyncService{}
	linksample.Check(t, func(text string) string { return ticketDescription(finding(text), ticketing.DataFlowSection{}) })
	linksample.Check(t, jiraCommentBody)
	linksample.Check(t, MaskTrackerText)
	linksample.Check(t, func(text string) string {
		f := finding("d")
		f.SetTitle(text)
		return ticketSummary(f, "asset")
	})
	linksample.Check(t, func(text string) string { return taskIssueSummary(ticketing.TaskText{Title: text}) })
	linksample.Check(t, func(text string) string {
		return s.taskIssueDescription(&remediation.Task{}, ticketing.TaskText{Title: "t", Description: text}, time.UTC)
	})
}
