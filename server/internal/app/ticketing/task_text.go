package ticketing

import (
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// TaskText is what a tracker may receive of a remediation task's own text.
type TaskText struct {
	Title       string
	Action      string
	Description string
}

// OutboundTaskText is a task's text for a tracker.
func OutboundTaskText(t *remediation.Task, _ []*vulnerability.Finding) TaskText {
	return TaskText{Title: t.Title, Action: t.ActionTitle, Description: t.Description}
}

// OutboundTaskTitle is the title of a task for a tracker.
func OutboundTaskTitle(title string, _ []*vulnerability.Finding) string { return title }
