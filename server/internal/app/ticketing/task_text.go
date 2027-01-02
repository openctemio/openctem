package ticketing

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// TaskText is what a tracker may receive of a remediation task's own text
// (the renderer still redacts and encodes it).
type TaskText struct {
	Title       string
	Action      string
	Description string
}

// OutboundTaskText is a task's text for a tracker. A task's text is often
// copied from its findings, so when one of members (every finding of the
// task, whoever looks at it) is a secret or a data exposure finding, the
// text follows their rule: a title that is a copy of a data exposure
// finding's becomes the generic one, and secrets and personal data are
// masked in the rest. What a person wrote stays otherwise as it is. Without
// such a finding nothing changes.
func OutboundTaskText(t *remediation.Task, members []*vulnerability.Finding) TaskText {
	out := TaskText{Title: OutboundTaskTitle(t.Title, members), Action: OutboundTaskTitle(t.ActionTitle, members), Description: t.Description}
	if restricted(members) {
		out.Description = maskText(t.Description)
	}
	return out
}

// OutboundTaskTitle is OutboundTaskText for a title alone.
func OutboundTaskTitle(title string, members []*vulnerability.Finding) string {
	if !restricted(members) {
		return title
	}
	for _, f := range members {
		if FindingContent(f) == ContentPersonalData && (sameText(title, f.Title()) || sameText(title, pentesttext.Message(f))) {
			return PersonalDataTitle
		}
	}
	return maskText(title)
}

// restricted reports whether a finding's full text may not leave.
func restricted(findings []*vulnerability.Finding) bool {
	for _, f := range findings {
		if FindingContent(f) != ContentFull {
			return true
		}
	}
	return false
}

func maskText(s string) string { return safetext.MaskPersonal(safetext.RedactSecrets(s)) }

// sameText compares two titles without regard to case and spacing.
func sameText(a, b string) bool {
	a, b = strings.Join(strings.Fields(a), " "), strings.Join(strings.Fields(b), " ")
	return a != "" && strings.EqualFold(a, b)
}
