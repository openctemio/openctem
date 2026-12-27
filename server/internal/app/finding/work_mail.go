package finding

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// WorkMailer queues e-mails about people's own work (*workmail.Service).
type WorkMailer interface {
	Tell(ctx context.Context, ev workmail.Event)
}

// SetWorkMail wires the e-mails about assignments, decisions, verified or
// rejected fixes and regressions (nil: none).
func (s *VulnerabilityService) SetWorkMail(m WorkMailer) { s.workMail = m }

// mailAbout queues an e-mail to one person about findings. kind "" is an
// event nobody is e-mailed about.
func (s *VulnerabilityService) mailAbout(ctx context.Context, tenantID shared.ID, kind workmail.Kind, typ string, severity vulnerability.Severity,
	user shared.ID, actor *shared.ID, findings ...shared.ID,
) {
	if s.workMail == nil || kind == "" {
		return
	}
	s.workMail.Tell(ctx, workmail.Event{TenantID: tenantID, Kind: kind, Item: participation.ItemFinding, ItemIDs: findings,
		UserIDs: []shared.ID{user}, ActorID: actor, Type: typ, Severity: severity.String()})
}

// mailKindOf is what a status move means to the person whose fix it is: only
// a verdict on a claimed fix is worth an e-mail.
func mailKindOf(from, to vulnerability.FindingStatus) workmail.Kind {
	if from != vulnerability.FindingStatusFixApplied {
		return ""
	}
	switch to {
	case vulnerability.FindingStatusResolved:
		return workmail.KindFixVerified
	case vulnerability.FindingStatusInProgress:
		return workmail.KindFixRejected
	}
	return ""
}
