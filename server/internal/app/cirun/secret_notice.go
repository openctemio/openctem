package cirun

// One notice per scan for the new secrets of a repository, instead of a task
// per secret. It carries the repository's name and the count, and nothing
// else about a secret: not its value, type, rule, file, line, branch or
// author. It leaves the platform over the organization's channels. It links to
// the repository's secret findings, where each reader sees what their own
// rights allow.
//
// The notice and its channel event are about the repository asset, so the
// rules that keep an asset of a private program from people and channels
// apply to them.

import (
	"context"
	"fmt"
	"math"
	"net/url"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Who a repository notice was addressed to.
const (
	RepositoryAlertOwner  = "owner"
	RepositoryAlertAdmins = "administrators"
	RepositoryAlertNobody = "nobody"
)

// repositoryResource is the resource and aggregate type of the notice: the
// repository asset, which the inbox, the push and the channel delivery each
// check before showing it.
const repositoryResource = "asset"

// secretFoundCode is the notice's message code.
const secretFoundCode = "ci.secret_found"

// RepositoryOwners lists the active members behind a repository's primary
// owner: the person, or every member of the group.
type RepositoryOwners interface {
	ActivePrimaryOwnerIDs(ctx context.Context, tenantID, assetID shared.ID) ([]shared.ID, error)
}

// NoticeRecipients lists who can really receive a notice: active members, not
// expired, who have not muted it and may see what it is about
// (postgres.NotificationRepository).
type NoticeRecipients interface {
	ListRecipients(ctx context.Context, n *notificationdom.Notification) ([]shared.ID, error)
}

// RepositoryAlerter sends an alert about one repository to its primary owner,
// or to the administrators when no owner can receive it, and to the
// organization's channels. It returns who was addressed and how many people.
type RepositoryAlerter interface {
	AlertRepository(ctx context.Context, tenantID, assetID shared.ID, a AdminAlert) (string, int)
}

// SetSecretNotices sets who hears about the new secrets of a scan.
func (s *Service) SetSecretNotices(n RepositoryAlerter) { s.secretNotices = n }

// noticeNewSecrets sends the scan's one notice of n new secrets.
func (s *Service) noticeNewSecrets(ctx context.Context, run *cirun.Run, n int) {
	if n <= 0 {
		return
	}
	who, people := RepositoryAlertNobody, 0
	if s.secretNotices != nil {
		who, people = s.secretNotices.AlertRepository(ctx, run.TenantID, run.RepositoryAssetID, secretFoundAlert(run, n))
	}
	if people == 0 {
		s.log.Warn("ci run: new secrets, nobody to notify in the application", "run_id", run.ID.String(), "count", n)
	}
	s.logAudit(ctx, run.TenantID, Actor{Email: ciActor(cirun.Claims{Provider: run.Provider, Actor: run.Actor})},
		auditapp.NewSuccessEvent(auditdom.ActionCIRunSecretsFound, auditdom.ResourceTypeCIRun, run.ID.String()).
			WithResourceName(run.Repository).
			WithMessage(fmt.Sprintf("A CI run on %s found %s", run.Repository, notifymsg.Counted(n, "new secret", "new secrets"))).
			WithMetadata("count", n).WithMetadata("notified", who).WithMetadata("people", people))
}

// secretFoundAlert is the notice of n new secrets in the run's repository.
func secretFoundAlert(run *cirun.Run, n int) AdminAlert {
	title, body := secretFoundText(run.Repository, n)
	id := run.RepositoryAssetID
	return AdminAlert{
		EventType: string(integration.EventTypeCISecretFound),
		Severity:  notificationdom.SeverityHigh,
		Title:     title,
		Body:      body,
		Message:   notificationdom.Msg(secretFoundCode, metaRepository, run.Repository, "count", n),
		URL:       "/findings?asset_id=" + url.QueryEscape(id.String()) + "&finding_type=secret",
		Aggregate: repositoryResource, AggregateID: &id,
		Metadata:  map[string]any{metaRepository: run.Repository, "count": n},
		ListMerge: mergeSecretNotices,
	}
}

// secretFoundText is the English title and body of the notice.
func secretFoundText(repository string, n int) (title, body string) {
	found := notifymsg.Counted(n, "new secret", "new secrets")
	return fmt.Sprintf("%s in %s", found, repository),
		fmt.Sprintf("A CI scan found %s in %s. Open the findings, then rotate each secret: removing it from the code does not revoke it.",
			found, repository)
}

// mergeSecretNotices adds a later scan's count to the person's unread notice
// of the same repository, so scans that follow each other make one notice.
func mergeSecretNotices(existing, incoming *notificationdom.Message) (*notificationdom.Message, string, string, error) {
	if existing == nil || incoming == nil || existing.Code != secretFoundCode || incoming.Code != secretFoundCode {
		return nil, "", "", fmt.Errorf("%w: not the same notice", shared.ErrValidation)
	}
	repository, _ := incoming.Params[metaRepository].(string)
	n := messageCount(existing) + messageCount(incoming)
	title, body := secretFoundText(repository, n)
	return notificationdom.Msg(secretFoundCode, metaRepository, repository, "count", n), title, body, nil
}

// messageCount reads the count of a message, a float64 once it was stored.
func messageCount(m *notificationdom.Message) int {
	switch v := m.Params["count"].(type) {
	case int:
		return v
	case float64:
		if v >= 0 && v <= math.MaxInt32 {
			return int(v)
		}
	}
	return 0
}

// AlertRepository implements RepositoryAlerter. The repository's primary owner
// is told; when nobody behind that ownership can receive it (none set, not
// active, expired, an empty or inactive team, no access to the repository,
// muted), the administrators and organization owners who can. The channels
// get it either way.
func (n *AdminAlerts) AlertRepository(ctx context.Context, tenantID, assetID shared.ID, a AdminAlert) (string, int) {
	can := n.receivable(ctx, tenantID, a)
	who := RepositoryAlertOwner
	var ids []shared.ID
	if n.owners != nil {
		owners, err := n.owners.ActivePrimaryOwnerIDs(ctx, tenantID, assetID)
		if err != nil {
			n.log.Warn("ci repository alert: primary owner", "error", logger.SanitizeError(err))
		}
		ids = can(owners)
	}
	if len(ids) == 0 {
		who, ids = RepositoryAlertAdmins, can(n.adminIDs(ctx, tenantID))
	}
	if len(ids) == 0 {
		who = RepositoryAlertNobody
	}
	n.notifyPeople(ctx, tenantID, ids, a)
	n.enqueue(ctx, tenantID, a)
	return who, len(ids)
}

// receivable returns a filter keeping the people of a list who can receive the
// alert. Without a way to tell, or when it fails, it keeps everybody: the
// inbox applies the same rules again when the notice is read.
func (n *AdminAlerts) receivable(ctx context.Context, tenantID shared.ID, a AdminAlert) func([]shared.ID) []shared.ID {
	everybody := func(ids []shared.ID) []shared.ID { return ids }
	if n.readers == nil {
		return everybody
	}
	readers, err := n.readers.ListRecipients(ctx, notificationdom.NewNotification(notificationdom.NotificationParams{
		TenantID: tenantID, Audience: notificationdom.AudienceAll, NotificationType: notificationdom.TypeCISecurity,
		Severity: a.Severity, ResourceType: a.Aggregate, ResourceID: a.AggregateID,
	}))
	if err != nil {
		n.log.Warn("ci repository alert: who can receive it", "error", logger.SanitizeError(err))
		return everybody
	}
	can := make(map[shared.ID]bool, len(readers))
	for _, id := range readers {
		can[id] = true
	}
	return func(ids []shared.ID) []shared.ID {
		var out []shared.ID
		for _, id := range ids {
			if can[id] {
				out = append(out, id)
			}
		}
		return out
	}
}
