package tenablesc

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ConnectorManagers lists the organization's people who may manage its
// connectors (*postgres.ScopeActorRepository).
type ConnectorManagers interface {
	ConnectorManagers(ctx context.Context, tenantID shared.ID) ([]scopedom.Approver, error)
}

// InAppNotifier sends an in-app notice to one person.
type InAppNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// SetStoppedNotice wires the notice that a connection stopped syncing.
func (s *Service) SetStoppedNotice(m ConnectorManagers, n InAppNotifier) {
	s.managers, s.inApp = m, n
}

// connectorPage is where the organization's connections are reconnected.
const connectorPage = "/settings/integrations/scanners"

// claimStoppedNotice marks on intg that its connection stopped, and says
// whether this is news: it worked before and nobody was told since. A later
// successful sync clears the mark. The caller stores the integration before
// telling, so a notice is never repeated.
func (s *Service) claimStoppedNotice(intg *integration.Integration) bool {
	state := readState(intg)
	if state.LastSuccessfulSync == nil || state.StoppedNoticeAt != nil {
		return false
	}
	now := s.now().UTC()
	state.StoppedNoticeAt = &now
	writeState(intg, state)
	return true
}

// tellStopped tells the organization's connector managers that the connection
// stopped. The text is fixed: it never carries the reason, which can depend on
// other organizations of the installation, nor an address or a name. Best
// effort: the connection also shows why.
func (s *Service) tellStopped(ctx context.Context, intg *integration.Integration) {
	if s.managers == nil || s.inApp == nil {
		return
	}
	tenantID, id := intg.TenantID(), intg.ID()
	people, err := s.managers.ConnectorManagers(ctx, tenantID)
	if err != nil {
		s.logger.Warn("stopped connection notice: list people", "integration_id", id.String(), "error", logger.SanitizeError(err))
		return
	}
	for _, p := range people {
		uid, err := shared.IDFromString(p.UserID)
		if err != nil {
			continue
		}
		if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeSystemAlert,
			Title:            "Tenable.sc stopped syncing",
			Body:             "Open to see how to reconnect.",
			Message:          notificationdom.Msg("connector.sync_stopped"),
			Severity:         notificationdom.SeverityHigh,
			ResourceType:     "integration",
			ResourceID:       &id,
			URL:              connectorPage,
		}); err != nil {
			s.logger.Warn("stopped connection notice", "integration_id", id.String(), "error", logger.SanitizeError(err))
		}
	}
}
