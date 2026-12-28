package proxypool

import (
	"context"
	"fmt"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	pooldom "github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// ReachNoticeStore reads what the notice about unanswered pools needs.
type ReachNoticeStore interface {
	// ClaimUnansweredPools marks up to limit pools, across organizations,
	// that a sensor uses, nobody answered for and nobody was told about,
	// and returns them. Two callers never get the same pool.
	ClaimUnansweredPools(ctx context.Context, limit int) ([]pooldom.UnansweredPool, error)
	// PoolEditors lists the organization's active people who may change
	// its proxy pools.
	PoolEditors(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InAppNotifier sends an in-app notice to one person.
type InAppNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// EnableReachNotices wires the notice about pools nobody answered for.
func (s *Service) EnableReachNotices(store ReachNoticeStore, n InAppNotifier) {
	s.reach, s.inApp = store, n
}

// NotifyUnanswered tells the people who may change proxy pools, once for each
// pool, that sensors use a pool and nobody said where it leads. It answers how
// many pools it told somebody about. The pool also shows the question, so a
// notice that fails is not sent again.
func (s *Service) NotifyUnanswered(ctx context.Context, limit int) (int, error) {
	if s.reach == nil || s.inApp == nil {
		return 0, nil
	}
	due, err := s.reach.ClaimUnansweredPools(ctx, limit)
	if err != nil {
		return 0, err
	}
	told := 0
	for _, p := range due {
		people, err := s.reach.PoolEditors(ctx, p.TenantID)
		if err != nil {
			s.logger.Warn("proxy pool notice: list people", "pool_id", p.ID.String(), "error", logger.SanitizeError(err))
			continue
		}
		sent := false
		for _, uid := range people {
			if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
				TenantID: p.TenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
				NotificationType: notificationdom.TypeSystemAlert,
				Title:            "Where does this proxy pool lead?",
				Body: fmt.Sprintf("%s the proxy pool %q. Say whether it goes out to the internet or into your network. Until then it carries every target, as before.",
					notifymsg.Counted(p.Sensors, "sensor uses", "sensors use"), p.Name),
				Message:      notificationdom.Msg("sensor.proxy_reach", "pool", p.Name, "count", p.Sensors),
				Severity:     notificationdom.SeverityMedium,
				ResourceType: "proxy_pool",
				ResourceID:   &p.ID,
				URL:          "/settings/scanning/proxies",
			}); err != nil {
				s.logger.Warn("proxy pool notice", "pool_id", p.ID.String(), "error", logger.SanitizeError(err))
				continue
			}
			sent = true
		}
		if sent {
			told++
		}
	}
	return told, nil
}
