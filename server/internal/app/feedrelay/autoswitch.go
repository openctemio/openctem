package feedrelay

// The switch to the relay (docs/rfcs/RFC-142-feed-relay.md, "Switching
// without the console"): a platform that cannot reach the vulnerability feed
// itself, and has a relay sensor added with a token issued on the platform
// host, starts getting the feed through that sensor. It switches one way
// only (direct to relay), never against an administrator's later choice, and
// only for failures to reach the feed: a file that was fetched and refused
// is never fetched another way.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ActionRelayAutoSwitched is the admin audit action of the switch to relay
// delivery made by the system (critical).
const ActionRelayAutoSwitched = "platform.feed_delivery_auto_relay"

// directFailingFor is how long a feed that worked before must have been
// failing before the delivery switches.
const directFailingFor = 6 * time.Hour

// HostRelay records that a designated sensor was added with a relay token
// issued on the platform host, and when that token was issued.
type HostRelay struct {
	SensorID string    `json:"sensor_id"`
	TokenID  string    `json:"token_id"`
	IssuedAt time.Time `json:"issued_at"`
}

// DirectDelivery reports how getting the vulnerability feed went
// (*vulnfeed.Importer).
type DirectDelivery interface {
	Delivery(ctx context.Context) (vulnfeed.Delivery, error)
}

// SetDirectDelivery enables the switch to the relay (nil: never switch).
func (s *Service) SetDirectDelivery(d DirectDelivery) { s.direct = d }

// cannotReach: the platform never got the feed and its last try could not
// reach it, or it has not reached it for directFailingFor. A feed that worked
// before does not count an error answer: the publisher is reached, and the
// relay would get the same answer. For a feed that never worked it may be a
// filtering proxy.
func cannotReach(d vulnfeed.Delivery, now time.Time) bool {
	if !d.Enabled || !feedstatus.Unreachable(d.Code) || d.FailingSince.IsZero() {
		return false
	}
	if d.LastSuccess.IsZero() {
		return true
	}
	return d.Code != feedstatus.CodeHTTPStatus && now.Sub(d.FailingSince) > directFailingFor
}

// recordHostRelay keeps the origin of a designated sensor. A token without
// an issue time (issued by an earlier release) records nothing: whether an
// administrator chose direct after it cannot be told.
func recordHostRelay(m *feedSetting, sensorID string, t RelayToken) {
	if t.IssuedAt.IsZero() {
		return
	}
	m.HostRelays = slices.DeleteFunc(m.HostRelays, func(h HostRelay) bool { return h.SensorID == sensorID })
	m.HostRelays = append(m.HostRelays, HostRelay{SensorID: sensorID, TokenID: t.ID, IssuedAt: t.IssuedAt.UTC()})
}

// designatedOnly drops the origin of sensors that are no longer designated.
func designatedOnly(list []HostRelay, ids []string) []HostRelay {
	return slices.DeleteFunc(slices.Clone(list), func(h HostRelay) bool { return !slices.Contains(ids, h.SensorID) })
}

// autoSwitch moves a direct delivery to the relay when every condition
// holds. It writes with a compare-and-swap on the version it read before it
// looked at the feed: an administrator's save in between wins.
func (s *Service) autoSwitch(ctx context.Context, now time.Time) {
	if s.direct == nil || s.cfg.Locked != "" {
		return
	}
	m, _, err := s.setting.Get(ctx)
	if err != nil || m.Mode == ModeRelay || len(m.HostRelays) == 0 {
		return
	}
	m, meta, err := s.setting.Fresh(ctx)
	if err != nil || m.Mode == ModeRelay {
		return
	}
	d, err := s.direct.Delivery(ctx)
	if err != nil {
		s.logger.Warn("feed relay: read the feed delivery state", "error", logger.SanitizeError(err))
		return
	}
	if !cannotReach(d, now) {
		return
	}
	relay, name := s.readyHostRelay(ctx, m, now)
	if relay == nil {
		return
	}
	next := m
	next.Mode = ModeRelay
	if _, err := s.setting.Put(ctx, next, meta.Version, shared.ID{}); err != nil {
		if !errors.Is(err, platformsetting.ErrVersionConflict) {
			s.logger.Warn("feed relay: switch to the relay", "error", logger.SanitizeError(err))
		}
		return
	}
	s.logger.Warn("feed relay: the platform cannot reach the vulnerability feed: switched to relay delivery",
		"sensor_id", relay.SensorID, "token_id", relay.TokenID, "error_code", d.Code)
	s.auditSwitch(ctx, *relay, d.Code)
	s.send(ctx, "auto_relay", false, "Feed delivery switched to relay", fmt.Sprintf(
		"<p>The platform could not reach the vulnerability feed (%s), so it now gets the feed through the relay sensor <b>%s</b>, added with a token issued on the platform host.</p>"+
			"<p>To go back, choose direct delivery under Feed delivery in the console. The platform will not switch again for this sensor's token.</p>",
		html.EscapeString(d.Code), html.EscapeString(name)))
}

// readyHostRelay is the newest host-added relay that can take over now: its
// token was issued after the last choice an administrator saved, it is
// designated, eligible, seen recently and accepting work.
func (s *Service) readyHostRelay(ctx context.Context, m feedSetting, now time.Time) (*HostRelay, string) {
	list := slices.Clone(m.HostRelays)
	slices.SortStableFunc(list, func(a, b HostRelay) int { return b.IssuedAt.Compare(a.IssuedAt) })
	for _, h := range list {
		if !slices.Contains(m.SensorIDs, h.SensorID) || (!m.ChosenAt.IsZero() && !h.IssuedAt.After(m.ChosenAt)) {
			continue
		}
		id, err := shared.IDFromString(h.SensorID)
		if err != nil {
			continue
		}
		sn, err := s.sensors.GetByID(ctx, id)
		if err != nil || !eligible(sn) || sn.IsPaused(now) || sn.WorkRefused() || sn.LastSeenAt == nil || now.Sub(*sn.LastSeenAt) > relayOffline {
			continue
		}
		return &h, sn.Name
	}
	return nil, ""
}

func (s *Service) auditSwitch(ctx context.Context, relay HostRelay, code string) {
	if s.audit == nil {
		return
	}
	entry := admin.NewAuditLogBuilder(nil, ActionRelayAutoSwitched).
		Resource("platform_setting", nil, ModeKey).
		Request("SYSTEM", "feed relay: the platform cannot reach the feed", map[string]any{
			"sensor_id": relay.SensorID, "token_id": relay.TokenID, "error_code": code,
			"previous_mode": ModeDirect, "mode": ModeRelay,
		}).Critical().Build()
	entry.AdminEmail = "system"
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Create(actx, entry); err != nil {
		s.logger.Error("feed relay: audit the switch to the relay", "error", logger.SanitizeError(err))
	}
}
