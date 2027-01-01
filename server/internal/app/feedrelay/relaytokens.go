package feedrelay

// Relay tokens (docs/rfcs/RFC-142-feed-relay.md, "Adding a relay sensor"):
// an instance enrollment token issued on the platform host for a relay
// sensor (bootstrap-admin sensor-token -feed-relay) is recorded in the feed
// delivery setting. The sensor that enrolls with it is designated as a relay
// once it is an active platform sensor that reports feed.relay@1, while
// fewer than MaxRelays sensors are designated; past the limit it stays
// enrolled and undesignated, and the console says so. Each designation
// writes a critical admin audit row with the reason the token was issued
// for.
//
// Only an operator with the host's database credentials and the API's
// encryption key can record a relay token: no API route writes one. The
// token itself stays the pairing service's single-use, short-lived,
// keyed-hash token; this file stores only its id, expiry and reason.

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ActionRelayDesignated is the admin audit action of a relay sensor
// designated on enrollment (critical).
const ActionRelayDesignated = "platform.feed_relay_sensor_designated"

// ActionRelayTokenIssued is the admin audit action of a relay token
// recorded by the platform host's tool (high).
const ActionRelayTokenIssued = "platform.feed_relay_token_issued"

const (
	// maxRelayTokens bounds the pending list; the oldest entry goes first.
	maxRelayTokens = 20
	// maxOverLimit bounds the over-limit notice.
	maxOverLimit = 10
	// enrollGrace: a token nobody enrolled with is dropped this long after
	// it expired (a pairing started before expiry may complete later).
	enrollGrace = time.Hour
	// eligibleGrace: a sensor that enrolled but never became an active
	// platform sensor reporting feed.relay@1 is given up this long after
	// its token expired.
	eligibleGrace = 24 * time.Hour
	maxReasonLen  = 120
)

// RelayToken is a pending relay token: the instance enrollment token's id,
// its expiry and the reason it was issued for (audited on designation).
type RelayToken struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason,omitempty"`
	// IssuedAt is zero for a token issued by an earlier release.
	IssuedAt time.Time `json:"issued_at,omitzero"`
}

// pendingTokens returns the relay tokens, the legacy bootstrap token
// included (no expiry: it is kept until its sensor is designated).
func pendingTokens(m feedSetting) []RelayToken {
	out := make([]RelayToken, 0, len(m.RelayTokens)+1)
	if m.BootstrapToken != "" && !slices.ContainsFunc(m.RelayTokens, func(t RelayToken) bool { return t.ID == m.BootstrapToken }) {
		out = append(out, RelayToken{ID: m.BootstrapToken, Reason: "bundled sensor of the install"})
	}
	return append(out, m.RelayTokens...)
}

// RegisterRelayToken records a relay token in the feed delivery setting.
// When the setting was never written and the vulnerability feed was never
// delivered (a new installation) it is created in relay mode; when the feed
// was delivered before, the installation reaches it, and the setting is
// created in direct mode. An existing setting keeps its mode and designated
// sensors. It reports whether it seeded relay mode.
func RegisterRelayToken(ctx context.Context, settings platformsetting.Repository, tok RelayToken, delivered bool, now time.Time) (bool, error) {
	if _, err := shared.IDFromString(tok.ID); err != nil {
		return false, ErrInvalid
	}
	tok.Reason = printable(tok.Reason, maxReasonLen)
	tok.IssuedAt = now.UTC()
	store := consolesetting.NewStore[feedSetting](settings, ModeKey)
	store.SetClock(func() time.Time { return now })
	for range 5 {
		m, meta, err := store.Fresh(ctx)
		if err != nil {
			return false, err
		}
		seed := !meta.Stored && !delivered
		switch {
		case seed:
			m = feedSetting{Mode: ModeRelay}
		case !meta.Stored:
			m = feedSetting{Mode: ModeDirect}
		}
		list := pendingTokens(m)
		if slices.ContainsFunc(list, func(t RelayToken) bool { return t.ID == tok.ID }) {
			return false, nil
		}
		list = append(list, tok)
		if len(list) > maxRelayTokens {
			list = list[len(list)-maxRelayTokens:]
		}
		m.BootstrapToken, m.RelayTokens = "", list
		_, err = store.Put(ctx, m, meta.Version, shared.ID{})
		if errors.Is(err, platformsetting.ErrVersionConflict) {
			continue
		}
		return err == nil && seed, err
	}
	return false, platformsetting.ErrVersionConflict
}

// SetAudit sets where the system's own changes are audited.
func (s *Service) SetAudit(a admin.AuditLogRepository) { s.audit = a }

// designation is one sensor designated by designatePending.
type designation struct {
	sensorID, tokenID, reason string
}

// designatePending designates the sensors that enrolled with a relay token
// and can relay, up to MaxRelays; past the limit the sensor is recorded in
// OverLimit. Tokens nobody enrolled with are dropped after their grace. It
// writes only when something changed (a compare-and-swap: a concurrent
// administrator's save wins and the next tick retries).
func (s *Service) designatePending(ctx context.Context, now time.Time) {
	m, _, err := s.setting.Get(ctx)
	if err != nil || len(pendingTokens(m)) == 0 {
		return
	}
	m, meta, err := s.setting.Fresh(ctx)
	if err != nil {
		return
	}
	pending := pendingTokens(m)
	// Everything the setting holds is carried over: an administrator's
	// choice and the origin of the relays included.
	next := m
	next.SensorIDs, next.OverLimit = slices.Clone(m.SensorIDs), slices.Clone(m.OverLimit)
	next.HostRelays = slices.Clone(m.HostRelays)
	next.BootstrapToken, next.RelayTokens = "", nil
	// Converting a legacy bootstrap token alone is no change: a write
	// restarts the offline alert's grace.
	changed := false
	var done []designation
	var over []string
	for _, t := range pending {
		keep, d, o := s.resolveToken(ctx, t, &next, now)
		switch {
		case keep:
			next.RelayTokens = append(next.RelayTokens, t)
			continue
		case d != nil:
			done = append(done, *d)
		case o != "":
			over = append(over, o)
		}
		changed = true
	}
	if !changed {
		return
	}
	next.HostRelays = designatedOnly(next.HostRelays, next.SensorIDs)
	if _, err := s.setting.Put(ctx, next, meta.Version, shared.ID{}); err != nil {
		s.logger.Warn("feed relay: designate relay sensors", "error", logger.SanitizeError(err))
		return
	}
	for _, d := range done {
		s.logger.Info("feed relay: relay sensor designated on enrollment", "sensor_id", d.sensorID, "token_id", d.tokenID)
		s.auditDesignation(ctx, d, next.SensorIDs)
	}
	for _, id := range over {
		s.logger.Warn("feed relay: relay sensor enrolled but not designated: the relay limit is reached",
			"sensor_id", id, "max_relays", MaxRelays)
	}
}

// resolveToken decides one pending token: keep it (its sensor has not
// enrolled or cannot relay yet, within the grace), designate its sensor
// (appended to next.SensorIDs), record it over the limit, or drop it.
func (s *Service) resolveToken(ctx context.Context, t RelayToken, next *feedSetting, now time.Time) (bool, *designation, string) {
	tok, err := shared.IDFromString(t.ID)
	if err != nil {
		return false, nil, ""
	}
	past := func(grace time.Duration) bool { return !t.ExpiresAt.IsZero() && now.After(t.ExpiresAt.Add(grace)) }
	id, err := s.repo.BootstrapSensor(ctx, tok)
	if err != nil {
		return true, nil, ""
	}
	if id == nil {
		if past(enrollGrace) {
			s.logger.Info("feed relay: relay token expired unused", "token_id", t.ID)
			return false, nil, ""
		}
		return true, nil, ""
	}
	sn, err := s.sensors.GetByID(ctx, *id)
	// eligible: an active platform (instance, no tenant) sensor that
	// reports feed.relay@1. An organization's sensor never relays.
	ok := false
	if err == nil {
		ok, err = s.mayRelay(ctx, sn)
	}
	if err != nil || !ok {
		if past(eligibleGrace) {
			s.logger.Warn("feed relay: the sensor of a relay token never became a relay", "token_id", t.ID, "sensor_id", id.String())
			return false, nil, ""
		}
		return true, nil, ""
	}
	sid := id.String()
	if slices.Contains(next.SensorIDs, sid) {
		recordHostRelay(next, sid, t)
		return false, nil, ""
	}
	if len(next.SensorIDs) >= MaxRelays {
		// A retired or deleted relay gives up its place.
		next.SensorIDs = slices.DeleteFunc(next.SensorIDs, func(r string) bool {
			rid, err := shared.IDFromString(r)
			if err != nil {
				return true
			}
			gone, err := s.gone(ctx, rid)
			return err == nil && gone
		})
	}
	if len(next.SensorIDs) >= MaxRelays {
		if !slices.Contains(next.OverLimit, sid) {
			next.OverLimit = append(next.OverLimit, sid)
			if len(next.OverLimit) > maxOverLimit {
				next.OverLimit = next.OverLimit[len(next.OverLimit)-maxOverLimit:]
			}
		}
		return false, nil, sid
	}
	next.SensorIDs = append(next.SensorIDs, sid)
	recordHostRelay(next, sid, t)
	next.OverLimit = slices.DeleteFunc(next.OverLimit, func(o string) bool { return o == sid })
	return false, &designation{sensorID: sid, tokenID: t.ID, reason: t.Reason}, ""
}

// auditDesignation writes the critical admin audit row of a designation.
func (s *Service) auditDesignation(ctx context.Context, d designation, all []string) {
	if s.audit == nil {
		return
	}
	reason := d.reason
	if reason == "" {
		reason = "relay token issued on the platform host"
	}
	entry := admin.NewAuditLogBuilder(nil, ActionRelayDesignated).
		Resource("platform_setting", nil, ModeKey).
		Request("SYSTEM", "feed relay: relay token enrollment", map[string]any{
			"sensor_id": d.sensorID, "token_id": d.tokenID, "reason": reason, "sensor_ids": all,
		}).Critical().Build()
	entry.AdminEmail = "bootstrap"
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Create(actx, entry); err != nil {
		s.logger.Error("feed relay: audit the designation", "sensor_id", d.sensorID, "error", logger.SanitizeError(err))
	}
}
