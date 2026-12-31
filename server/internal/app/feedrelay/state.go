package feedrelay

// The one state of the vulnerability data the console shows (docs/rfcs/
// RFC-142-feed-relay.md, "The state the console shows"). The server picks
// it; the console only words it. stateOf is pure: the first matching row
// wins.

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	dom "github.com/openctemio/openctem/server/pkg/domain/feedrelay"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The states, top to bottom.
const (
	StateOff               = "off"
	StateOfflineFolder     = "offline_folder"
	StateAttention         = "attention"
	StateApplying          = "applying"
	StateDownloading       = "downloading"
	StateMachineNoInternet = "machine_no_internet"
	StateMachineOffline    = "machine_offline"
	StateUpToDate          = "up_to_date"
	StateMachineUnusable   = "machine_unusable"
	StateConnected         = "connected"
	StateSensorReady       = "sensor_ready"
	StateWaiting           = "waiting"
	StateLoading           = "loading"
	StateNeedsMachine      = "needs_machine"
	StateStarting          = "starting"
)

// Why a relay sensor cannot be used (StateMachineUnusable). In
// StateAttention the reason is the error code of the refused data.
const (
	ReasonOutdated     = "outdated"
	ReasonNoSigningKey = "no_signing_key"
	ReasonTurnedOff    = "turned_off"
	ReasonPaused       = "paused"
	ReasonLimit        = "limit"
	ReasonUnknown      = "unknown"
)

// Progress of the state in hand.
type Progress struct {
	// Phase is "download" (unit "bytes") or "apply" (unit "chunks").
	Phase string
	Done  int64
	Total int64
	Unit  string
}

// SensorRef names the sensor a state is about.
type SensorRef struct {
	ID   string
	Name string
}

// State is the one state of the vulnerability data.
type State struct {
	State  string
	Reason string
	Sensor *SensorRef
	// Progress is set while bytes or chunks move and the total is known.
	Progress *Progress
	// WaitingUntil is when the pending relay token expires (StateWaiting).
	WaitingUntil *time.Time
	// NextAttemptAt is when the platform or the relay tries again after a
	// failure (nil when unknown or at once).
	NextAttemptAt *time.Time
}

// relayView is a relay sensor as the state sees it.
type relayView struct {
	ref SensorRef
	// seen: it reported in the last relayOffline.
	seen bool
}

// stateInput is everything the state is picked from.
type stateInput struct {
	now      time.Time
	relay    bool // relay mode
	feed     vulnfeed.Delivery
	ageLimit time.Duration
	// refused is the code of relayed data the platform (or the signer)
	// refused in the newest failed cycle not followed by an import.
	refused string
	// downloading is the open round that holds files.
	downloading *Progress
	// noInternet: the newest failed cycle of the relay reached no origin.
	noInternet bool
	// relays are the designated relay sensors.
	relays []relayView
	// unusable is a host-added relay that cannot be used, with why.
	unusable       *SensorRef
	unusableReason string
	// ready is a platform sensor that could relay now.
	ready         *SensorRef
	waitingUntil  *time.Time
	nextAttemptAt *time.Time
}

// stateOf picks the state: the groups are asked top to bottom and the first
// matching row wins.
func stateOf(in stateInput) State {
	var seen, first *SensorRef
	for i := range in.relays {
		if first == nil {
			first = &in.relays[i].ref
		}
		if seen == nil && in.relays[i].seen {
			seen = &in.relays[i].ref
		}
	}
	machine := seen
	if machine == nil {
		machine = first
	}
	if st, ok := blockedState(in, machine); ok {
		return st
	}
	if st, ok := movingState(in, machine, seen, first); ok {
		return st
	}
	if st, ok := dataState(in, machine, seen); ok {
		return st
	}
	return helpState(in)
}

// blockedState: nothing is loaded, or what arrived was refused.
func blockedState(in stateInput, machine *SensorRef) (State, bool) {
	f := in.feed
	switch {
	case !f.Enabled:
		return State{State: StateOff}, true
	case f.Folder:
		return State{State: StateOfflineFolder}, true
	case !f.FailingSince.IsZero() && f.Code != "" && !feedstatus.Unreachable(f.Code):
		return State{State: StateAttention, Reason: f.Code, NextAttemptAt: in.nextAttemptAt}, true
	case in.relay && in.refused != "":
		return State{State: StateAttention, Reason: in.refused, Sensor: machine, NextAttemptAt: in.nextAttemptAt}, true
	}
	return State{}, false
}

// movingState: data is moving, or the relay cannot move it.
func movingState(in stateInput, machine, seen, first *SensorRef) (State, bool) {
	f := in.feed
	switch {
	case f.Running && f.ChunksTotal > 0:
		return State{State: StateApplying, Progress: &Progress{Phase: "apply",
			Done: int64(f.ChunksDone), Total: int64(f.ChunksTotal), Unit: "chunks"}}, true
	case !in.relay:
		return State{}, false
	case in.downloading != nil:
		return State{State: StateDownloading, Sensor: machine, Progress: in.downloading}, true
	case in.noInternet && seen != nil:
		return State{State: StateMachineNoInternet, Sensor: seen, NextAttemptAt: in.nextAttemptAt}, true
	case first != nil && seen == nil:
		return State{State: StateMachineOffline, Sensor: first}, true
	}
	return State{}, false
}

// dataState: the data is current or old, and the relay that serves it.
func dataState(in stateInput, machine, seen *SensorRef) (State, bool) {
	f := in.feed
	stale := !f.PublishedAt.IsZero() && in.ageLimit > 0 && in.now.Sub(f.PublishedAt) > in.ageLimit
	switch {
	case f.FailingSince.IsZero() && !f.PublishedAt.IsZero() && !stale:
		return State{State: StateUpToDate}, true
	case stale && f.FailingSince.IsZero():
		return State{State: StateAttention, Reason: feedstatus.CodeSourceStale, Sensor: machine}, true
	case in.unusable != nil:
		return State{State: StateMachineUnusable, Reason: in.unusableReason, Sensor: in.unusable}, true
	case in.relay && seen != nil:
		return State{State: StateConnected, Sensor: seen}, true
	}
	return State{}, false
}

// helpState: what would get the data here.
func helpState(in stateInput) State {
	f := in.feed
	reachFailure := !f.FailingSince.IsZero() && feedstatus.Unreachable(f.Code)
	switch {
	case !in.relay && reachFailure && in.ready != nil:
		return State{State: StateSensorReady, Sensor: in.ready, NextAttemptAt: in.nextAttemptAt}
	case in.relay && in.ready != nil:
		return State{State: StateSensorReady, Sensor: in.ready}
	case in.waitingUntil != nil:
		return State{State: StateWaiting, WaitingUntil: in.waitingUntil}
	case !in.relay && f.Running:
		return State{State: StateLoading}
	case in.relay || reachFailure:
		return State{State: StateNeedsMachine, NextAttemptAt: in.nextAttemptAt}
	}
	return State{State: StateStarting}
}

// unusableReason says why a relay sensor cannot be used ("" when it can, or
// when it is too new to tell).
func (s *Service) unusableReason(sn *sensor.Sensor) string {
	if sn.Status != sensor.SensorStatusActive {
		return ReasonPaused
	}
	if sn.HasCapability(Capability) || s.awaitingReport(sn) {
		return ""
	}
	switch CandidateReason(sn) {
	case CandidateVersionTooOld:
		return ReasonOutdated
	case CandidateNoSigningKey:
		return ReasonNoSigningKey
	case CandidateRelayOff:
		return ReasonTurnedOff
	}
	return ReasonUnknown
}

func (s *Service) seen(sn *sensor.Sensor, now time.Time) bool {
	return sn != nil && sn.LastSeenAt != nil && now.Sub(*sn.LastSeenAt) <= relayOffline
}

// platformSensor reads a sensor, only a platform one.
func (s *Service) platformSensor(ctx context.Context, raw string) *sensor.Sensor {
	id, err := shared.IDFromString(raw)
	if err != nil {
		return nil
	}
	sn, err := s.sensors.GetByID(ctx, id)
	if err != nil || sn == nil || !sn.IsShared() || sn.TenantID != nil {
		return nil
	}
	return sn
}

// State reads what the state is picked from. ok is false on a platform that
// has no vulnerability feed here.
func (s *Service) State(ctx context.Context, st Status, candidates []Candidate) (State, bool, error) {
	if s.direct == nil {
		return State{}, false, nil
	}
	d, err := s.direct.Delivery(ctx)
	if err != nil {
		return State{}, false, err
	}
	m, _, err := s.setting.Get(ctx)
	if err != nil {
		return State{}, false, err
	}
	now := s.cfg.Now()
	in := stateInput{now: now, relay: st.Settings.Mode == ModeRelay, feed: d, ageLimit: feedstatus.StaleAfterVulnfeed}
	if s.cfg.AgeLimit != nil {
		in.ageLimit = s.cfg.AgeLimit(ctx)
	}
	for _, rs := range st.Sensors {
		if rs.Sensor != nil {
			in.relays = append(in.relays, relayView{ref: SensorRef{ID: rs.ID, Name: rs.Sensor.Name}, seen: s.seen(rs.Sensor, now)})
		}
	}
	if err := s.roundState(ctx, &in); err != nil {
		return State{}, false, err
	}
	if !in.relay && !d.FailingSince.IsZero() && !d.LastAttempt.IsZero() {
		wait := vulnfeed.RunInterval
		if d.LastSuccess.IsZero() && !feedstatus.Refused(d.Code) {
			wait = vulnfeed.FirstRetry
		}
		in.nextAttemptAt = future(d.LastAttempt.Add(wait), now)
	}
	s.unusableRelay(ctx, m, &in)
	for _, c := range candidates {
		if c.Reason == "" && s.seen(c.Sensor, now) && !c.Sensor.WorkRefused() &&
			(!in.relay || !slices.Contains(m.SensorIDs, c.Sensor.ID.String())) {
			in.ready = &SensorRef{ID: c.Sensor.ID.String(), Name: c.Sensor.Name}
			break
		}
	}
	return stateOf(in), true, nil
}

// roundState reads the relay rounds of the vulnerability feed.
func (s *Service) roundState(ctx context.Context, in *stateInput) error {
	const feed = dom.FeedVulnFeed
	if _, ok := s.feeds[feed]; !ok || !in.relay {
		return nil
	}
	last, err := s.repo.Latest(ctx, feed)
	if err != nil {
		return err
	}
	if last != nil && isFileRound(last) && last.Status == dom.StatusOpen && last.DeliveredBytes > 0 {
		if total := last.WantedBytes(); total > 0 {
			in.downloading = &Progress{Phase: "download", Done: min(last.DeliveredBytes, total), Total: total, Unit: "bytes"}
		}
	}
	if last != nil && last.Status == dom.StatusRefused {
		in.refused = dom.CodeSensorRefused
		return nil
	}
	failed, err := s.repo.LatestFailed(ctx, feed)
	if err != nil || failed == nil {
		return err
	}
	imported, err := s.repo.LatestOfPhase(ctx, feed, dom.PhaseImported)
	if err != nil {
		return err
	}
	if imported != nil && !failed.CreatedAt.After(imported.CreatedAt) {
		return nil
	}
	switch failed.ErrorCode {
	case dom.CodeSignerRefused, dom.CodeSensorRefused, dom.CodeVerifyFailed, dom.CodePinMismatch,
		dom.CodeRollbackRefused, dom.CodeImportFailed, dom.CodePlanFailed, dom.CodeSpoolFull:
		in.refused = failed.ErrorCode
	case dom.CodeNothingDelivered:
		in.noInternet = strings.HasPrefix(failed.ErrorDetail, detailUnreachable)
	}
	if last != nil && last.Status != dom.StatusOpen {
		in.nextAttemptAt = future(failed.CreatedAt.Add(min(s.feeds[feed].Interval(), 10*time.Minute)), in.now)
	}
	return nil
}

// unusableRelay finds a relay added on the platform host that cannot be
// used, and the pending relay token nobody enrolled with.
func (s *Service) unusableRelay(ctx context.Context, m feedSetting, in *stateInput) {
	set := func(sn *sensor.Sensor, reason string) {
		if sn != nil && reason != "" && in.unusable == nil && (reason == ReasonPaused || reason == ReasonLimit || s.seen(sn, in.now)) {
			in.unusable, in.unusableReason = &SensorRef{ID: sn.ID.String(), Name: sn.Name}, reason
		}
	}
	for _, h := range m.HostRelays {
		if sn := s.platformSensor(ctx, h.SensorID); sn != nil {
			set(sn, s.unusableReason(sn))
		}
	}
	for _, t := range pendingTokens(m) {
		tok, err := shared.IDFromString(t.ID)
		if err != nil {
			continue
		}
		id, err := s.repo.BootstrapSensor(ctx, tok)
		switch {
		case err != nil:
		case id != nil:
			if sn := s.platformSensor(ctx, id.String()); sn != nil {
				set(sn, s.unusableReason(sn))
			}
		case t.ExpiresAt.After(in.now) && (in.waitingUntil == nil || t.ExpiresAt.After(*in.waitingUntil)):
			until := t.ExpiresAt
			in.waitingUntil = &until
		}
	}
	for _, raw := range m.OverLimit {
		set(s.platformSensor(ctx, raw), ReasonLimit)
	}
}

func future(t, now time.Time) *time.Time {
	if !t.After(now) {
		return nil
	}
	return &t
}
