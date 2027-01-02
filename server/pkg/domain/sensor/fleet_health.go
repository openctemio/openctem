package sensor

import (
	"fmt"
	"slices"
	"time"
)

// State is a sensor's operational state as one value, for the fleet view. It
// combines the admin status, the heartbeat age and the problems a heartbeating
// sensor reports, so every client shows the same answer to "can this sensor
// take work right now, and if not, why". Computed on read (AssessHealth); it
// is never stored.
type State string

const (
	// StateOnline: heartbeat within the online window, nothing wrong.
	StateOnline State = "online"
	// StateDegraded: heartbeating, but something needs attention (see the
	// health reasons): results piling up, an expiring key, an unsupported
	// version, no scan tools, or an error the sensor reported.
	StateDegraded State = "degraded"
	// StateRefused: heartbeating, but the platform refuses everything else it
	// sends (Sensor.WorkRefused). Takes no work. The API answers it as stale
	// with work_refused beside it (State.Published).
	StateRefused State = "refused"
	// StateLate: past its heartbeat deadline and grace (liveness.go). Still
	// takes work; nobody is notified.
	StateLate State = "late"
	// StateStale: well past its deadline. Takes no new work and its pending
	// pinned work is released; nobody is notified yet.
	StateStale State = "stale"
	// StateOffline: past the offline step of the ladder and convicted by the
	// health checker (or past the heartbeat timeout).
	StateOffline State = "offline"
	// StateIdle: a one-shot (CI) sensor between runs. It only connects while
	// it runs, so a missing heartbeat is normal, not an outage.
	StateIdle State = "idle"
	// StateNeverConnected: created, but no heartbeat yet.
	StateNeverConnected State = "never_connected"
	// StateDisabled: an admin disabled it; it cannot authenticate.
	StateDisabled State = "disabled"
	// StateRevoked: access revoked for good.
	StateRevoked State = "revoked"
)

// Published is the state as the API answers it. A client may know only the
// states of its own release (a console a version behind looks each one up in a
// table), so a refused sensor is answered as stale, the known state of a
// heartbeating sensor that takes no new work, and work_refused says the rest.
func (st State) Published() State {
	if st == StateRefused {
		return StateStale
	}
	return st
}

// AllStates lists every published state, in ladder order (for stable breakdowns).
func AllStates() []State {
	return []State{
		StateOnline, StateDegraded, StateLate, StateStale, StateOffline,
		StateIdle, StateNeverConnected, StateDisabled, StateRevoked,
	}
}

// HealthReasonCode identifies one problem. Clients map codes to their own
// wording and fix actions; Message is a plain-English fallback.
type HealthReasonCode string

const (
	ReasonOutboxBacklog      HealthReasonCode = "outbox_backlog"
	ReasonOutboxDeadLetters  HealthReasonCode = "outbox_dead_letters"
	ReasonOutboxEvicted      HealthReasonCode = "outbox_evicted"
	ReasonKeyExpired         HealthReasonCode = "key_expired"
	ReasonKeyExpiring        HealthReasonCode = "key_expiring"
	ReasonIdentityCloned     HealthReasonCode = "identity_cloned"
	ReasonVersionUnsupported HealthReasonCode = "version_unsupported"
	ReasonSDKAdvisory        HealthReasonCode = "sdk_advisory"
	ReasonSDKUnsupported     HealthReasonCode = "sdk_unsupported"
	ReasonNoTools            HealthReasonCode = "no_tools"
	ReasonErrorReported      HealthReasonCode = "error_reported"
	ReasonHeartbeatLate      HealthReasonCode = "heartbeat_late"
	ReasonControlSlow        HealthReasonCode = "control_slow"
	// Config report reasons (config_report.go): a setup check failed or
	// needs attention, or the stored report no longer matches the sensor.
	ReasonConfigCheckFailed  HealthReasonCode = "config_check_failed"
	ReasonConfigCheckWarning HealthReasonCode = "config_check_warning"
	ReasonConfigReportStale  HealthReasonCode = "config_report_stale"
	// ReasonStoppedClaiming: the sensor's local store is full (storage, disk
	// or unacknowledged results) and it claims no new jobs (local_store.go).
	ReasonStoppedClaiming HealthReasonCode = "stopped_claiming"
	// ReasonWorkRefused: the platform refuses the sensor's work (StateRefused).
	ReasonWorkRefused HealthReasonCode = "work_refused"
)

// Reason severities.
const (
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// HealthReason is one problem found on a sensor.
type HealthReason struct {
	Code     HealthReasonCode
	Severity string
	Message  string
}

// Defaults for HealthPolicy.
const (
	// DefaultOnlineWindow is the online window at the default 30s idle
	// interval: the interval plus the ladder's 10s grace.
	DefaultOnlineWindow = 40 * time.Second
	// DefaultOfflineAfter matches WORKER_HEARTBEAT_TIMEOUT's default.
	DefaultOfflineAfter = 5 * time.Minute
	// DefaultKeyExpiryWarning: warn a week before a key stops working.
	DefaultKeyExpiryWarning = 7 * 24 * time.Hour
	// outboxBacklogAge: results older than this are "stuck" (the same
	// threshold as OutboxStats.Warning).
	outboxBacklogAge = 3600
)

// HealthPolicy holds the thresholds AssessHealth uses.
type HealthPolicy struct {
	// OnlineWindow is how long after its last heartbeat a sensor on the idle
	// interval stays online (interval + grace). Informational, for the stats
	// response: each sensor is judged against its own deadline (liveness.go).
	OnlineWindow time.Duration
	// OfflineAfter (WORKER_HEARTBEAT_TIMEOUT) is the backstop: a sensor past
	// the ladder's offline step that the health checker has not convicted
	// (it holds convictions while the platform is slow) shows stale until
	// its last heartbeat is this old, then offline.
	OfflineAfter time.Duration
	// KeyExpiryWarning: an API key expiring within this is reported.
	KeyExpiryWarning time.Duration
	// Products maps a product token to its release line: the sensor
	// product catalog (versions.yaml with the releases learned from the
	// release feed) plus, per organization, the release lines it records
	// for its own products. A sensor is judged against its own product's
	// line (BuildInfo.ProductID); a product not listed (a custom sensor
	// without release information) gets no version verdict, only the SDK
	// and protocol compatibility.
	Products map[string]ReleaseLine
	// SDKLatestVersion is the newest SDK release (versions.yaml sdk.latest);
	// empty = not configured. Informational: a sensor built with an older
	// SDK is "outdated", with no health effect.
	SDKLatestVersion string
	// SDKMinVersion is the oldest SDK release the platform supports
	// (versions.yaml sdk.min; "" = none). A heartbeating sensor built with an
	// older sdk-go is degraded (sdk_unsupported), whatever its product.
	SDKMinVersion string
	// SDKAdvisories are SDK releases with a published security advisory
	// (versions.yaml sdk.advisories). A heartbeating sensor built with one
	// is degraded with a warning.
	SDKAdvisories []string
	// Content is the tenant's scanner content policy (content.go); nil uses
	// the platform default.
	Content *ContentPolicy
}

// DefaultHealthPolicy returns the default thresholds with no release channel.
func DefaultHealthPolicy() HealthPolicy {
	return HealthPolicy{}.Normalized()
}

// Normalized fills unset thresholds with the defaults, keeps the online window
// within the offline timeout, and normalizes the release versions (a value
// that is not a release version is dropped).
func (p HealthPolicy) Normalized() HealthPolicy {
	if p.OfflineAfter <= 0 {
		p.OfflineAfter = DefaultOfflineAfter
	}
	if p.OnlineWindow <= 0 {
		p.OnlineWindow = DefaultOnlineWindow
	}
	if p.OnlineWindow > p.OfflineAfter {
		p.OnlineWindow = p.OfflineAfter
	}
	if p.KeyExpiryWarning <= 0 {
		p.KeyExpiryWarning = DefaultKeyExpiryWarning
	}
	if len(p.Products) > 0 {
		products := make(map[string]ReleaseLine, len(p.Products))
		for id, l := range p.Products {
			products[id] = ReleaseLine{Latest: releaseOrEmpty(l.Latest), Min: releaseOrEmpty(l.Min)}
		}
		p.Products = products
	}
	p.SDKLatestVersion = releaseOrEmpty(p.SDKLatestVersion)
	p.SDKMinVersion = releaseOrEmpty(p.SDKMinVersion)
	if len(p.SDKAdvisories) > 0 {
		advisories := make([]string, 0, len(p.SDKAdvisories))
		for _, v := range p.SDKAdvisories {
			if v = releaseOrEmpty(v); v != "" {
				advisories = append(advisories, v)
			}
		}
		p.SDKAdvisories = advisories
	}
	return p
}

// ReleaseLine is one sensor product's release line: Latest is the newest
// release and Min the oldest supported one; either may be empty (not set).
type ReleaseLine struct {
	Latest string
	Min    string
}

// ReleaseLineFor returns a product's release line and whether the platform
// knows the product.
func (p HealthPolicy) ReleaseLineFor(product string) (ReleaseLine, bool) {
	l, ok := p.Products[product]
	return l, ok
}

func releaseOrEmpty(v string) string {
	if !IsReleaseVersion(v) {
		return ""
	}
	return NormalizeVersion(v)
}

// OnlineWindowFor is how long after its last heartbeat a sensor on the idle
// interval the platform advises (SENSOR_HEARTBEAT_INTERVAL) stays online: the
// interval plus the ladder's grace, at most the offline timeout.
func OnlineWindowFor(idleInterval, offlineAfter time.Duration) time.Duration {
	idleInterval = ClampHeartbeatInterval(idleInterval)
	w := idleInterval + LadderGrace(idleInterval)
	if offlineAfter > 0 && w > offlineAfter {
		w = offlineAfter
	}
	return w
}

// HealthAssessment is the computed view of one sensor.
type HealthAssessment struct {
	State State
	// Reasons lists every problem found, whatever the state (an expired key
	// matters on an offline sensor too). Never nil.
	Reasons []HealthReason
	// Version is the reported version in normalized form ("" if none).
	Version string
	// Product is the sensor's product (BuildInfo.ProductID). KnownProduct
	// is false for a product the catalog does not list (a custom sensor):
	// it has no release line, so its VersionStatus is unknown.
	Product      string
	KnownProduct bool
	// Line is the product's release line (empty for an unknown product).
	Line          ReleaseLine
	VersionStatus VersionStatus
	// SDKStatus compares the SDK version with the SDK policy.
	SDKStatus SDKStatus
	// UptimeSeconds is how long the sensor process had been running at its
	// last heartbeat; nil unless it is heartbeating and reported its uptime.
	UptimeSeconds *int64
}

// AssessHealth computes the sensor's state and problems at now.
func (a *Sensor) AssessHealth(now time.Time, p HealthPolicy) HealthAssessment {
	product := a.Build.ProductID()
	line, known := p.ReleaseLineFor(product)
	out := HealthAssessment{
		Version:       NormalizeVersion(a.Version),
		Product:       product,
		KnownProduct:  known,
		Line:          line,
		VersionStatus: ClassifyVersion(a.Version, line.Latest, line.Min),
		SDKStatus:     a.Build.SDKStatusFor(p.SDKLatestVersion, p.SDKMinVersion, p.SDKAdvisories),
	}
	out.Reasons = a.healthReasons(now, p, line, out.VersionStatus, out.SDKStatus)

	heartbeating := false
	switch {
	case a.Status == SensorStatusRevoked:
		out.State = StateRevoked
	case a.Status == SensorStatusDisabled:
		out.State = StateDisabled
	case a.LastSeenAt == nil:
		out.State = StateNeverConnected
	default:
		pos := Ladder(now, a.HeartbeatDeadline())
		switch {
		case a.WorkRefused() && (pos.State == SensorHealthOnline || pos.State == SensorHealthLate):
			heartbeating = true
			out.State = StateRefused
			out.Reasons = append(out.Reasons, HealthReason{Code: ReasonWorkRefused, Severity: SeverityCritical,
				Message: "The platform refuses this sensor's work: update the sensor."})
		case pos.State == SensorHealthOnline:
			heartbeating = true
			out.State = StateOnline
		case a.IsOneShot():
			out.State = StateIdle
		case a.Health == SensorHealthOffline:
			// Convicted by the health checker and silent since (any request
			// would have set health back to online).
			out.State = StateOffline
		case pos.State == SensorHealthLate:
			heartbeating = true
			out.State = StateLate
		case pos.State == SensorHealthStale || a.convictionPending(now, pos, p):
			heartbeating = true
			out.State = StateStale
		default:
			out.State = StateOffline
		}
		if (out.State == StateLate || out.State == StateStale) && !hasReason(out.Reasons, ReasonHeartbeatLate) {
			out.Reasons = append(out.Reasons, HealthReason{Code: ReasonHeartbeatLate, Severity: SeverityWarning,
				Message: fmt.Sprintf("The heartbeat due at %s has not arrived (the sensor heartbeats every %s). It goes offline at %s.",
					pos.Due.UTC().Format(time.RFC3339), humanDuration(pos.Interval), pos.OfflineAt.UTC().Format(time.RFC3339))})
		}
	}
	// A stale config report is only news while the sensor heartbeats.
	if out.State == StateOnline {
		if r, ok := a.configStaleReason(); ok {
			out.Reasons = append(out.Reasons, r)
		}
	}
	if out.State == StateOnline && len(out.Reasons) > 0 {
		out.State = StateDegraded
	}

	if heartbeating && a.StartedAt != nil && a.LastSeenAt != nil {
		if up := a.LastSeenAt.Sub(*a.StartedAt); up >= 0 {
			secs := int64(up.Seconds())
			out.UptimeSeconds = &secs
		}
	}
	return out
}

// TakesJobs reports whether a sensor in state st takes new work: online,
// degraded (heartbeating with a problem) or late (past its deadline, still
// dispatchable). It is the one definition of "online" the Sensors page, the
// fleet stats and the tool availability view share.
func (st State) TakesJobs() bool {
	return st == StateOnline || st == StateDegraded || st == StateLate
}

// CanTakeJobs reports whether the sensor takes new work at now: it is not
// paused, its state takes jobs and it is not a one-shot (CI) sensor, which only runs the job it
// was started for. The health policy does not change the answer (it only
// tells online from degraded and stale from offline), so the default one is
// used.
func (a *Sensor) CanTakeJobs(now time.Time) bool {
	return !a.IsPaused(now) && !a.IsOneShot() && a.AssessHealth(now, DefaultHealthPolicy()).State.TakesJobs()
}

// CanScan reports whether the sensor takes and runs a scan of a target at
// now: CanTakeJobs, and nothing else keeps that scan from it. A cloned
// identity and a full local store are withheld at claim; the host's kill
// switch and a required but missing local policy refuse it; and g, the
// sensor's grant (nil: none on record), must allow scans that send traffic to
// a target (a sensor at trust level New does passive work only).
func (a *Sensor) CanScan(now time.Time, g *Grant) bool {
	if !a.CanTakeJobs(now) || a.IdentityClonedAt != nil || a.StoppedClaiming() {
		return false
	}
	if lp := a.LocalPolicy; lp != nil && (lp.KillSwitch || lp.FailsClosed()) {
		return false
	}
	if g == nil {
		return true
	}
	e := g.Effective()
	return (e.JobTypes == nil || slices.Contains(e.JobTypes, "scan")) &&
		e.TierCeiling > TierPassive && e.TargetNetwork != TargetNetworkNone
}

func hasReason(rs []HealthReason, code HealthReasonCode) bool {
	for _, r := range rs {
		if r.Code == code {
			return true
		}
	}
	return false
}

// convictionPending reports whether a sensor past the offline step of the
// ladder is still shown stale: the health checker has not convicted it
// (health is not offline), which it holds while the platform itself is slow
// (RFC-035 D3), and the heartbeat timeout has not passed either.
func (a *Sensor) convictionPending(now time.Time, pos LadderPosition, p HealthPolicy) bool {
	if a.Health == SensorHealthOffline || a.LastSeenAt == nil {
		return false
	}
	return now.Sub(*a.LastSeenAt) <= max(p.OfflineAfter, OfflineDistance(pos.Interval))
}

// healthReasons lists the problems that make a heartbeating sensor degraded.
func (a *Sensor) healthReasons(now time.Time, p HealthPolicy, line ReleaseLine, vs VersionStatus, sdk SDKStatus) []HealthReason {
	reasons := make([]HealthReason, 0, 2)
	add := func(code HealthReasonCode, severity, msg string) {
		reasons = append(reasons, HealthReason{Code: code, Severity: severity, Message: msg})
	}

	if ob := a.Outbox; ob != nil {
		if ob.PendingCount > 0 && ob.OldestAgeSeconds > outboxBacklogAge {
			add(ReasonOutboxBacklog, SeverityWarning, fmt.Sprintf(
				"%d results are waiting to upload, the oldest for %s. Check that the sensor can reach the platform URL.",
				ob.PendingCount, humanDuration(time.Duration(ob.OldestAgeSeconds)*time.Second)))
		}
		if ob.DeadLetterCount > 0 {
			add(ReasonOutboxDeadLetters, SeverityCritical, fmt.Sprintf(
				"The platform refused %d results for good. Run openctemio-sensor -outbox-status on the host to see why.",
				ob.DeadLetterCount))
		}
		if ob.EvictedCount > 0 {
			add(ReasonOutboxEvicted, SeverityCritical, fmt.Sprintf(
				"%d results were dropped because the outbox reached its size or age limit.", ob.EvictedCount))
		}
	}

	if exp := a.KeyState().ExpiresAt; exp != nil {
		left := exp.Sub(now)
		switch {
		case left <= 0:
			add(ReasonKeyExpired, SeverityCritical,
				"The API key has expired, so the sensor can no longer connect. Rotate the key and update the sensor.")
		case left <= p.KeyExpiryWarning:
			add(ReasonKeyExpiring, SeverityWarning, fmt.Sprintf(
				"The API key expires in %s. The sensor renews it on its own; rotate it now if it cannot.",
				humanDuration(left)))
		}
	}

	if a.IdentityClonedAt != nil {
		add(ReasonIdentityCloned, SeverityCritical,
			"Two sensor processes are using this sensor's API key at the same time, so the key has been copied or is shared between replicas. Regenerate the key and give each sensor its own.")
	}

	if vs == VersionUnsupported {
		add(ReasonVersionUnsupported, SeverityCritical, fmt.Sprintf(
			"Version %s is older than the minimum supported version %s of %s. Upgrade the sensor.",
			NormalizeVersion(a.Version), line.Min, a.Build.ProductID()))
	}

	if sdk == SDKUnsupported {
		add(ReasonSDKUnsupported, SeverityCritical, fmt.Sprintf(
			"Built with %s %s, older than %s, the oldest SDK this platform supports. Rebuild the sensor with sdk-go %s or later.",
			SDKGoName, a.Build.SDKVersion, p.SDKMinVersion, p.SDKMinVersion))
	}

	if sdk == SDKAdvisory {
		name := a.Build.SDKName
		if name == "" {
			name = "SDK"
		}
		add(ReasonSDKAdvisory, SeverityWarning, fmt.Sprintf(
			"%s %s has a published security advisory. Upgrade the sensor to a build with a fixed SDK.",
			name, a.Build.SDKVersion))
	}

	// A sensor that never connected has reported nothing yet: its state
	// (never_connected) already says so.
	if len(a.EffectiveTools()) == 0 && !a.Type.IsCollector() && a.IsDaemon() && a.LastSeenAt != nil {
		msg := "The sensor has not reported its tools, so the platform cannot dispatch scans to it. Upgrade it to a build that reports its tool manifest."
		if a.Reported.Tools != nil {
			// The sensor reported its inventory and nothing in it is installed.
			msg = "The sensor reports no installed scan tool, so the platform cannot dispatch scans to it."
		}
		add(ReasonNoTools, SeverityWarning, msg)
	}

	reasons = append(reasons, a.contentReasons(now, p.Content)...)

	if r, ok := a.localStoreReason(); ok {
		reasons = append(reasons, r)
	}

	if c := a.Control; c != nil {
		if c.GapLate() {
			add(ReasonHeartbeatLate, SeverityWarning, fmt.Sprintf(
				"The last heartbeat came %s after the previous one, more than %.1f times the %s interval. The sensor or its network may be overloaded.",
				humanDuration(secondsDuration(c.GapSeconds)), HeartbeatLateGapFactor, humanDuration(secondsDuration(c.IntervalSeconds))))
		}
		if c.IsSlow() {
			add(ReasonControlSlow, SeverityWarning, fmt.Sprintf(
				"The sensor's heartbeat loop is slow (timer lag %d ms, report build %d ms). Its host is short of CPU or a tool probe is hanging.",
				c.LagMillis, c.BuildMillis))
		}
	}

	reasons = append(reasons, a.configReasons()...)

	if a.Health == SensorHealthError && !a.WorkRefused() {
		msg := "The sensor reported an error."
		if a.StatusMessage != "" {
			msg = "The sensor reported an error: " + a.StatusMessage
		}
		add(ReasonErrorReported, SeverityWarning, msg)
	}
	return reasons
}

// humanDuration renders a duration as "3d 4h", "2h 14m", "5m" or "40s".
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d >= 24*time.Hour:
		days := int(d / (24 * time.Hour))
		hours := int((d % (24 * time.Hour)) / time.Hour)
		if hours == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd %dh", days, hours)
	case d >= time.Hour:
		hours := int(d / time.Hour)
		mins := int((d % time.Hour) / time.Minute)
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh %dm", hours, mins)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	default:
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
}
