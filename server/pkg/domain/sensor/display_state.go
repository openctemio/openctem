package sensor

import "time"

// DisplayState is what the console and the assistant tools say about a
// sensor: fewer words than State, the same facts
// (docs/specs/sensors-page.md). State stays in the API and as a filter.
type DisplayState string

// Display states.
const (
	DisplayWorking        DisplayState = "working"
	DisplayNeedsAttention DisplayState = "needs_attention"
	DisplayOffline        DisplayState = "offline"
	DisplayPaused         DisplayState = "paused"
	DisplayRemoved        DisplayState = "removed"
	// DisplayConnecting is a sensor added moments ago that has not been
	// heard yet: nothing is wrong with it.
	DisplayConnecting DisplayState = "connecting"
)

// TopReason is the one reason shown beside a display state: a health reason
// code, or one of the codes below. "" when the state says it all.
type TopReason string

// Top reasons that are not health reasons.
const (
	// TopReasonCIIdle: a one-shot (CI) sensor between two runs.
	TopReasonCIIdle TopReason = "ci_idle"
	// TopReasonHeartbeatStale: no heartbeat for so long that the sensor
	// takes no new work.
	TopReasonHeartbeatStale TopReason = "heartbeat_stale"
	// TopReasonOverloaded: the sensor's host has been overloaded for a while.
	TopReasonOverloaded TopReason = "overloaded"
	// TopReasonPausedOnHost: the host's owner stopped every job there.
	TopReasonPausedOnHost TopReason = "paused_on_host"
	// TopReasonNoLocalPolicy: the sensor requires a local policy and has
	// none, so it refuses every job with a network target.
	TopReasonNoLocalPolicy TopReason = "no_local_policy"
	// TopReasonNeverConnected: added a while ago and never heard.
	TopReasonNeverConnected TopReason = "never_connected"
)

// SustainedOverload is how long a host stays overloaded before the sensor
// needs attention; shorter spikes are normal under load.
const SustainedOverload = 10 * time.Minute

// topReasonOrder ranks the reasons: what stops the sensor first, then what
// loses results, then what narrows or delays work, then notices.
var topReasonOrder = []TopReason{
	TopReason(ReasonIdentityCloned),
	TopReason(ReasonKeyExpired),
	TopReason(ReasonVersionUnsupported),
	TopReason(ReasonSDKUnsupported),
	TopReason(ReasonWorkRefused),
	TopReasonHeartbeatStale,
	TopReason(ReasonStoppedClaiming),
	TopReasonNoLocalPolicy,
	TopReason(ReasonOutboxDeadLetters),
	TopReason(ReasonOutboxEvicted),
	TopReason(ReasonConfigCheckFailed),
	TopReason(ReasonNoTools),
	TopReason(ReasonHeartbeatLate),
	TopReasonOverloaded,
	TopReason(ReasonOutboxBacklog),
	TopReason(ReasonKeyExpiring),
	TopReason(ReasonSDKAdvisory),
	TopReason(ReasonErrorReported),
	TopReason(ReasonContentRefreshFailed),
	TopReason(ReasonContentStale),
	TopReason(ReasonControlSlow),
	TopReason(ReasonConfigCheckWarning),
	TopReason(ReasonConfigReportStale),
}

// offlineCauses are the reasons that explain why a silent sensor is silent.
var offlineCauses = []HealthReasonCode{ReasonIdentityCloned, ReasonKeyExpired, ReasonVersionUnsupported}

// Display reduces an assessment to the display state and its one reason.
// h is a.AssessHealth(now, p).
func (a *Sensor) Display(h HealthAssessment, now time.Time, p HealthPolicy) (DisplayState, TopReason) {
	switch h.State {
	case StateRevoked:
		return DisplayRemoved, ""
	case StateDisabled:
		return DisplayPaused, ""
	}
	// A pause the platform holds says more than what the sensor last said
	// about itself: it takes no new job either way.
	if a.IsPaused(now) {
		return DisplayPaused, ""
	}
	switch h.State {
	case StateNeverConnected:
		if hasReason(h.Reasons, ReasonKeyExpired) {
			return DisplayOffline, TopReason(ReasonKeyExpired)
		}
		if now.Sub(a.CreatedAt) < p.OfflineAfter {
			return DisplayConnecting, ""
		}
		return DisplayOffline, TopReasonNeverConnected
	case StateOffline:
		for _, code := range offlineCauses {
			if hasReason(h.Reasons, code) {
				return DisplayOffline, TopReason(code)
			}
		}
		return DisplayOffline, ""
	}
	if a.LocalPolicy != nil && a.LocalPolicy.KillSwitch {
		return DisplayPaused, TopReasonPausedOnHost
	}
	// A CI sensor between runs is fine unless something will stop its next
	// run.
	if h.State == StateIdle && !hasCritical(h.Reasons) {
		return DisplayWorking, TopReasonCIIdle
	}

	present := make(map[TopReason]bool, len(h.Reasons)+1)
	for _, r := range h.Reasons {
		present[TopReason(r.Code)] = true
	}
	if h.State == StateStale {
		// heartbeat_late is the same silence, said more weakly.
		present[TopReasonHeartbeatStale] = true
	}
	if lp := a.LocalPolicy; lp != nil && lp.State == LocalPolicyAbsent && lp.Required {
		present[TopReasonNoLocalPolicy] = true
	}
	if a.sustainedOverload(now) {
		present[TopReasonOverloaded] = true
	}
	for _, reason := range topReasonOrder {
		if present[reason] {
			return DisplayNeedsAttention, reason
		}
	}
	return DisplayWorking, ""
}

func (a *Sensor) sustainedOverload(now time.Time) bool {
	return a.PressureLevel(now) == PressureOverloaded &&
		time.Duration(a.Load.Resources.Pressure.LevelSeconds)*time.Second >= SustainedOverload
}

func hasCritical(rs []HealthReason) bool {
	for _, r := range rs {
		if r.Severity == SeverityCritical {
			return true
		}
	}
	return false
}
