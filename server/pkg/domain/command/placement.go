package command

// Placement: why a queued command waits (docs/architecture/placement.md).
//
// The claim predicates in the command repository decide which sensor may
// take a command; the placement explainer reads the same predicates back
// for one command and every sensor of its tenant, so a queued task can say
// why it waits and what would fix it.

import (
	"context"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Job-level placement reasons: they hold the command whatever the sensor.
const (
	// PlacementExpired: the command expired before a sensor took it.
	PlacementExpired = "expired"
	// PlacementWindowClosed: the command waits for its scan window (it is
	// scheduled for the window's next opening).
	PlacementWindowClosed = "window_closed"
	// PlacementHostBusy: another task of the organization is scanning one
	// of the command's hosts; it starts when that one ends.
	PlacementHostBusy = "host_busy"
	// PlacementSensorHostsBusy: the platform sees the command's hosts free,
	// but the sensor that last took it handed it back because its own
	// per-host limit holds one of them (ReleaseReasonHostsBusy); it runs
	// when that sensor's host frees up, or on another sensor.
	PlacementSensorHostsBusy = "sensor_hosts_busy"
)

// ReleaseReasonHostsBusy is the code a hand-back is stored under when the
// sensor's own per-host limit held the command back (sdk-go: "its hosts are
// busy on this sensor").
const ReleaseReasonHostsBusy = "hosts_busy"

// ReleasedBySensorPrefix starts the message a command handed back by its
// sensor is stored with, before the sensor's reason.
const ReleasedBySensorPrefix = "released by sensor: "

// IsHostsBusyRelease reports whether a sensor's release reason is the
// per-host limit (the code, or the text sdk-go sends).
func IsHostsBusyRelease(reason string) bool {
	r := strings.ToLower(strings.TrimSpace(reason))
	return r == ReleaseReasonHostsBusy || r == "its hosts are busy on this sensor"
}

// Sensor-level placement reasons, in the order the explainer checks them.
const (
	// PlacementInactive: the sensor is disabled or revoked.
	PlacementInactive = "inactive"
	// PlacementPaused: the sensor is paused: it takes no new work until it
	// is resumed or its pause ends.
	PlacementPaused = "paused"
	// PlacementOffline: the sensor has not checked in recently.
	PlacementOffline = "offline"
	// PlacementIdentityCloned: the sensor's identity was seen running on
	// two hosts at once (sensor identity_cloned_at), so it gets no new work
	// until an administrator resets the flag or re-pairs it.
	PlacementIdentityCloned = "identity_cloned"
	// PlacementPinnedElsewhere: the command is reserved for another sensor.
	PlacementPinnedElsewhere = "pinned_elsewhere"
	// PlacementRefusedEarlier: the sensor already refused this command.
	PlacementRefusedEarlier = "refused_earlier"
	// PlacementFailedHereEarlier: the sensor already failed this command
	// for an infrastructure reason (or lost its lease), so it is not
	// offered it again (research/302).
	PlacementFailedHereEarlier = "failed_here_earlier"
	// PlacementOutsideZone: the command belongs to a scan zone the sensor
	// is not assigned to (or the sensor in the zone lacks the tool).
	PlacementOutsideZone = "outside_zone"
	// PlacementToolMissing: the sensor did not report the command's tool
	// as installed.
	PlacementToolMissing = "tool_missing"
	// PlacementCapabilityMissing: the sensor does not offer a capability
	// the command requires.
	PlacementCapabilityMissing = "capability_missing"
	// PlacementNotConfined: the command needs network confinement
	// (PayloadKeyRequiredFeatures) and the sensor did not report it.
	PlacementNotConfined = "not_confined"
	// PlacementStrongIsolationMissing: the command's tool needs strong
	// isolation (PayloadKeyRequiredFeatures) and the sensor did not report
	// a proven strong isolation backend; the job waits for one and is never
	// run on the process sandbox.
	PlacementStrongIsolationMissing = "strong_isolation_missing"
	// PlacementRuleSourcesUnsupported: the command runs only the
	// organization's templates and the sensor did not report that its
	// scanners honor rule sources (an older sensor would also run the
	// platform's rules).
	PlacementRuleSourcesUnsupported = "rule_sources_unsupported"
	// PlacementEgressUnsupported: the sensor's jobs go through a proxy pool
	// (its own, or the organization's default) and the sensor did not
	// report that it can honor one (no proxy support, or not confined), so
	// it would run them from its own address; scan and retest jobs wait for
	// a sensor that can. SensorPlacement.Egress names the pool.
	PlacementEgressUnsupported = "egress_unsupported"
	// PlacementEgressValidateUnsupported: as PlacementEgressUnsupported for
	// a validate job: the sensor's validate executor did not report that it
	// goes through the pool.
	PlacementEgressValidateUnsupported = "egress_validate_unsupported"
	// PlacementEgressHostDirect: the sensor's owner set it to run scans direct
	// on its host (it reports egress.host-direct@1) and the job needs a pool
	// (a pool is named for this sensor, or the proxy requirement hook, which
	// no setting wires today, says so):
	// the host refuses pools, so the job waits and never runs direct.
	PlacementEgressHostDirect = "egress_host_direct"
	// PlacementEgressPoolQuarantined: every enabled proxy of the pool the
	// sensor's jobs go through is quarantined (it failed too often). The
	// job waits until the first quarantine ends (SensorPlacement.Egress
	// says when) rather than running partial, and is never sent direct.
	PlacementEgressPoolQuarantined = "egress_pool_quarantined"
	// PlacementGrantPrefix prefixes a refusal by the sensor's grant:
	// "grant_" + the grant dimension (job_types, zones, tools, tier, ...).
	PlacementGrantPrefix = "grant_"
	// PlacementIntensity: on this sensor the job's tier is above the
	// scan's intensity.
	PlacementIntensity = "intensity"
	// PlacementActiveScanning: the organization's entitlements deny active
	// scanning (passive only) and the job probes above passive on this
	// sensor (or the entitlement could not be read).
	PlacementActiveScanning = "active_scanning_not_entitled"
	// PlacementSignerRateLimited: the job signer's rate ceiling for the
	// organization or the sensor was reached; the job waits a moment and goes
	// out when the ceiling has refilled. It never counts against the job.
	PlacementSignerRateLimited = "signer_rate_limited"
	// PlacementPolicyUnavailable: the sensor's grant or policy could not be
	// read; nothing is dispatched to it until it can (fail closed).
	PlacementPolicyUnavailable = "policy_unavailable"
	// PlacementPrivateNeedsPolicy: the command has private targets, the
	// organization requires a sensor-local policy for them, and the sensor
	// reports none.
	PlacementPrivateNeedsPolicy = "private_needs_local_policy"
	// PlacementOptInDisabled: the command asks for an opt-in (out-of-band
	// callbacks, custom templates) the organization has not enabled.
	PlacementOptInDisabled = "opt_in_disabled"
	// PlacementLocalPolicy: the sensor's own local policy refuses the
	// command.
	PlacementLocalPolicy = "local_policy_refuses"
	// PlacementNoFreeSlot: the sensor could take the command but runs as
	// many scans as it can now.
	PlacementNoFreeSlot = "no_free_slot"
	// PlacementSensorOverloaded: the sensor's host reports CPU, memory or
	// I/O stalls, so the platform gives it no new work until it recovers
	// (it replaces no_free_slot when pressure is the cause).
	PlacementSensorOverloaded = "sensor_overloaded"
	// PlacementStoppedClaiming: the platform would hand the command to the
	// sensor, but the sensor reports that it claims no new jobs because its
	// local store is full (storage, disk or unacknowledged results).
	PlacementStoppedClaiming = "stopped_claiming"
	// PlacementSourceRetired: the organization stopped using the job's tool
	// on this sensor as a source of findings
	// (docs/architecture/source-retirement.md); the job waits for another
	// sensor of the organization that runs the tool.
	PlacementSourceRetired = "source_retired"
	// PlacementScopeHeld: the scope check at the claim kept the job from the
	// sensor: its targets are limited to some ports or paths and the sensor
	// does not enforce scope limits, or the check could not run.
	PlacementScopeHeld = "scope_held"
	// PlacementProgramHeld: the program rules of the job's target (testing
	// hours, identification, rate caps) could not be read or the sensor
	// cannot honor them.
	PlacementProgramHeld = "program_held"
	// PlacementToolSettingsHeld: the organization's tool settings for the
	// job could not be checked against the sensor's tool, or do not fit it.
	PlacementToolSettingsHeld = "tool_settings_held"
)

// PayloadKeyRequiredFeatures lists what a sensor must enforce to take the
// command (sensor.CapabilityNetConfined, sensor.CapabilityRuleSources): matched against the
// capabilities the sensor itself reported, never against an
// administrator's list. Kept apart from the signed job's statement fields.
const PayloadKeyRequiredFeatures = "required_features"

// PlacementJob is the job-level half of the claim predicates for one
// command, as the repository evaluates them.
type PlacementJob struct {
	Status        CommandStatus
	IsPlatformJob bool
	NotExpired    bool
	Due           bool
	HostFree      bool
	// SensorHostsBusy: the sensor that last took it handed it back for its
	// own per-host limit (error_message is the hosts_busy release).
	SensorHostsBusy bool
	// WithheldReason is the placement code of the dispatch gate's last
	// refusal of the command by any sensor that polled for it (the
	// organization's or a shared one; the sensor is never recorded), and
	// WithheldAt when it was recorded. "" when no gate withheld it.
	WithheldReason string
	WithheldAt     *time.Time
}

// WithheldRecorder records why the dispatch gate withheld pending commands
// of one tenant: reasons maps a command id to its placement code. Only
// pending commands of tenantID are written, and a code already recorded
// within WithheldRefresh is not written again.
type WithheldRecorder interface {
	RecordWithheld(ctx context.Context, tenantID shared.ID, reasons map[shared.ID]string) error
}

// WithheldRefresh is how long a recorded withheld reason stands before the
// same refusal is written again (its time refreshed).
const WithheldRefresh = 10 * time.Minute

// MaxHostHolders bounds the tasks a host wait names.
const MaxHostHolders = 3

// HostHolder is a task of the same tenant that holds hosts a pending
// command waits for: which task, of which run and step, with which tool,
// and the command's conflicting keys it still holds (never shown: only
// counted).
type HostHolder struct {
	CommandID shared.ID
	RunID     string
	StepKey   string
	Tool      string
	Keys      []string
}

// HostHoldersReader reads, for one pending command of the tenant, its host
// keys and the tenant's running tasks that hold one it conflicts with (not
// released by their settled targets), at most limit of them, most shared
// keys first. Another tenant's tasks are never read. A command of another
// tenant is shared.ErrNotFound.
type HostHoldersReader interface {
	HostHolders(ctx context.Context, tenantID, commandID shared.ID, limit int) (keys []string, holders []HostHolder, err error)
}

// SensorClaim is the per-sensor half of the claim predicates for one
// command and one sensor of its tenant, as the repository evaluates them,
// with the scans the sensor holds now.
type SensorClaim struct {
	SensorID   shared.ID
	PinOK      bool
	ZoneOK     bool
	ToolOK     bool
	NotRefused bool
	// NotFailedHere is false for a sensor that failed the command for an
	// infrastructure reason or lost its lease (research/302).
	NotFailedHere bool
	CapabilityOK  bool
	FeaturesOK    bool
	HeldScans     int
}

// PlacementReader evaluates the claim predicates of one command of the
// tenant against at most maxSensors of the tenant's sensors (by name).
// A command of another tenant is shared.ErrNotFound.
type PlacementReader interface {
	PlacementPredicates(ctx context.Context, tenantID, commandID shared.ID, maxSensors int) (PlacementJob, []SensorClaim, error)
}

// withheldText is the English phrase of each dispatch-gate placement code
// a withheld command can carry (the grant codes are built from their
// dimension).
var withheldText = map[string]string{
	PlacementIntensity:                 "the job's tier is above the scan's intensity",
	PlacementActiveScanning:            "active scanning is not available for this organization",
	PlacementPolicyUnavailable:         "the sensor's policy could not be read",
	PlacementSignerRateLimited:         "the job signer's rate limit was reached; the job waits and goes out in a moment",
	PlacementPrivateNeedsPolicy:        "private targets need a sensor with a local policy",
	PlacementOptInDisabled:             "the organization has not enabled this sensor opt-in",
	PlacementLocalPolicy:               "the sensor's local policy refuses it",
	PlacementSourceRetired:             "the organization stopped using this tool on the sensor as a source",
	PlacementWindowClosed:              "its scan window is closed",
	PlacementScopeHeld:                 "its targets are limited to ports or paths the sensor does not enforce, or the scope check could not run",
	PlacementProgramHeld:               "the program rules of its target cannot be honored by the sensor now",
	PlacementToolSettingsHeld:          "the organization's tool settings do not fit the sensor's tool",
	PlacementEgressUnsupported:         "the sensor cannot use the organization's proxy pool",
	PlacementEgressValidateUnsupported: "the sensor cannot send validation checks through the proxy pool",
	PlacementEgressHostDirect:          "the sensor's proxy pool sends traffic directly from its host",
	PlacementEgressPoolQuarantined:     "every proxy of the sensor's pool is quarantined",
}

// WithheldTexts returns the English phrase of each non-grant withheld code.
func WithheldTexts() map[string]string {
	out := make(map[string]string, len(withheldText))
	for k, v := range withheldText {
		out[k] = v
	}
	return out
}

// WithheldText is the English sentence for a withheld command's code, for
// logs and server-written run messages: "withheld by sensor permissions:
// credentials" for a grant code. The web app translates the code itself.
func WithheldText(code string) string {
	if dim, ok := strings.CutPrefix(code, PlacementGrantPrefix); ok {
		return "withheld by sensor permissions: " + strings.ReplaceAll(dim, "_", " ")
	}
	if t, ok := withheldText[code]; ok {
		return "withheld: " + t
	}
	return "withheld: " + code
}
