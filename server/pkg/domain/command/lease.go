package command

// Command leases: docs/rfcs/RFC-035-sensor-control-plane-under-load.md §5.7
// (owner decision D6), docs/architecture/sensors.md "Command leases".

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Lease lengths. A claim holds DefaultLeaseDuration without renewal. A
// heartbeat that lists the command renews it once less than
// LeaseRenewBefore is left, so a live sensor renews at least once per lease
// with one lost heartbeat to spare: the default is above the 90 s after
// which a silent sensor is marked offline, so a sensor whose heartbeats are
// only late keeps its work.
const (
	DefaultLeaseDuration = 3 * time.Minute
	MinLeaseDuration     = time.Minute
	MaxLeaseDuration     = 30 * time.Minute
)

// ClampLeaseDuration bounds d to [MinLeaseDuration, MaxLeaseDuration];
// zero or negative is DefaultLeaseDuration.
func ClampLeaseDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultLeaseDuration
	}
	return min(max(d, MinLeaseDuration), MaxLeaseDuration)
}

// leaseRenewMargin is the slack LeaseRenewBefore keeps beyond two
// heartbeat intervals.
const leaseRenewMargin = 10 * time.Second

// LeaseRenewBefore is how much of a lease may be left before a heartbeat
// renews it: max(lease/2, 2 × interval + 10 s), at most the lease.
//
// Renewing on every heartbeat wrote every held command row on every beat
// (a busy sensor beats every few seconds). With this rule a heartbeat that
// finds more than the threshold left writes nothing, and a lease is still
// renewed in time even when one heartbeat is lost: a heartbeat that just
// missed the threshold is followed by one at most 2 × interval later, which
// still finds more than 10 s left. interval is the heartbeat interval the
// sensor follows; zero or negative renews on every heartbeat.
func LeaseRenewBefore(lease, interval time.Duration) time.Duration {
	lease = ClampLeaseDuration(lease)
	if interval <= 0 {
		return lease
	}
	return min(lease, max(lease/2, 2*interval+leaseRenewMargin))
}

// LeaseExpiredMessage is stored on a command the platform took back from a
// sensor that stopped renewing its lease.
const LeaseExpiredMessage = "re-queued: the sensor holding it stopped renewing its lease"

// SensorOfflineWaitMessage is stored on a routed command whose holder went
// offline: it waits for an eligible sensor (that one when it comes back)
// without using up a dispatch attempt (RequeueExpiredLeases). %s is the
// sensor's name (SQL format()).
const SensorOfflineWaitMessage = "waiting for sensor %s to come back: it went offline while running this task; the task runs again when an eligible sensor is online, and the wait does not use up an attempt"

// PinnedSensorGoneMessage is the error of a command addressed to one sensor
// on purpose whose sensor was removed while it held the lease: it cannot
// run where it was addressed, so its lease re-queue expires it at once and
// the expiry pass ends it (and tells its scan run) instead of sending it to
// another sensor.
const PinnedSensorGoneMessage = "expired: the sensor this task was addressed to was removed"

// MaxOfflineWaits is how many lost leases of offline holders one command
// takes without using up a dispatch attempt. Past it, each one counts like
// any lost lease: a command whose every run takes its sensor offline (it
// crashes or wedges the host) still ends after MaxDispatchAttempts more.
// MaxRequeues and the run's deadline bound the waits too.
const MaxOfflineWaits = 8

// RequeuedCommand is a command taken back from a sensor whose lease ran out.
type RequeuedCommand struct {
	ID       shared.ID
	TenantID shared.ID
	// SensorID is the sensor that held it; Epoch the lease epoch it held.
	SensorID *shared.ID
	Epoch    int
}

// ReleasedCommand is a command taken back from a sensor that was revoked or
// disabled while it held it (RFC-040 §5.2, "revocation reaches running work").
type ReleasedCommand struct {
	ID   shared.ID
	Type CommandType
	// PrevStatus is the state the sensor held it in (acknowledged or
	// running); Epoch the lease epoch it held.
	PrevStatus CommandStatus
	Epoch      int
	// Requeued is true when the command went back to the queue for another
	// sensor, false when it was failed because it was addressed to that
	// sensor only.
	Requeued bool
}

// HolderReleaser takes back, at once, every command a sensor holds under a
// lease, when the sensor stops being trusted (revoked or disabled):
// routed scan work is re-queued for another sensor, anything addressed to
// that sensor only is failed with failMessage. Either way the old holder no
// longer holds it, so its late start, complete or fail is refused by the
// fence (FencedUpdate).
type HolderReleaser interface {
	ReleaseHeldBySensor(ctx context.Context, tenantID, sensorID shared.ID, requeueMessage, failMessage string) ([]ReleasedCommand, error)
}

// Messages stored on commands taken back from a revoked or disabled sensor.
const (
	SensorRevokedRequeuedMessage  = "re-queued: the sensor holding it was revoked"
	SensorRevokedFailedMessage    = "failed: the sensor it was addressed to was revoked while holding it"
	SensorDisabledRequeuedMessage = "re-queued: the sensor holding it was disabled"
	SensorDisabledFailedMessage   = "failed: the sensor it was addressed to was disabled while holding it"
	SensorDeletedRequeuedMessage  = "re-queued: the sensor holding it was deleted"
	SensorDeletedFailedMessage    = "failed: the sensor it was addressed to was deleted while holding it"
	// A re-pair or a key revocation withdrew the key the holder signed with.
	SensorKeyReplacedRequeuedMessage = "re-queued: the key of the sensor holding it was replaced or revoked"
	SensorKeyReplacedFailedMessage   = "failed: the key of the sensor it was addressed to was replaced or revoked while it held it"
)

// Fence is what a sensor-side state change expects to still be true: the
// command is held by SensorID, in Status, under lease epoch Epoch.
type Fence struct {
	SensorID string
	Status   CommandStatus
	Epoch    int
}

// LeaseRenewer extends the leases of the commands a sensor holds.
type LeaseRenewer interface {
	// RenewLeases renews the commands in ids that sensorID holds, or, when
	// all is set (a sensor that does not report what it holds), every
	// running command it holds, whose lease has less than
	// LeaseRenewBefore(lease, interval) left. A claimed command that was
	// never started and is not listed is not renewed: its lease is its start
	// deadline.
	RenewLeases(ctx context.Context, tenantID, sensorID shared.ID, ids []string, all bool, interval time.Duration) (int64, error)
}

// CancelFinder finds, among the commands a sensor says it holds (its
// heartbeat's running list), the ones it must stop: canceled, closed by the
// platform (a scan run timeout fails them), re-queued after its lease ran
// out, held by another sensor, or unknown. A command the sensor still holds,
// or completed itself, is never returned. The heartbeat answers them as
// cancel_command_ids, which the SDK's poller stops and releases.
type CancelFinder interface {
	CommandsToCancel(ctx context.Context, tenantID, sensorID shared.ID, ids []string) ([]string, error)
}

// OpenCanceler cancels a command only while it is still open (pending,
// acknowledged or running): one that finished in the meantime is left as
// it is and false is returned.
type OpenCanceler interface {
	CancelIfOpen(ctx context.Context, cmd *Command) (bool, error)
}

// LeaseReaper takes back the commands whose lease ran out.
type LeaseReaper interface {
	RequeueExpiredLeases(ctx context.Context) ([]RequeuedCommand, error)
}

// LeaseExtender gives the commands whose lease ran out during a platform
// gap (the API was down, or could not reach the database) one more lease
// instead of re-queueing them: their sensors could not renew while the
// platform was away, and their next heartbeat renews them. Only leases that
// ran out within maxAge are extended, so a lease whose holder is really gone
// is still taken back. Nothing else changes (no dispatch attempt, no epoch
// move). Returns the number of leases extended.
type LeaseExtender interface {
	ExtendExpiredLeases(ctx context.Context, maxAge time.Duration) (int64, error)
}

// MaxPlatformGapExtension bounds LeaseExtender: a lease that ran out longer
// ago than this is re-queued even after a platform gap. It keeps a replica
// that restarts again and again from holding a dead sensor's work for ever.
const MaxPlatformGapExtension = time.Hour

// FencedUpdater applies a sensor-side state change only under the fence.
type FencedUpdater interface {
	FencedUpdate(ctx context.Context, cmd *Command, expect Fence) (bool, error)
}

// MaxRequeues is how many times a command may return to the queue (handed
// back, refused, unclaimed, released, re-queued after a lost lease, a stall or
// a scan window) before the sweep fails it. Each return delays the next offer
// (up to five minutes), so the cap is reached in hours, not seconds.
const MaxRequeues = 50

// RequeueExhaustedMessage is the error of a command failed for reaching MaxRequeues.
const RequeueExhaustedMessage = "failed: the command returned to the queue too many times (max re-queues exceeded)"
