package command

// Taking back running work an exclusion now covers
// (docs/architecture/active-probe-gate.md, "Running jobs").

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// PayloadKeyScopeStopped lists the targets an exclusion took out of a job
// while a sensor held it. It is the platform's own key: it never leaves with
// the job. A late report of the earlier run is still read as covering them,
// so the out-of-scope rule applies to their results.
const PayloadKeyScopeStopped = "scope_stopped_targets"

// ScopeStoppedMessage is recorded on a job taken back for an exclusion.
const ScopeStoppedMessage = "SCOPE_CHANGED: an exclusion was added while this job ran; it was stopped and is checked again"

// ScopeStoppedTargets are the targets under PayloadKeyScopeStopped.
func ScopeStoppedTargets(payload json.RawMessage) []string {
	var p struct {
		Stopped []string `json:"scope_stopped_targets"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return slices.DeleteFunc(p.Stopped, func(t string) bool { return t == "" })
}

// ScopeStopStore is what the exclusion stop pass reads and writes.
type ScopeStopStore interface {
	// RunningUnderNewExclusions lists acknowledged and running probing
	// commands, of any tenant, whose tenant has an active exclusion added or
	// changed since a sensor took them: in id order after afterID, at most
	// limit.
	RunningUnderNewExclusions(ctx context.Context, afterID shared.ID, limit int) ([]*RunningCommand, error)
	// RequeueForScope returns a running command to pending, unpinned and not
	// due before until, adding stopped to PayloadKeyScopeStopped, while it
	// is still held by the sensor under the epoch that was read. It does not
	// count a dispatch attempt.
	RequeueForScope(ctx context.Context, rc *RunningCommand, stopped []string, until time.Time) (bool, error)
}

// PayloadRequiredFeatures are the sensor features a payload requires.
func PayloadRequiredFeatures(payload json.RawMessage) []string {
	var p struct {
		Features []string `json:"required_features"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return p.Features
}
