package command

// Idempotent command transitions for sensor protocol v2 (RFC-029 §4.4,
// docs/rfcs/RFC-029-sensor-protocol-v2-and-sdk-stability.md).
//
// A transition repeated by the sensor that made it, with the same body,
// answers the current command as a replay and has no side effects. Anything
// else delegates to Acknowledge/Start/Complete/Fail, so the state rules and
// the atomic claim stay in one place and protocol v1 keeps its behavior.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Transition is one command state change a sensor requests.
type Transition string

// The v2 transitions.
const (
	TransitionClaim    Transition = "claim"
	TransitionStart    Transition = "start"
	TransitionComplete Transition = "complete"
	TransitionFail     Transition = "fail"
)

// target is the state a transition leads to.
func (t Transition) target() commanddom.CommandStatus {
	switch t {
	case TransitionClaim:
		return commanddom.CommandStatusAcknowledged
	case TransitionStart:
		return commanddom.CommandStatusRunning
	case TransitionComplete:
		return commanddom.CommandStatusCompleted
	case TransitionFail:
		return commanddom.CommandStatusFailed
	}
	return ""
}

// TransitionInput is one transition request.
type TransitionInput struct {
	TenantID     string
	SensorID     string
	CommandID    string
	Result       json.RawMessage // complete
	ErrorMessage string          // fail
	// Refusal is the structured policy refusal of a fail (v2), or nil.
	Refusal *sensordom.DispatchRefusal
	// Infra is the sensor's own class of a failure that is not a refusal
	// (v2), or nil.
	Infra *InfraReport
	// LeaseEpoch is the lease epoch the sensor holds the command under, when
	// it says (complete, fail): a command claimed again since is refused.
	LeaseEpoch *int
	// KeyBound: the request was signed with the sensor's own registered key
	// (RFC 9421, its body covered by the signature), not a bearer key.
	KeyBound bool
}

// signedOnly reports a transition that only a signed request under a stated
// lease epoch may make: ending an analysis job, whose result an AI agent
// acts on (docs/architecture/ai-analysis.md, "Applying a worker's result").
func signedOnly(t Transition, cmd *commanddom.Command) bool {
	return cmd.Type == commanddom.CommandTypeAnalyze && (t == TransitionComplete || t == TransitionFail)
}

// TransitionResult is the command after the transition. Replayed is true when
// the command was already in the requested state by this sensor with the
// same body: nothing changed and no side effect may run.
type TransitionResult struct {
	Command  *commanddom.Command
	Replayed bool
}

// InvalidTransitionError: the command's state does not allow the transition.
// State is the current state ("expired" for a pending command past its
// expiry), so the sensor can drop a finished command.
type InvalidTransitionError struct{ State string }

func (e *InvalidTransitionError) Error() string {
	return fmt.Sprintf("command is %s; the transition is not allowed", e.State)
}

// ErrCommandClaimed: another sensor won the claim of an unassigned command.
var ErrCommandClaimed = errors.New("command already claimed by another sensor")

// ErrTransitionConflict: the command already reached the requested state with
// a different result or message.
var ErrTransitionConflict = errors.New("command already in this state with a different body")

// Transition applies t idempotently. Errors: shared.ErrNotFound (unknown
// command or another sensor's), *InvalidTransitionError, ErrCommandClaimed,
// ErrTransitionConflict, or an infrastructure error.
func (s *Service) Transition(ctx context.Context, t Transition, in TransitionInput) (*TransitionResult, error) {
	if t.target() == "" {
		return nil, fmt.Errorf("%w: unknown transition", shared.ErrValidation)
	}
	cmd, err := s.Get(ctx, in.TenantID, in.CommandID)
	if err != nil {
		return nil, err
	}
	if err := ensureSensorOwnsCommand(cmd, in.SensorID); err != nil {
		return nil, err
	}
	// An analysis job ends only by a request its worker signed, under the
	// lease epoch it holds the job: a bearer key, an unsigned request or a
	// request that does not state its epoch is told the job does not exist,
	// replays included.
	// A superseded epoch is answered the same way: the job is not this
	// request's.
	if signedOnly(t, cmd) && (!in.KeyBound || in.LeaseEpoch == nil || *in.LeaseEpoch != cmd.LeaseEpoch) {
		return nil, fmt.Errorf("%w: command not found", shared.ErrNotFound)
	}

	mine := cmd.SensorID != nil && cmd.SensorID.String() == in.SensorID
	if mine && cmd.Status == t.target() {
		if !sameTransitionBody(t, cmd, in) {
			return nil, ErrTransitionConflict
		}
		if t == TransitionClaim {
			// The repeat of a claim hands out what the first delivery did
			// (policy, program rules, tool settings, template signatures)
			// and the sensor's proxy pool (egress.go: a signing sensor runs
			// this payload), signed when the install signs jobs. The sensor
			// already holds the command, so a refusal leaves it as it is
			// (its lease runs out unless the sensor goes on).
			delivered, err := s.deliverStored(ctx, in.SensorID, cmd)
			if err != nil {
				return nil, err
			}
			if delivered, err = s.egressOne(ctx, in.SensorID, delivered); err != nil {
				return nil, err
			}
			s.recordEgress(ctx, []*commanddom.Command{delivered})
			// The secret refs of this claim, recorded again (same epoch).
			stamped, err := s.stampSecrets(ctx, in.SensorID, []*commanddom.Command{delivered})
			if err != nil {
				return nil, err
			}
			cmd = stamped[0]
			if s.jobs != nil {
				signed, err := s.signJob(ctx, in.SensorID, cmd, s.enforcesLimitsFor(ctx, cmd.TenantID, in.SensorID))
				if err != nil {
					return nil, err
				}
				cmd = signed
			}
		}
		return &TransitionResult{Command: cmd, Replayed: true}, nil
	}
	if !transitionAllowed(t, cmd, mine) {
		return nil, &InvalidTransitionError{State: stateOf(cmd)}
	}

	var out *commanddom.Command
	switch t {
	case TransitionClaim:
		// Not claimed at all by a sensor that cannot honor its proxy pool.
		if _, err = s.egressOne(ctx, in.SensorID, cmd); err != nil {
			return nil, err
		}
		if out, err = s.Acknowledge(ctx, in.TenantID, in.SensorID, in.CommandID); err == nil {
			out, err = s.egressOne(ctx, in.SensorID, out)
		}
	case TransitionStart:
		out, err = s.Start(ctx, in.TenantID, in.SensorID, in.CommandID)
	case TransitionComplete:
		out, err = s.Complete(ctx, CompleteInput{TenantID: in.TenantID, SensorID: in.SensorID, CommandID: in.CommandID, Result: in.Result, LeaseEpoch: in.LeaseEpoch})
	case TransitionFail:
		out, err = s.Fail(ctx, FailInput{TenantID: in.TenantID, SensorID: in.SensorID, CommandID: in.CommandID, ErrorMessage: in.ErrorMessage, LeaseEpoch: in.LeaseEpoch, Refusal: in.Refusal, Infra: in.Infra})
	}
	if err != nil {
		// The lease moved between the read and the write.
		if signedOnly(t, cmd) && errors.Is(err, ErrLeaseLost) {
			return nil, fmt.Errorf("%w: command not found", shared.ErrNotFound)
		}
		return nil, s.transitionError(ctx, t, in, err)
	}
	if t == TransitionClaim {
		// Hand out what a poll would have: the stored command plus the
		// policy, rules, settings and template signatures, signed.
		var signStarted time.Time
		stored, err := s.Get(ctx, out.TenantID.String(), out.ID.String())
		if err == nil {
			out, err = s.deliverStored(ctx, in.SensorID, stored)
		}
		if err == nil {
			// The proxy pool reference rides the delivered payload like the
			// one a poll hands out (egress.go).
			out, err = s.egressOne(ctx, in.SensorID, out)
		}
		if err == nil {
			s.recordEgress(ctx, []*commanddom.Command{out})
			// The job's secret refs (task_secrets.go), before the signature.
			var stamped []*commanddom.Command
			if stamped, err = s.stampSecrets(ctx, in.SensorID, []*commanddom.Command{out}); err == nil {
				out = stamped[0]
			}
		}
		if err == nil && s.jobs != nil {
			signStarted = s.clock()
			out, err = s.signJob(ctx, in.SensorID, out, s.enforcesLimitsFor(ctx, stored.TenantID, in.SensorID))
			if err == nil {
				s.signer.succeeded(signStarted)
			}
		}
		if err != nil {
			// Not handed out unprepared or unsigned: back to pending, still
			// addressed to this sensor only if it was before the claim. A
			// signer that did not answer holds further claims and is not
			// charged to the job (signer_breaker.go).
			if errors.Is(err, ErrJobNotSigned) {
				_, _ = s.unsigned(ctx, err, cmd, in.SensorID, cmd.SensorID != nil, signStarted, false)
				return nil, err
			}
			s.unclaim(ctx, cmd.TenantID, cmd.ID, in.SensorID, cmd.SensorID != nil)
			return nil, err
		}
	}
	s.freeTakeBacks.handedOut(cmd.TenantID, cmd.ID, s.clock())
	return &TransitionResult{Command: out}, nil
}

// transitionAllowed is the RFC-029 §4.4 table for a state other than the
// transition's own target.
func transitionAllowed(t Transition, cmd *commanddom.Command, mine bool) bool {
	switch cmd.Status {
	case commanddom.CommandStatusPending:
		if cmd.IsExpired() {
			return false
		}
		return t == TransitionClaim || (t == TransitionFail && mine)
	case commanddom.CommandStatusAcknowledged:
		return mine && (t == TransitionStart || t == TransitionFail)
	case commanddom.CommandStatusRunning:
		return mine && (t == TransitionComplete || t == TransitionFail)
	}
	return false
}

// transitionError maps an error of the delegated v1 operation. The state can
// change between the read above and the write (a concurrent claim, a cancel,
// the expiry job), so a refused write re-reads the state it lost to.
func (s *Service) transitionError(ctx context.Context, t Transition, in TransitionInput, err error) error {
	if errors.Is(err, shared.ErrNotFound) {
		return err
	}
	if !errors.Is(err, shared.ErrConflict) && !errors.Is(err, shared.ErrValidation) {
		return err
	}
	cmd, gerr := s.Get(ctx, in.TenantID, in.CommandID)
	if gerr != nil {
		return gerr
	}
	if t == TransitionClaim && errors.Is(err, shared.ErrConflict) {
		return ErrCommandClaimed
	}
	if ensureSensorOwnsCommand(cmd, in.SensorID) != nil {
		// Claimed by another sensor in the meantime.
		if t == TransitionClaim {
			return ErrCommandClaimed
		}
		return shared.ErrNotFound
	}
	return &InvalidTransitionError{State: stateOf(cmd)}
}

// stateOf is the state a sensor is told: a pending command past its expiry is
// "expired" even before the expiry job flips it.
func stateOf(cmd *commanddom.Command) string {
	if cmd.Status == commanddom.CommandStatusPending && cmd.IsExpired() {
		return string(commanddom.CommandStatusExpired)
	}
	return string(cmd.Status)
}

// sameTransitionBody reports whether a replay carries what the first request
// stored: the same result (semantically equal JSON) for complete, the same
// stored message for fail. Claim and start have no body.
func sameTransitionBody(t Transition, cmd *commanddom.Command, in TransitionInput) bool {
	switch t {
	case TransitionComplete:
		return sameJSON(cmd.Result, in.Result)
	case TransitionFail:
		return cmd.ErrorMessage == truncateUTF8(in.ErrorMessage, MaxFailErrorMessageBytes)
	}
	return true
}

// sameJSON compares two JSON values semantically; empty and null are equal.
// jsonb storage reorders keys and drops whitespace, so bytes cannot be
// compared.
func sameJSON(a, b json.RawMessage) bool {
	a, b = bytes.TrimSpace(a), bytes.TrimSpace(b)
	aNull := len(a) == 0 || bytes.Equal(a, []byte("null"))
	bNull := len(b) == 0 || bytes.Equal(b, []byte("null"))
	if aNull || bNull {
		return aNull == bNull
	}
	var av, bv any
	if json.Unmarshal(a, &av) != nil || json.Unmarshal(b, &bv) != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

// ReleaseInput is a sensor handing a claimed or running command back.
type ReleaseInput struct {
	TenantID  string
	SensorID  string
	CommandID string
	Reason    string
}

// MaxReleaseReasonBytes bounds the reason stored with a released command.
const MaxReleaseReasonBytes = 200

// Releaser is the repository side of a release (CommandRepository).
type Releaser interface {
	// ReleaseForSensor returns the command to pending and unpins it, only if
	// it is acknowledged or running and held by sensorID; false otherwise.
	ReleaseForSensor(ctx context.Context, tenantID, commandID shared.ID, sensorID, reason string) (bool, error)
}

// Release hands a command the sensor holds back to the queue at once
// (RFC-030 §5.12): pending, unpinned, its zone kept, so another eligible
// sensor can claim it without waiting for the stuck-command reaper. It is
// idempotent: once released, a repeat by the same sensor answers the command
// as it is (Replayed) as long as nobody else holds it. Errors:
// shared.ErrNotFound (unknown, or held by another sensor),
// *InvalidTransitionError (not acknowledged or running).
func (s *Service) Release(ctx context.Context, in ReleaseInput) (*TransitionResult, error) {
	rel, ok := s.repo.(Releaser)
	if !ok {
		return nil, fmt.Errorf("%w: release is not supported by this repository", shared.ErrValidation)
	}
	cmd, err := s.Get(ctx, in.TenantID, in.CommandID)
	if err != nil {
		return nil, err
	}
	if err := ensureSensorOwnsCommand(cmd, in.SensorID); err != nil {
		return nil, err
	}
	if cmd.SensorID == nil {
		// Unpinned: already released (by this sensor or the reaper), or never
		// claimed. Nothing to hand back.
		if cmd.Status == commanddom.CommandStatusPending {
			return &TransitionResult{Command: cmd, Replayed: true}, nil
		}
		return nil, &InvalidTransitionError{State: stateOf(cmd)}
	}
	if cmd.Status != commanddom.CommandStatusAcknowledged && cmd.Status != commanddom.CommandStatusRunning {
		return nil, &InvalidTransitionError{State: stateOf(cmd)}
	}
	reason := "released by sensor"
	if commanddom.IsHostsBusyRelease(in.Reason) {
		// The sensor's own per-host limit: one code, which the placement
		// explainer and the run page read.
		reason = commanddom.ReleasedBySensorPrefix + commanddom.ReleaseReasonHostsBusy
	} else if r := truncateUTF8(in.Reason, MaxReleaseReasonBytes); r != "" {
		reason = commanddom.ReleasedBySensorPrefix + r
	}
	released, err := rel.ReleaseForSensor(ctx, cmd.TenantID, cmd.ID, in.SensorID, reason)
	if err != nil {
		return nil, err
	}
	if !released {
		// The state changed between the read and the write.
		return nil, s.transitionError(ctx, TransitionFail, TransitionInput{TenantID: in.TenantID, SensorID: in.SensorID, CommandID: in.CommandID},
			shared.NewDomainError("CONFLICT", "command state changed", shared.ErrConflict))
	}
	out, err := s.Get(ctx, in.TenantID, in.CommandID)
	if err != nil {
		return nil, err
	}
	return &TransitionResult{Command: out}, nil
}
