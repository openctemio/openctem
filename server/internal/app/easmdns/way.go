package easmdns

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/internal/app/lookupjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Way reports how DNS is asked: through a platform sensor, or directly by the
// platform's own resolver.
type Way func(ctx context.Context) (throughSensor bool, err error)

// Routed collects the chosen way (nil: directly). There is no fallback: when
// the choice cannot be read, or the sensor does not answer, nothing is asked
// another way.
type Routed struct {
	Way    Way
	Direct Collector
	Sensor Collector
}

// Collect implements Collector.
func (r Routed) Collect(ctx context.Context, tenantID shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	through := false
	if r.Way != nil {
		var err error
		if through, err = r.Way(ctx); err != nil {
			return dnsposture.Output{}, &WaitingError{Reason: WaitSettingUnreadable, Err: err}
		}
	}
	if through {
		return r.Sensor.Collect(ctx, tenantID, in)
	}
	return r.Direct.Collect(ctx, tenantID, in)
}

// Why a collection waits (WaitingError.Reason).
const (
	// WaitNoSensor: no connected platform sensor serves the lookups, or no
	// job signer is set up.
	WaitNoSensor = "no_sensor"
	// WaitNoAnswer: the sensor did not answer in time.
	WaitNoAnswer = "no_answer"
	// WaitSettingUnreadable: how to ask could not be read.
	WaitSettingUnreadable = "setting_unreadable"
)

// WaitingError: nothing was collected, for a reason that has nothing to do
// with the domain. The names stay due and keep their last result.
type WaitingError struct {
	Reason string
	Err    error
}

func (e *WaitingError) Error() string {
	if e.Err == nil {
		return "DNS checks wait: " + e.Reason
	}
	return fmt.Sprintf("DNS checks wait: %s: %v", e.Reason, e.Err)
}

// Unwrap returns the cause.
func (e *WaitingError) Unwrap() error { return e.Err }

// IsWaiting reports whether err is a WaitingError.
func IsWaiting(err error) bool {
	var w *WaitingError
	return errors.As(err, &w)
}

func waitsFor(err error, reason string) bool {
	var w *WaitingError
	return errors.As(err, &w) && w.Reason == reason
}

// waiting names the reason when a lookup job got no answer for a cause that is
// the sensor's; any other error is returned as it is.
func waiting(err error) error {
	switch {
	case errors.Is(err, lookupjob.ErrUnavailable):
		return &WaitingError{Reason: WaitNoSensor, Err: err}
	case errors.Is(err, lookupjob.ErrTimeout):
		return &WaitingError{Reason: WaitNoAnswer, Err: err}
	}
	return err
}

// NewAnswers returns the answers of a collection as the checks read them: a
// question that is not among them is an error, never "no record".
func NewAnswers(out dnsposture.Output) Querier { return newCollectedAnswers(out) }
