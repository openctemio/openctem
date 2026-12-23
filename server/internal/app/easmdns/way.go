package easmdns

import (
	"context"
	"errors"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Way reports whether DNS is asked through a sensor.
type Way func(ctx context.Context) (throughSensor bool, err error)

// Routed is not written yet.
type Routed struct {
	Way    Way
	Direct Collector
	Sensor Collector
}

// Collect implements Collector.
func (r Routed) Collect(ctx context.Context, tenantID shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	return r.Direct.Collect(ctx, tenantID, in)
}

// Reasons.
const (
	WaitNoSensor = "no_sensor"
	WaitNoAnswer = "no_answer"
)

// WaitingError is not used yet.
type WaitingError struct {
	Reason string
	Err    error
}

func (e *WaitingError) Error() string { return "waiting" }

// Unwrap returns the cause.
func (e *WaitingError) Unwrap() error { return e.Err }

// IsWaiting is not written yet.
func IsWaiting(err error) bool { return errors.Is(err, errNotYet) }

var errNotYet = errors.New("not written yet")

// OutcomeInternalDomain is not used yet.
const OutcomeInternalDomain = "internal_domain"

// NewAnswers returns the answers of a collection as the checks read them.
func NewAnswers(out dnsposture.Output) Querier { return newCollectedAnswers(out) }
