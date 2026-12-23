package easmdns

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// LookupJobs asks a platform sensor.
type LookupJobs interface {
	Ask(ctx context.Context, tenantID shared.ID, capability, target string, input any) (json.RawMessage, error)
}

// ThroughSensor collects through a platform sensor.
type ThroughSensor struct{ Jobs LookupJobs }

// Collect implements Collector.
func (ThroughSensor) Collect(context.Context, shared.ID, dnsposture.Input) (dnsposture.Output, error) {
	return dnsposture.Output{}, errors.New("not written yet")
}
