package easmdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/openctemio/contract/dnsposture"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// LookupJobs asks a platform sensor (internal/app/lookupjob.Service).
type LookupJobs interface {
	Ask(ctx context.Context, tenantID shared.ID, capability, target string, input any) (json.RawMessage, error)
}

// ErrInternalDomain is not used yet.
var ErrInternalDomain = errors.New("not written yet")

// ThroughSensor collects through a platform-owned sensor: one lookup job for
// one organization and one domain. The sensor is not trusted: its answer is
// checked against what was asked, and answers to other questions are dropped.
type ThroughSensor struct{ Jobs LookupJobs }

// Collect implements Collector.
func (s ThroughSensor) Collect(ctx context.Context, tenantID shared.ID, in dnsposture.Input) (dnsposture.Output, error) {
	in, err := dnsposture.CheckInput(in)
	if err != nil {
		return dnsposture.Output{}, err
	}
	raw, err := s.Jobs.Ask(ctx, tenantID, dnsposture.Capability, in.Domain, in)
	if err != nil {
		return dnsposture.Output{}, err
	}
	out, _, err := dnsposture.Decode(in, raw)
	if err != nil {
		return dnsposture.Output{}, fmt.Errorf("the platform sensor's DNS answer: %w", err)
	}
	return out, nil
}
