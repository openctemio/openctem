package command

// The signer's rate ceiling (50 statements per second per organization, 20
// per sensor, with bursts) answers 429. That is neither the job's fault nor an
// outage: the job goes back free, the breaker stays closed, the rest of the
// claim is not put to the signer, and the organization (or the sensor, for its
// own ceiling) waits a moment before its next claim. The bound on free
// take-backs never applies: a job waiting for the ceiling ends by its own
// expiry or its run's deadline. The withheld code says why it waits.

import (
	"context"
	"errors"
	"sync"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jobsign"
)

// signerRatePause is how long claims wait after a rate refusal: the ceiling
// refills 50 statements per second and a claim takes about 10 jobs.
const signerRatePause = time.Second

// maxRatePauses bounds the memory of ratePause; past it, expired entries are
// dropped, and if all are live the map starts over (a pause is then lost, at
// worst one more refused call).
const maxRatePauses = 10000

// reasonSensorRate is the signer's refusal reason for a sensor's own
// ceiling (internal/signer ReasonSensorRate); any other 429 is the
// organization's.
const reasonSensorRate = "sensor_rate_limited"

// ratePause holds, per organization or sensor, the time until which claims
// wait. The zero value is ready.
type ratePause struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (p *ratePause) set(key string, until time.Time, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.until == nil {
		p.until = map[string]time.Time{}
	}
	if len(p.until) >= maxRatePauses {
		for k, t := range p.until {
			if !now.Before(t) {
				delete(p.until, k)
			}
		}
		if len(p.until) >= maxRatePauses {
			p.until = map[string]time.Time{}
		}
	}
	p.until[key] = until
}

// wait is how long the longest of keys still pauses at now (0: none).
func (p *ratePause) wait(now time.Time, keys ...string) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	var d time.Duration
	for _, k := range keys {
		if t, ok := p.until[k]; ok && now.Before(t) {
			d = max(d, t.Sub(now))
		}
	}
	return d
}

func tenantRateKey(tenant shared.ID) string { return "t:" + tenant.String() }
func sensorRateKey(sensorID string) string  { return "s:" + sensorID }

// rateHeld is a *SignerUnavailableError (RateLimited) while claims of this
// organization or this sensor wait for the signer's ceiling; nil otherwise.
func (s *Service) rateHeld(tenant shared.ID, sensorID string) error {
	if s.jobs == nil {
		return nil
	}
	if d := s.rate.wait(s.clock(), tenantRateKey(tenant), sensorRateKey(sensorID)); d > 0 {
		return &SignerUnavailableError{RetryAfter: d, RateLimited: true}
	}
	return nil
}

// rateRefusal is the signer's 429 in err, nil for any other error.
func rateRefusal(err error) *jobsign.RefusalError {
	var rf *jobsign.RefusalError
	if errors.As(err, &rf) && rf.Status == 429 {
		return rf
	}
	return nil
}

// pauseRate makes the claims that rf paused wait: the sensor's own, or the
// organization's.
func (s *Service) pauseRate(tenant shared.ID, sensorID string, rf *jobsign.RefusalError) {
	now := s.clock()
	key := tenantRateKey(tenant)
	if rf.Reason == reasonSensorRate {
		key = sensorRateKey(sensorID)
	}
	s.rate.set(key, now.Add(signerRatePause), now)
}

// takeBackForRate takes a command back free (never counted) and notes why it
// waits, for the console.
func (s *Service) takeBackForRate(ctx context.Context, tenant shared.ID, c *commanddom.Command, sensorID string, keepPin bool) {
	s.unclaimPlatformWide(ctx, tenant, c.ID, sensorID, keepPin)
	if sid, err := shared.IDFromString(sensorID); err == nil {
		s.noteWithheld(ctx, tenant, sid, map[shared.ID]string{c.ID: commanddom.PlacementSignerRateLimited})
	}
}
