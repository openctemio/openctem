package command

// Signer circuit breaker. While the job signer is down
// every claim used to acknowledge its candidates, fail to sign them and take
// them back: one write storm per poll per sensor (each write also fires the
// command_events trigger), and every take-back counted against the job until
// it failed with "max re-queues exceeded". Now the first signer failure
// opens the breaker: claims return nothing without touching the queue and
// say when to come back (Retry-After), with a backoff that grows while the
// signer stays down. A take-back for a platform failure no longer counts
// against the job.

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Breaker backoff bounds: the first failure holds claims this long, each
// further one doubles it, up to the maximum.
const (
	signerBreakerMin = 5 * time.Second
	signerBreakerMax = time.Minute
)

// signerProbeTimeout is how long one claim may probe the signer after the
// hold before another may; signerProbeWait is how soon the others are told to
// come back while it does.
const (
	signerProbeTimeout = 10 * time.Second
	signerProbeWait    = time.Second
)

// signerBreaker is per API process. The zero value is closed.
//
// Open: until openUntil every claim is held. Half-open: once the hold is
// over and until a signing call answers, one claim at a time (the probe) is
// admitted; the others are held for signerProbeWait. Closed again by an
// answer to a call that began after the breaker last opened.
type signerBreaker struct {
	mu         sync.Mutex
	openUntil  time.Time
	openedAt   time.Time
	backoff    time.Duration
	probeUntil time.Time
}

// admit returns how long a claim at now is held: 0 when it may go on (the
// breaker is closed, or this claim is the probe).
func (b *signerBreaker) admit(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.openUntil) {
		return b.openUntil.Sub(now)
	}
	if b.backoff == 0 {
		return 0
	}
	if now.Before(b.probeUntil) {
		return min(b.probeUntil.Sub(now), signerProbeWait)
	}
	b.probeUntil = now.Add(signerProbeTimeout)
	return 0
}

// failed opens the breaker for the next backoff; a probe in flight is over.
func (b *signerBreaker) failed(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.backoff = min(max(2*b.backoff, signerBreakerMin), signerBreakerMax)
	b.openUntil = now.Add(b.backoff)
	b.openedAt = now
	b.probeUntil = time.Time{}
}

// succeeded closes the breaker and resets the backoff, if the signer
// answered a call that began at startedAt after the breaker last opened. A
// call that began earlier says nothing about the signer now.
func (b *signerBreaker) succeeded(startedAt time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if startedAt.Before(b.openedAt) {
		return
	}
	b.backoff = 0
	b.openUntil = time.Time{}
	b.openedAt = time.Time{}
	b.probeUntil = time.Time{}
}

// probeEnded lets the next claim probe: the claim that was admitted as the
// probe ended without the signer answering (it had no job to sign, or its
// jobs failed before the signer was asked).
func (b *signerBreaker) probeEnded() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probeUntil = time.Time{}
}

// ErrSignerDown marks an error of JobSigner.SignJob as the signer not
// answering: no connection, a timeout, a 5xx, or an answer no job can cause.
// It is the only error that opens the breaker.
var ErrSignerDown = errors.New("job signer down")

// ErrSignerUnavailable: the job signer is down, so no job is claimed now.
// The handler answers an empty list with Retry-After.
var ErrSignerUnavailable = errors.New("the job signer is unavailable; try again later")

// SignerUnavailableError is ErrSignerUnavailable with when to come back.
// RateLimited: the signer is up and its rate ceiling for this organization or
// sensor was reached (signer_rate.go).
type SignerUnavailableError struct {
	RetryAfter  time.Duration
	RateLimited bool
}

func (e *SignerUnavailableError) Error() string {
	if e.RateLimited {
		return fmt.Sprintf("%s (retry after %s)", ErrSignerRateLimited, e.RetryAfter.Round(time.Second))
	}
	return fmt.Sprintf("%s (retry after %s)", ErrSignerUnavailable, e.RetryAfter.Round(time.Second))
}

func (e *SignerUnavailableError) Unwrap() error { return ErrSignerUnavailable }

// ErrSignerRateLimited: the signer's rate ceiling for this organization or
// sensor was reached, so its claims wait a moment (signer_rate.go).
var ErrSignerRateLimited = errors.New("the job signer's rate limit was reached; try again shortly")

// signerHeld returns a *SignerUnavailableError while the breaker is open
// and jobs are signed; nil otherwise.
func (s *Service) signerHeld() error {
	if s.jobs == nil {
		return nil
	}
	if d := s.signer.admit(s.clock()); d > 0 {
		return &SignerUnavailableError{RetryAfter: d}
	}
	return nil
}

// maxFreeTakeBacks is how many take-backs for a platform reason (the claimed
// rows could not be read back, stamped or delivered) a job gets in a row
// without a successful hand-out. The next one fails the job. A signer that
// does not answer never counts.
const maxFreeTakeBacks = 5

// maxTrackedTakeBacks bounds the memory of takeBackBound: past it the count
// starts again (a stuck job then needs 5 more tries before it is failed).
const maxTrackedTakeBacks = 10000

// takeBackBound counts free take-backs per job (organization and id), in this
// process. It is not stored: another API replica counts on its own, so a job
// stuck on every replica fails after at most maxFreeTakeBacks per replica.
// lastOut is the time of the last successful hand-out of any job.
type takeBackBound struct {
	mu      sync.Mutex
	n       map[[2]shared.ID]takeBackCount
	lastOut time.Time
}

type takeBackCount struct {
	n     int
	first time.Time
}

// add counts one more take-back at now and reports whether the job is to be
// failed. A cause tied to the job (needHandOut false) counts straight: an
// outage does not cause a payload error. Any other cause counts only while
// the platform hands out jobs: when no job was handed out since this job's
// first counted take-back, the cause may be an outage, so the count restarts
// at this take-back. A job is thus never failed after one or two failures
// because of an outage that is over.
func (b *takeBackBound) add(tenant, command shared.ID, now time.Time, needHandOut bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.n == nil || len(b.n) >= maxTrackedTakeBacks {
		b.n = make(map[[2]shared.ID]takeBackCount)
	}
	k := [2]shared.ID{tenant, command}
	c := b.n[k]
	if c.n == 0 || (needHandOut && b.lastOut.Before(c.first)) {
		c = takeBackCount{first: now}
	}
	c.n++
	b.n[k] = c
	return c.n >= maxFreeTakeBacks
}

// handedOut records a successful hand-out of a job at now: the job's own
// count starts again, and the platform is known to hand out jobs.
func (b *takeBackBound) handedOut(tenant, command shared.ID, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastOut = now
	delete(b.n, [2]shared.ID{tenant, command})
}

// reset forgets a job: it was failed.
func (b *takeBackBound) reset(tenant, command shared.ID) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.n, [2]shared.ID{tenant, command})
}
