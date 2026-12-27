package scope

// One read of the addresses of excluded names serves every dispatch and claim
// of an organization for derivedTTL, on this server: the read can take most of
// a second for wide wildcards on a large inventory, and many sensors claim at
// the same moment.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/safego"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// derivedTTL is how long one read is reused: an address the inventory
	// links to an excluded name counts after at most this long. An added,
	// changed or removed exclusion counts at once (it is part of the key).
	derivedTTL = 30 * time.Second
	// derivedWait is how long after its start callers wait for a read. After
	// that nothing is dispatched and the work is tried again
	// (ErrDerivedUnavailable), while the read goes on.
	derivedWait = 10 * time.Second
	// derivedReadLimit ends one read.
	derivedReadLimit = time.Minute
	// derivedSlowTTL is how long a read that outlasted derivedWait is reused:
	// until the work it held back has been tried again. Otherwise that work
	// would start the same slow read each time and never be sent.
	derivedSlowTTL = scanrundom.ScopeCheckRetry + 2*time.Minute
)

// CodeScopeCheckUnavailable: the addresses of excluded names could not be
// read, so nothing was dispatched.
const CodeScopeCheckUnavailable = scanrundom.RefusalScopeCheckUnavailable

// ErrDerivedUnavailable: whether a target is an address of an excluded name is
// not known. Nothing is dispatched, and the work is tried again: it is never a
// refusal of the target.
var ErrDerivedUnavailable = shared.NewDomainError(CodeScopeCheckUnavailable,
	"Nothing was sent: the addresses of the excluded names could not be read in time. A scheduled or automatic scan is tried again by itself; otherwise try again in a minute.",
	shared.ErrConflict)

// ReadAt is when the addresses were read.
func (d *DerivedAddresses) ReadAt() time.Time {
	if d == nil {
		return time.Time{}
	}
	return d.readAt
}

// Fresh reports whether the addresses may still be used.
func (d *DerivedAddresses) Fresh() bool {
	return d != nil && (time.Since(d.readAt) < derivedTTL || time.Now().Before(d.keepUntil))
}

type derivedCache struct {
	mu      sync.Mutex
	entries map[shared.ID]derivedEntry // one per tenant
	reading map[string]*derivedRead    // by key

	wait, limit time.Duration // 0: derivedWait, derivedReadLimit (tests)
}

type derivedEntry struct {
	key string
	d   *DerivedAddresses
}

// derivedRead is a read in progress; d and err are set before done closes.
type derivedRead struct {
	started time.Time
	done    chan struct{}
	d       *DerivedAddresses
	err     error
}

// get returns the addresses of rules for the tenant, read with read at most
// once per derivedTTL. Callers that arrive during a read wait for it until
// derivedWait after its start, or for their own context. The read has a time
// limit of its own and does not end with its callers, so what they waited for
// is there when they come back. The lock is never held during a read: one
// tenant does not wait for another.
func (c *derivedCache) get(ctx context.Context, log *logger.Logger, tenantID shared.ID, rules nameRules,
	read func(context.Context) (*DerivedAddresses, error),
) (*DerivedAddresses, error) {
	key := tenantID.String() + "|" + rules.key()
	d, r := c.join(ctx, log, tenantID, key, read)
	if d != nil {
		return d, nil
	}
	wait := cmp.Or(c.wait, derivedWait)
	late := time.NewTimer(wait - time.Since(r.started))
	defer late.Stop()
	select {
	case <-r.done:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrDerivedUnavailable, ctx.Err())
	case <-late.C:
		return nil, fmt.Errorf("%w: not read within %s: %w", ErrDerivedUnavailable, wait, context.DeadlineExceeded)
	}
	if r.err != nil {
		return nil, &derivedReadError{cause: r.err}
	}
	return r.d, nil
}

// derivedReadError is ErrDerivedUnavailable with the cause of the failed read
// for errors.Is. Its text is the text of ErrDerivedUnavailable alone, because a
// person may read it; join logs the cause.
type derivedReadError struct{ cause error }

func (e *derivedReadError) Error() string { return ErrDerivedUnavailable.Error() }

func (e *derivedReadError) Unwrap() []error { return []error{ErrDerivedUnavailable, e.cause} }

// join returns the kept addresses, or the read in progress, started here when
// there is none.
func (c *derivedCache) join(ctx context.Context, log *logger.Logger, tenantID shared.ID, key string,
	read func(context.Context) (*DerivedAddresses, error),
) (*DerivedAddresses, *derivedRead) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[tenantID]; e.key == key && e.d.Fresh() {
		return e.d, nil
	}
	if r := c.reading[key]; r != nil {
		return nil, r
	}
	r := &derivedRead{started: time.Now(), done: make(chan struct{})}
	if c.reading == nil {
		c.reading = map[string]*derivedRead{}
	}
	c.reading[key] = r
	safego.Go(log, "scope:excluded-name-addresses", func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmp.Or(c.limit, derivedReadLimit))
		defer cancel()
		r.d, r.err = readSafely(rctx, log, read)
		took := time.Since(r.started)
		slow := took >= cmp.Or(c.wait, derivedWait)
		if r.err == nil && slow {
			r.d.keepUntil = time.Now().Add(derivedSlowTTL)
		}
		switch {
		case r.err != nil:
			log.Warn("scope: the addresses of excluded names could not be read; work on addresses waits and is tried again",
				"tenant_id", tenantID.String(), "took", took.String(), "error", r.err)
		case slow:
			log.Warn("scope: the addresses of excluded names took long to read; work on addresses waits meanwhile",
				"tenant_id", tenantID.String(), "took", took.String())
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.reading, key)
		if r.err == nil {
			c.store(tenantID, key, r.d)
		}
		close(r.done)
	})
	return nil, r
}

// readSafely turns a panic into an error: the read runs in a goroutine of its
// own, where nothing else recovers.
func readSafely(ctx context.Context, log *logger.Logger, read func(context.Context) (*DerivedAddresses, error)) (d *DerivedAddresses, err error) {
	defer func() {
		if p := recover(); p != nil {
			d, err = nil, safego.Recovered(log, "scope:excluded-name-addresses", p)
		}
	}()
	return read(ctx)
}

// store keeps d and drops what is no longer used; c.mu is held.
func (c *derivedCache) store(tenantID shared.ID, key string, d *DerivedAddresses) {
	if c.entries == nil {
		c.entries = map[shared.ID]derivedEntry{}
	}
	for t, e := range c.entries {
		if !e.d.Fresh() {
			delete(c.entries, t)
		}
	}
	c.entries[tenantID] = derivedEntry{key: key, d: d}
}

// key identifies the exclusions the rules come from.
func (r nameRules) key() string {
	parts := make([]string, 0, len(r.exact)+len(r.under))
	for _, m := range []map[string]*scopedom.Exclusion{r.exact, r.under} {
		for _, e := range m {
			parts = append(parts, e.ID().String()+" "+e.Pattern())
		}
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
