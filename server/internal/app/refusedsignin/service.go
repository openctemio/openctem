// Package refusedsignin records refused sign-ins so that a platform
// administrator can look an address up later
// (docs/specs/refused-sign-ins-stay-visible.md).
//
// Threat model: anybody on the internet can cause a record, and must learn
// nothing from it. So Record only adds to a bounded map in memory: it runs no
// statement, never waits and reports nothing, and a slow or failing database
// changes neither an answer nor its time. A few seconds later everything that
// came in is written in one transaction, with a fixed number of new rows a
// day and a share of them per network. Tries that find no room are counted,
// so the reader is told that a day is not complete.
//
// The address is personal data and may be a password typed in the wrong
// field: only its HMAC under a server secret leaves Record, and no log line
// holds it.
package refusedsignin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"sync"
	"time"

	dom "github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/domain/signupevent"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	// writeDelay is how long tries are gathered before they are written.
	writeDelay = 5 * time.Second
	// writeBudget bounds one write.
	writeBudget = 10 * time.Second
	// maxWaiting bounds the groups waiting to be written.
	maxWaiting = 1000
	// perNetworkDay is one network's share of a day's new groups, so that one
	// source cannot use up the day.
	perNetworkDay = 300
	// maxNetworks bounds the networks counted a day, and maxSeen the groups
	// remembered so that a repeat costs its network nothing.
	maxNetworks = 20000
	maxSeen     = 20000
)

type groupKey struct {
	key    dom.Key
	day    time.Time
	reason dom.Reason
}

// Service gathers, writes and reads refused sign-ins.
type Service struct {
	store dom.Store
	key   []byte
	log   *logger.Logger
	now   func() time.Time
	delay time.Duration

	// writing lets one write run at a time.
	writing sync.Mutex

	mu        sync.Mutex
	waiting   map[groupKey]*dom.Group
	notKept   map[time.Time]int64
	scheduled bool
	// today's shares: reset when the day changes.
	today    time.Time
	networks map[string]int
	seen     map[groupKey]struct{}
}

var _ dom.Recorder = (*Service)(nil)

// NewService creates the service. key is the secret the addresses are hashed
// with; without one nothing is recorded, because an unkeyed hash of an
// address can be guessed.
func NewService(store dom.Store, key []byte, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{store: store, key: key, log: log.With("service", "refused_sign_ins"), now: time.Now, delay: writeDelay}
}

func (s *Service) enabled() bool { return s != nil && s.store != nil && len(s.key) > 0 }

func (s *Service) hash(address string) dom.Key {
	m := hmac.New(sha256.New, s.key)
	_, _ = m.Write([]byte(address))
	return dom.Key(m.Sum(nil))
}

// Record notes a refused try in memory. Text that is not one whole address is
// ignored.
func (s *Service) Record(ctx context.Context, address string, reason dom.Reason) {
	if !s.enabled() || !reason.Valid() {
		return
	}
	address, ok := dom.WholeAddress(address)
	if !ok {
		return
	}
	now := s.now().UTC()
	k := groupKey{key: s.hash(address), day: dom.Day(now), reason: reason}
	network := signupevent.IPPrefix(httpsec.ClientIPFromContext(ctx))

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.today.Equal(k.day) {
		s.today, s.networks, s.seen = k.day, map[string]int{}, map[groupKey]struct{}{}
	}
	switch g := s.waiting[k]; {
	case g != nil:
		g.Tries++
		g.LastAt = now
	case s.admit(k, network):
		if s.waiting == nil {
			s.waiting = map[groupKey]*dom.Group{}
		}
		s.waiting[k] = &dom.Group{Key: k.key, Day: k.day, Reason: reason, Tries: 1, FirstAt: now, LastAt: now}
	default:
		if s.notKept == nil {
			s.notKept = map[time.Time]int64{}
		}
		s.notKept[k.day]++
	}
	if !s.scheduled {
		s.scheduled = true
		time.AfterFunc(s.delay, s.writeSoon)
	}
}

// admit reports whether there is room for a group that is not waiting yet.
// The caller holds mu.
func (s *Service) admit(k groupKey, network string) bool {
	if len(s.waiting) >= maxWaiting {
		return false
	}
	if _, again := s.seen[k]; again {
		return true
	}
	used, known := s.networks[network]
	if used >= perNetworkDay || (!known && len(s.networks) >= maxNetworks) {
		return false
	}
	s.networks[network] = used + 1
	if len(s.seen) < maxSeen {
		s.seen[k] = struct{}{}
	}
	return true
}

func (s *Service) writeSoon() {
	ctx, cancel := context.WithTimeout(context.Background(), writeBudget)
	defer cancel()
	s.Flush(ctx)
}

// Flush writes what is waiting. It runs a few seconds after a try, and once
// when the server stops.
func (s *Service) Flush(ctx context.Context) {
	if !s.enabled() {
		return
	}
	s.writing.Lock()
	defer s.writing.Unlock()

	s.mu.Lock()
	waiting, notKept := s.waiting, s.notKept
	s.waiting, s.notKept, s.scheduled = nil, nil, false
	s.mu.Unlock()
	if len(waiting) == 0 && len(notKept) == 0 {
		return
	}
	groups := make([]dom.Group, 0, len(waiting))
	for _, g := range waiting {
		groups = append(groups, *g)
	}
	if err := s.store.Add(ctx, groups, notKept, dom.NewRowsPerDay); err != nil {
		s.log.Warn("refused sign-ins were not recorded", "groups", len(groups), "error", logger.SanitizeError(err))
		s.countNotKept(groups, notKept)
	}
}

// countNotKept hands the tries of a failed write to the next one as numbers a
// day, so that the reader is told those days are not complete.
func (s *Service) countNotKept(groups []dom.Group, notKept map[time.Time]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notKept == nil {
		s.notKept = map[time.Time]int64{}
	}
	oldest := dom.OldestDay(s.now())
	for _, g := range groups {
		s.notKept[g.Day] += g.Tries
	}
	for day, n := range notKept {
		if !day.Before(oldest) { // bounded while the database stays away
			s.notKept[day] += n
		}
	}
}

// ForAddress returns the refused tries of an address over the days kept,
// latest first, and whether every try of those days was kept. Tries of the
// last few seconds may be missing.
func (s *Service) ForAddress(ctx context.Context, address string) ([]dom.Refused, bool, error) {
	address, ok := dom.WholeAddress(address)
	if !ok {
		return nil, true, nil
	}
	return s.store.ForKey(ctx, s.hash(address), dom.OldestDay(s.now()))
}

// Purge deletes the days that are no longer kept.
func (s *Service) Purge(ctx context.Context) (int64, error) {
	return s.store.Purge(ctx, dom.OldestDay(s.now()))
}
