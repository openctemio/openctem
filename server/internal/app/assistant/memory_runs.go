package assistant

import (
	"context"
	"slices"
	"sync"
	"time"
)

// MemoryRuns is the RunStore of an API that runs without Redis (one
// instance): the same rules, kept in memory.
type MemoryRuns struct {
	mu       sync.Mutex
	asked    map[string][]memoryQuestion
	running  map[string]memoryRun
	canceled map[string]string
	now      func() time.Time
}

type memoryQuestion struct {
	id string
	at time.Time
}

type memoryRun struct {
	id    string
	until time.Time
}

// NewMemoryRuns returns an empty store.
func NewMemoryRuns() *MemoryRuns {
	return &MemoryRuns{asked: map[string][]memoryQuestion{}, running: map[string]memoryRun{}, canceled: map[string]string{}, now: time.Now}
}

// Take counts one question.
func (m *MemoryRuns) Take(_ context.Context, tenantID, userID, id string, hourly, daily int) (bool, time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now, key := m.now(), tenantID+"/"+userID
	kept := m.asked[key][:0]
	for _, q := range m.asked[key] {
		if now.Sub(q.at) < 24*time.Hour {
			kept = append(kept, q)
		}
	}
	m.asked[key] = kept
	var wait time.Duration
	check := func(window time.Duration, limit int) {
		var in []time.Time
		for _, q := range kept {
			if now.Sub(q.at) < window {
				in = append(in, q.at)
			}
		}
		if limit > 0 && len(in) >= limit {
			wait = max(wait, window-now.Sub(in[len(in)-limit]))
		}
	}
	check(time.Hour, hourly)
	check(24*time.Hour, daily)
	if wait > 0 {
		return false, wait, nil
	}
	m.asked[key] = append(kept, memoryQuestion{id: id, at: now})
	return true, 0, nil
}

// GiveBack uncounts one question.
func (m *MemoryRuns) GiveBack(_ context.Context, tenantID, userID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + userID
	m.asked[key] = slices.DeleteFunc(m.asked[key], func(q memoryQuestion) bool { return q.id == id })
	return nil
}

// Start claims the conversation for runID.
func (m *MemoryRuns) Start(_ context.Context, conversationID, runID string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.running[conversationID]; ok && m.now().Before(r.until) {
		return false, nil
	}
	m.running[conversationID] = memoryRun{id: runID, until: m.now().Add(ttl)}
	return true, nil
}

// Cancel asks the running answer to stop.
func (m *MemoryRuns) Cancel(_ context.Context, conversationID string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.running[conversationID]; ok {
		m.canceled[conversationID] = r.id
	}
	return nil
}

// Canceled reports whether runID was asked to stop.
func (m *MemoryRuns) Canceled(_ context.Context, conversationID, runID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.canceled[conversationID] == runID, nil
}

// End releases the claim of runID.
func (m *MemoryRuns) End(_ context.Context, conversationID, runID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running[conversationID].id == runID {
		delete(m.running, conversationID)
		delete(m.canceled, conversationID)
	}
	return nil
}
