package refusedsignin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	dom "github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// fakeStore keeps what was written; hold blocks a write, err fails it.
type fakeStore struct {
	mu      sync.Mutex
	groups  []dom.Group
	notKept map[time.Time]int64
	writes  int
	hold    chan struct{}
	err     error
}

func (f *fakeStore) Add(_ context.Context, g []dom.Group, notKept map[time.Time]int64, _ int) error {
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.err != nil {
		return f.err
	}
	f.groups = append(f.groups, g...)
	if f.notKept == nil {
		f.notKept = map[time.Time]int64{}
	}
	for d, n := range notKept {
		f.notKept[d] += n
	}
	return nil
}
func (f *fakeStore) ForKey(context.Context, dom.Key, time.Time) ([]dom.Refused, bool, error) {
	return nil, true, nil
}
func (f *fakeStore) Purge(context.Context, time.Time) (int64, error) { return 0, nil }

var testKey = []byte("a-test-key-a-test-key-a-test-key")

func from(ip string) context.Context { return httpsec.WithClientIP(context.Background(), ip) }

// newTestService never writes by itself: the tests call Flush.
func newTestService(store dom.Store) (*Service, *time.Time) {
	s := NewService(store, testKey, nil)
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	s.now, s.delay = func() time.Time { return now }, time.Hour
	return s, &now
}

// Scenario 7: repeats share one group.
func TestRecord_RepeatsShareAGroup(t *testing.T) {
	st := &fakeStore{}
	s, now := newTestService(st)
	start := *now
	for i := range 1000 {
		*now = start.Add(time.Duration(i) * time.Second)
		s.Record(from("203.0.113.7"), " Person@Example.com", dom.PasswordNoLocalPassword)
	}
	s.Record(from("203.0.113.7"), "person@example.com", dom.ResetNoAccount)
	s.Flush(context.Background())
	if len(st.groups) != 2 || st.writes != 1 {
		t.Fatalf("%d groups in %d writes, want one group per reason in one write", len(st.groups), st.writes)
	}
	for _, g := range st.groups {
		if g.Reason == dom.PasswordNoLocalPassword &&
			(g.Tries != 1000 || !g.FirstAt.Equal(start) || !g.LastAt.Equal(start.Add(999*time.Second))) {
			t.Fatalf("%+v", g)
		}
	}
	s.Flush(context.Background())
	if st.writes != 1 {
		t.Fatal("nothing waits, nothing is written")
	}
}

// Scenario 8: only a keyed hash leaves the service, and what is not one
// address leaves nothing.
func TestRecord_NeverKeepsTheAddress(t *testing.T) {
	st := &fakeStore{err: errors.New("database away")}
	logs := &bytes.Buffer{}
	s := NewService(st, testKey, logger.New(logger.Config{Level: "debug", Format: "json", Output: logs}))
	s.delay = time.Hour
	s.Record(from("203.0.113.7"), "person@example.com", dom.PasswordNoLocalPassword)
	s.Flush(context.Background())
	if out := logs.String(); !strings.Contains(out, "not recorded") || strings.Contains(out, "person") || strings.Contains(out, "203.0.113") {
		t.Fatalf("a failed write is logged without the address: %s", out)
	}

	st.err = nil
	s.Flush(context.Background()) // the marker of the failed write
	st.notKept = nil
	for _, typed := range []string{"MySecret!Pass", "", "person", strings.Repeat("x", 1<<20) + "@example.com"} {
		s.Record(from("203.0.113.7"), typed, dom.PasswordNoLocalPassword)
	}
	s.Record(from("203.0.113.7"), "person@example.com", "made_up")
	s.Flush(context.Background())
	if len(st.groups) != 0 || len(st.notKept) != 0 {
		t.Fatalf("recorded %+v %v", st.groups, st.notKept)
	}

	other := NewService(st, []byte("another-key"), nil)
	if s.hash("person@example.com") == other.hash("person@example.com") {
		t.Fatal("the hash does not depend on the key")
	}
}

// Tries of a write that failed are counted as not kept, so the reader is told
// that the day is not complete.
func TestRecord_FailedWriteIsMarked(t *testing.T) {
	st := &fakeStore{err: errors.New("database away")}
	s, now := newTestService(st)
	for range 3 {
		s.Record(from("203.0.113.7"), "a@example.com", dom.PasswordNoLocalPassword)
	}
	s.Record(from("203.0.113.7"), "b@example.com", dom.PasswordNoLocalPassword)
	s.Flush(context.Background())
	s.Flush(context.Background()) // fails again
	st.err = nil
	s.Record(from("203.0.113.7"), "a@example.com", dom.PasswordNoLocalPassword)
	s.Flush(context.Background())
	if len(st.groups) != 1 || st.groups[0].Tries != 1 || st.notKept[dom.Day(*now)] != 4 {
		t.Fatalf("groups %+v, not kept %v; want one new try and 4 not kept", st.groups, st.notKept)
	}
}

func TestRecord_WithoutAKeyNothingIsKept(t *testing.T) {
	st := &fakeStore{}
	s := NewService(st, nil, nil)
	s.Record(from("203.0.113.7"), "person@example.com", dom.PasswordNoLocalPassword)
	s.Flush(context.Background())
	if st.writes != 0 {
		t.Fatal("an unkeyed hash of an address was written")
	}
	var none *Service
	none.Record(context.Background(), "person@example.com", dom.PasswordNoLocalPassword)
	none.Flush(context.Background())
}

// Scenario 10: one network cannot use up the day, a repeat costs it nothing,
// and the next day it has a new share.
func TestRecord_ShareOfOneNetwork(t *testing.T) {
	st := &fakeStore{}
	s, now := newTestService(st)
	flush := func() (n int) {
		st.groups = nil
		s.Flush(context.Background())
		return len(st.groups)
	}
	for i := range perNetworkDay + 50 {
		s.Record(from(fmt.Sprintf("203.0.113.%d", i%250)), fmt.Sprintf("p%d@example.com", i), dom.PasswordNoLocalPassword)
	}
	today := dom.Day(*now)
	if n := flush(); n != perNetworkDay || st.notKept[today] != 50 {
		t.Fatalf("one network: %d groups, %d not kept", n, st.notKept[today])
	}
	s.Record(from("203.0.113.9"), "p1@example.com", dom.PasswordNoLocalPassword)
	s.Record(from("198.51.100.9"), "new@example.com", dom.PasswordNoLocalPassword)
	if n := flush(); n != 2 || st.notKept[today] != 50 {
		t.Fatalf("a repeat and another network: %d groups, %d not kept", n, st.notKept[today])
	}
	*now = now.Add(24 * time.Hour)
	s.Record(from("203.0.113.9"), "p999@example.com", dom.PasswordNoLocalPassword)
	if n := flush(); n != 1 {
		t.Fatalf("the next day: %d groups", n)
	}
}

// Whatever arrives, memory is bounded and nothing is lost silently.
func TestRecord_MemoryIsBounded(t *testing.T) {
	st := &fakeStore{}
	s, now := newTestService(st)
	const sent = 30000
	for i := range sent {
		s.Record(from(fmt.Sprintf("10.%d.%d.1", i/250, i%250)), fmt.Sprintf("p%d@example.com", i), dom.PasswordNoLocalPassword)
		if i%maxWaiting == maxWaiting-1 {
			s.Flush(context.Background())
		}
	}
	for i := range 5000 {
		s.Record(from(fmt.Sprintf("10.0.%d.1", i%250)), fmt.Sprintf("q%d@example.com", i), dom.PasswordNoLocalPassword)
	}
	if len(s.waiting) > maxWaiting || len(s.networks) > maxNetworks || len(s.seen) > maxSeen {
		t.Fatalf("waiting %d, networks %d, seen %d", len(s.waiting), len(s.networks), len(s.seen))
	}
	s.Flush(context.Background())
	if got := int64(len(st.groups)) + st.notKept[dom.Day(*now)]; got != sent+5000 {
		t.Fatalf("%d of %d tries accounted for", got, sent+5000)
	}
}

// Scenario 13: a database that hangs does not hold up a try.
func TestRecord_DoesNotWaitForTheDatabase(t *testing.T) {
	st := &fakeStore{hold: make(chan struct{})}
	s, _ := newTestService(st)
	s.Record(from("203.0.113.7"), "a@example.com", dom.PasswordNoLocalPassword)
	written := make(chan struct{})
	go func() { s.Flush(context.Background()); close(written) }()
	for { // until the write has begun
		s.mu.Lock()
		begun := s.waiting == nil
		s.mu.Unlock()
		if begun {
			break
		}
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	go func() {
		for i := range 500 {
			s.Record(from("198.51.100.7"), fmt.Sprintf("b%d@example.com", i%100), dom.PasswordNoLocalPassword)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a try waited for the write")
	}
	close(st.hold)
	<-written
}

// The tries of a few seconds are written without anybody asking.
func TestRecord_IsWrittenSoon(t *testing.T) {
	st := &fakeStore{}
	s := NewService(st, testKey, nil)
	s.delay = 10 * time.Millisecond
	for round := 1; round <= 2; round++ {
		s.Record(from("203.0.113.7"), "a@example.com", dom.PasswordNoLocalPassword)
		for i := 0; ; i++ {
			st.mu.Lock()
			n := st.writes
			st.mu.Unlock()
			if n == round {
				break
			}
			if i > 500 {
				t.Fatalf("round %d was not written", round)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func BenchmarkRecord(b *testing.B) {
	s, _ := newTestService(&fakeStore{})
	ctx := from("203.0.113.7")
	for b.Loop() {
		s.Record(ctx, "person@example.com", dom.PasswordNoLocalPassword)
	}
}
