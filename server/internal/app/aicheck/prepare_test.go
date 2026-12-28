package aicheck

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// preparing is a check that is being prepared: the store, the rights and the
// questions around it.
type preparing struct {
	aicheckdom.Store
	mu          sync.Mutex
	check       aicheckdom.Stored
	left        []shared.ID
	stored      []aicheckdom.Item
	rounds      int
	ready       chan struct{}
	now, most   int
	refused     map[shared.ID]bool
	unknown     shared.ID
	askedPeople map[shared.ID]int
}

func newPreparing(findings int) *preparing {
	p := &preparing{ready: make(chan struct{}), refused: map[shared.ID]bool{}, askedPeople: map[shared.ID]int{}}
	p.check = aicheckdom.Stored{ID: shared.NewID(), Tenant: shared.NewID(), Runner: shared.NewID(), Again: true}
	p.check.State = aicheckdom.StatePreparing
	for range findings {
		p.left = append(p.left, shared.NewID())
	}
	return p
}

func (p *preparing) engine() *Engine {
	return NewEngine(p, p, p, p, logger.NewNop())
}

func (p *preparing) Working(context.Context) ([]aicheckdom.Working, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.check.State != aicheckdom.StatePreparing {
		return nil, nil
	}
	p.rounds++
	return []aicheckdom.Working{{Tenant: p.check.Tenant, Check: p.check.ID, State: p.check.State}}, nil
}

func (p *preparing) Get(context.Context, shared.ID, shared.ID) (*aicheckdom.Stored, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.check
	return &s, nil
}

func (p *preparing) Unprepared(_ context.Context, _, _ shared.ID, n int) ([]shared.ID, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]shared.ID(nil), p.left[:min(n, len(p.left))]...), nil
}

func (p *preparing) Prepare(_ context.Context, _, _ shared.ID, items []aicheckdom.Item) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stored = append(p.stored, items...)
	p.left = p.left[len(items):]
	return nil
}

func (p *preparing) Ready(context.Context, shared.ID, shared.ID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.check.State = aicheckdom.StateReady
	close(p.ready)
	return nil
}

func (p *preparing) Place(context.Context, shared.ID) (Place, error) { return Place{}, nil }

func (p *preparing) Holds(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

// MayTriage takes a moment, as the reads behind it do.
func (p *preparing) MayTriage(_ context.Context, _, person, finding shared.ID) (bool, error) {
	p.mu.Lock()
	p.askedPeople[person]++
	p.now++
	p.most = max(p.most, p.now)
	refused, unknown := p.refused[finding], p.unknown == finding
	p.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	p.mu.Lock()
	p.now--
	p.mu.Unlock()
	if unknown {
		return false, errors.New("not known now")
	}
	return !refused, nil
}

func (p *preparing) Describe(_ context.Context, _ shared.ID, findings []shared.ID) (out []aicheckdom.Item, _ error) {
	for _, f := range findings {
		out = append(out, aicheckdom.Item{Finding: f, Key: f.String()})
	}
	return out, nil
}

// Thousands of findings are not prepared one after the other: several at a
// time, and not so many that the database has no room for people.
func TestPrepare_SeveralAtATime(t *testing.T) {
	p := newPreparing(prepareAtOnce)
	want := append([]shared.ID(nil), p.left...)
	p.refused[want[3]], p.refused[want[150]] = true, true
	p.engine().Round(t.Context())

	require.GreaterOrEqual(t, p.most, 4)
	require.LessOrEqual(t, p.most, 10)
	require.Equal(t, map[shared.ID]int{p.check.Runner: prepareAtOnce}, p.askedPeople, "each finding is asked for once, for the person of the check")
	require.Len(t, p.stored, prepareAtOnce)
	for i, it := range p.stored {
		require.Equal(t, want[i], it.Finding)
		if p.refused[it.Finding] {
			require.Equal(t, aicheckdom.LeftOutNoAccess, it.LeftOut)
			require.Empty(t, it.Key, "nothing is described for whoever may not see it")
			continue
		}
		require.Equal(t, aicheckdom.Item{Finding: want[i], Key: want[i].String()}, it)
	}
}

// Rights that are not known are never a yes: nothing of the step is stored, and
// the next look tries it again, not at once.
func TestPrepare_UnknownRightsStoreNothing(t *testing.T) {
	p := newPreparing(prepareAtOnce)
	p.unknown = p.left[120]
	e := p.engine()
	e.Start(t.Context())
	time.Sleep(500 * time.Millisecond)
	e.Stop()
	require.Empty(t, p.stored)
	require.Equal(t, 1, p.rounds)
}

// The next findings are prepared at once, without a pause in between.
func TestPrepare_NoPauseBetweenSteps(t *testing.T) {
	p := newPreparing(2*prepareAtOnce + 1)
	e := p.engine()
	e.Start(t.Context())
	defer e.Stop()
	select {
	case <-p.ready:
	case <-time.After(look - time.Second):
		t.Fatalf("%d of %d findings are prepared", len(p.stored), 2*prepareAtOnce+1)
	}
	require.Len(t, p.stored, 2*prepareAtOnce+1)
}
