package aitriage

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// connQueue is memQueue with several connections: the platform's, and one for
// each organization with a model of its own.
type connQueue struct {
	*memQueue
	own     map[shared.ID]bool
	stopped map[string]bool // listed, but a claim gets nothing (paused just now)
	started []string        // the connection of each run, in the order they began
	looks   int
}

func (q *connQueue) name(t shared.ID) string {
	mode := tenant.AIModePlatform
	if q.own[t] {
		mode = tenant.AIModeBYOK
	}
	name, _ := llm.ConnectionOf(mode, t.String())
	return name
}

func (q *connQueue) Connections(context.Context) (out []aitriagedom.QueuedConnection, _ error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.looks++
	with := map[string][]shared.ID{}
	for _, r := range q.runs {
		if name := q.name(r.Tenant); q.waiting(r) && !slices.Contains(with[name], r.Tenant) {
			with[name] = append(with[name], r.Tenant)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(with)) {
		out = append(out, aitriagedom.QueuedConnection{Connection: name, Tenants: with[name]})
	}
	return out, nil
}

func (q *connQueue) Claim(_ context.Context, connection string, _ int) ([]aitriagedom.ClaimedRun, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped[connection] {
		return nil, nil
	}
	for _, r := range q.runs {
		if q.name(r.Tenant) != connection || !q.waiting(r) {
			continue
		}
		if err := r.row.MarkProcessing(); err != nil {
			return nil, err
		}
		r.Claim++
		r.until = time.Now().Add(aitriagedom.ClaimLease)
		q.started = append(q.started, connection)
		return []aitriagedom.ClaimedRun{r.ClaimedRun}, nil
	}
	return nil, nil
}

func (q *connQueue) order() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.started)
}

// factoryOf gives each connection its own model and places.
type factoryOf map[string]llm.Provider

func (f factoryOf) CreateProviderForTenant(t string, s tenant.AISettings) (llm.Provider, error) {
	name, _ := llm.ConnectionOf(s.Mode, t)
	return f[name], nil
}

type turnsRig struct {
	*workerRig
	q      *connQueue
	models factoryOf
	w      *QueueWorker
}

// newTurnsRig has a worker, not started, and the given number of organizations
// with a model of their own, in the order of their connections' names.
func newTurnsRig(t *testing.T, own int) (*turnsRig, []shared.ID) {
	r := &turnsRig{workerRig: newWorkerRig(t, &smallModel{size: 1}), models: factoryOf{}}
	orgs := make([]shared.ID, own)
	r.q = &connQueue{memQueue: r.workerRig.q, own: map[shared.ID]bool{}, stopped: map[string]bool{}}
	for i := range orgs {
		orgs[i] = shared.NewID()
		r.q.own[orgs[i]] = true
	}
	slices.SortFunc(orgs, func(a, b shared.ID) int { return cmp.Compare(a.String(), b.String()) })
	r.svc.SetAISettingsRepository(settingsOf{r.ai, r.q.own})
	r.svc.SetRequesterRights(r.rights)
	r.svc.llmFactory = r.models
	r.w = NewQueueWorker(r.svc, r.q, logger.NewNop())
	return r, orgs
}

// answers gives an organization's connection a model that answers after takes.
func (r *turnsRig) answers(org shared.ID, places int, takes time.Duration) {
	name := r.q.name(org)
	r.models[name] = llm.WithPlaces(&smallModel{size: 1000, takes: takes}, r.store, name, places)
}

func (r *turnsRig) wait(org shared.ID, runs int) {
	r.tenantID = org
	for range runs {
		r.press(aitriagedom.LanePress, shared.NewID())
	}
}

func count(in []string, name string) (n int) {
	for _, s := range in {
		if s == name {
			n++
		}
	}
	return n
}

// Two connections with many places and much work take every worker. A single run
// of a third one starts with the first worker that gets free, not after all of
// theirs, and the two busy ones get the same.
func TestQueueWorker_ConnectionsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, own := newTurnsRig(t, 2)
		platform := shared.NewID()
		for _, org := range own {
			r.answers(org, 100, time.Minute)
			r.wait(org, 60)
		}
		r.answers(platform, 5, time.Minute)
		r.w.Start(t.Context())
		defer r.w.Stop()
		time.Sleep(time.Second)
		first := r.q.order()
		require.Len(t, first, queueWorkers)
		assert.Equal(t, queueWorkers/2, count(first, r.q.name(own[0])), "the busy connections share the workers")

		r.wait(platform, 1)
		r.w.Wake()
		began := time.Now()
		r.until(10*time.Minute, func() bool { return slices.Contains(r.q.order(), "platform") })
		require.LessOrEqual(t, time.Since(began), time.Minute+2*time.Second, "it waits for one answer at most")
		r.until(20*time.Minute, r.settled)
		require.Len(t, r.q.order(), 121)
	})
}

// One worker, so that the order is seen run by run. A connection whose claim gets
// nothing, or whose places are all taken, costs the others no turn.
func TestQueueWorker_NoTurnIsLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, own := newTurnsRig(t, 4)
		r.w.slots = make(chan struct{}, 1)
		for _, org := range own {
			r.answers(org, 1, 10*time.Second)
			r.wait(org, 2)
		}
		paused, full := own[0], own[2]
		r.q.stopped[r.q.name(paused)] = true
		_, _, err := r.store.Enter(t.Context(), r.q.name(full), "somebody", 1, false, time.Hour)
		require.NoError(t, err)

		r.w.Start(t.Context())
		defer r.w.Stop()
		time.Sleep(45 * time.Second)
		b, d := r.q.name(own[1]), r.q.name(own[3])
		require.Equal(t, []string{b, d, b, d}, r.q.order(), "a worker was never left without work")
	})
}

// turnCtx calls before every time the round asks whether it should go on, which
// it does before each connection's turn.
type turnCtx struct {
	context.Context
	before func()
}

func (c turnCtx) Err() error {
	c.before()
	return c.Context.Err()
}

// A worker that gets free in the middle of a round does not go past the
// connections that found none: the next run is still the next in turn.
func TestQueueWorker_AWorkerFreedInARoundKeepsTheTurn(t *testing.T) {
	for _, at := range []int{1, 2, 3, 4} {
		synctest.Test(t, func(t *testing.T) {
			r, own := newTurnsRig(t, 4)
			r.w.slots = make(chan struct{}, 1)
			for _, org := range own {
				r.answers(org, 1, 10*time.Second)
				r.wait(org, 2)
			}
			paused, full := own[0], own[2]
			r.q.stopped[r.q.name(paused)] = true
			_, _, err := r.store.Enter(t.Context(), r.q.name(full), "somebody", 1, false, time.Hour)
			require.NoError(t, err)
			defer r.w.wg.Wait()

			// The second was served last and holds the only worker, which gets
			// free before the at-th turn of the round.
			r.w.last = r.q.name(own[1])
			r.w.slots <- struct{}{}
			turns, busy := 0, true
			free := func() {
				if busy {
					busy = false
					<-r.w.slots
				}
			}
			r.w.drain(turnCtx{t.Context(), func() {
				if turns++; turns == at {
					free()
				}
			}})
			free()
			r.w.drain(t.Context())

			require.NotEmpty(t, r.q.order())
			assert.Equal(t, r.q.name(own[3]), r.q.order()[0], "freed before turn %d of the round", at)
		})
	}
}

// Two servers on one queue each take turns themselves: no connection is passed
// over, however their rounds fall together.
func TestQueueWorker_ConnectionsTakeTurnsOnTwoServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, own := newTurnsRig(t, 3)
		for _, org := range own {
			r.answers(org, 5, 10*time.Second)
			r.wait(org, 8)
		}
		second := NewQueueWorker(r.svc, r.q, logger.NewNop())
		for _, w := range []*QueueWorker{r.w, second} {
			w.slots = make(chan struct{}, 1)
			w.Start(t.Context())
			defer w.Stop()
		}
		r.until(10*time.Minute, r.settled)

		order := r.q.order()
		require.Len(t, order, 24)
		for i := range order {
			of := make([]int, len(own))
			for j, org := range own {
				of[j] = count(order[:i+1], r.q.name(org))
			}
			assert.LessOrEqual(t, slices.Max(of)-slices.Min(of), 2, "after %d runs: %v", i+1, of)
		}
	})
}

// The turn goes on after the connection served last, also when that one has no
// work any more and is not listed.
func TestQueueWorker_TheConnectionServedLastIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, own := newTurnsRig(t, 3)
		r.w.slots = make(chan struct{}, 1)
		for i, org := range own {
			r.answers(org, 5, 10*time.Second)
			r.wait(org, []int{3, 1, 3}[i]) // the second has one run only
		}
		r.w.Start(t.Context())
		defer r.w.Stop()
		r.until(5*time.Minute, r.settled)
		a, b, c := r.q.name(own[0]), r.q.name(own[1]), r.q.name(own[2])
		require.Equal(t, []string{a, b, c, a, c, a, c}, r.q.order())
	})
}

// A round ends when nobody can start: no work, no place, no worker.
func TestQueueWorker_ARoundEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, own := newTurnsRig(t, 3)
		r.w.drain(t.Context()) // no work
		for _, org := range own {
			r.answers(org, 1, time.Minute)
			r.wait(org, 1)
			_, _, err := r.store.Enter(t.Context(), r.q.name(org), "somebody", 1, false, time.Hour)
			require.NoError(t, err)
		}
		r.w.drain(t.Context()) // no place
		r.w.slots = make(chan struct{}, 1)
		r.w.slots <- struct{}{}
		r.w.drain(t.Context()) // no worker
		require.Empty(t, r.q.order())
		require.Equal(t, 3, r.q.looks, "one look at the queue for each round")
		require.True(t, strings.HasPrefix(r.q.name(own[0]), "byok:"))
	})
}
