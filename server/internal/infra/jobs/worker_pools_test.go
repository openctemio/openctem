package jobs

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hibiken/asynq"

	"github.com/openctemio/openctem/server/internal/testdb"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// slowTriage holds every worker it gets until released, after `waits` attempts
// that found no place.
type slowTriage struct {
	waits, tries, running atomic.Int64
	release               chan struct{}
	left                  atomic.Bool
}

func (s *slowTriage) ProcessTriage(ctx context.Context, _, _, _ shared.ID) error {
	if s.tries.Add(1) <= s.waits.Load() {
		return &aitriagedom.WaitsError{After: 10 * time.Millisecond}
	}
	s.left.Store(aitriagedom.RetriesLeft(ctx) && aitriagedom.Retried(ctx) == 0)
	s.running.Add(1)
	defer s.running.Add(-1)
	select {
	case <-s.release:
	case <-ctx.Done():
	}
	return nil
}

func (*slowTriage) GiveUp(context.Context, shared.ID, shared.ID) error { return nil }

// A slow model takes every AI worker, and a task of another queue still runs at
// once; an attempt that waited more often than there are retries used up none.
func TestWorker_AITriageHasItsOwnPool(t *testing.T) {
	host, port := os.Getenv("REDIS_HOST"), os.Getenv("REDIS_PORT")
	if host == "" || port == "" {
		testdb.Skipf(t, "REDIS_HOST and REDIS_PORT not set")
	}
	opt := asynq.RedisClientOpt{Addr: host + ":" + port, DB: 9}
	insp := asynq.NewInspector(opt)
	defer insp.Close()
	for _, q := range []string{aiTriageQueue, "email"} {
		_ = insp.DeleteQueue(q, true)
	}
	triage := &slowTriage{release: make(chan struct{})}
	triage.waits.Store(aiTriageMaxRetry + 3)
	w, err := NewWorker(WorkerConfig{RedisAddr: opt.Addr, RedisDB: opt.DB, Concurrency: 1, AIConcurrency: 1}, nil, logger.NewNop(),
		WithAITriageProcessor(triage))
	if err != nil {
		t.Fatal(err)
	}
	mail := make(chan struct{}, 1)
	w.mux.HandleFunc("test:mail", func(context.Context, *asynq.Task) error { mail <- struct{}{}; return nil })
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	defer close(triage.release)

	c, err := NewClient(ClientConfig{RedisAddr: opt.Addr, RedisDB: opt.DB}, logger.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := shared.NewID().String()
	if err := c.EnqueueAITriage(context.Background(), AITriagePayload{ResultID: id, TenantID: id, FindingID: id}, 0); err != nil {
		t.Fatal(err)
	}
	for begin := time.Now(); triage.running.Load() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Since(begin) > 60*time.Second {
			t.Fatalf("the run was given up after %d attempts that waited", triage.tries.Load())
		}
	}
	if !triage.left.Load() {
		t.Error("waiting used up attempts")
	}
	if _, err := c.client.Enqueue(asynq.NewTask("test:mail", nil), asynq.Queue("email")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-mail:
	case <-time.After(10 * time.Second):
		t.Error("another task waits for the AI model")
	}
}
