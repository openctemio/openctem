package redis

import (
	"context"
	"testing"
	"time"

	redislib "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestAssistantRunStore(t *testing.T) {
	rc, ok := testRedis(t).(*redislib.Client)
	if !ok {
		t.Skip("needs a single-node client")
	}
	s := NewAssistantRunStore(&Client{client: rc, logger: logger.NewNop()})
	ctx := context.Background()
	tenant, user, other := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()

	ids := map[string]string{}
	last := func(u string) string { ids[u] = shared.NewID().String(); return ids[u] }
	take := func(u string, hourly, daily int) (bool, time.Duration) {
		t.Helper()
		ok, retry, err := s.Take(ctx, tenant, u, last(u), hourly, daily)
		if err != nil {
			t.Fatal(err)
		}
		return ok, retry
	}
	for range 2 {
		if ok, _ := take(user, 2, 10); !ok {
			t.Fatal("refused within the limit")
		}
	}
	if ok, retry := take(user, 2, 10); ok || retry <= 0 || retry > time.Hour {
		t.Fatalf("over the hour limit: %v, retry %v", ok, retry)
	}
	if ok, retry := take(user, 10, 2); ok || retry <= time.Hour {
		t.Fatalf("over the day limit: %v, retry %v", ok, retry)
	}
	if ok, _ := take(user, 0, 0); !ok {
		t.Fatal("unlimited must pass")
	}
	if ok, _ := take(user, 3, 10); !ok {
		t.Fatal("a refused question must not be counted")
	}
	if ok, _ := take(other, 1, 1); !ok {
		t.Fatal("another person has their own limit")
	}

	if err := s.GiveBack(ctx, tenant, other, ids[other]); err != nil {
		t.Fatal(err)
	}
	if ok, _ := take(other, 1, 1); !ok {
		t.Fatal("a question given back must not count")
	}

	conv := shared.NewID().String()
	start := func(run string) bool {
		t.Helper()
		ok, err := s.Start(ctx, conv, run, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	canceled := func(run string) bool {
		t.Helper()
		ok, err := s.Canceled(ctx, conv, run)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if err := s.Cancel(ctx, conv, time.Minute); err != nil {
		t.Fatal(err)
	}
	if !start("one") || canceled("one") {
		t.Fatal("a cancel sent before a run must not stop it")
	}
	if start("two") {
		t.Fatal("a conversation answers one question at a time")
	}
	if err := s.Cancel(ctx, conv, time.Minute); err != nil || !canceled("one") {
		t.Fatalf("cancel: %v", err)
	}
	if err := s.End(ctx, conv, "two"); err != nil || start("two") {
		t.Fatal("only the run that holds the claim releases it")
	}
	if err := s.End(ctx, conv, "one"); err != nil || !start("two") || canceled("two") {
		t.Fatalf("the next question is stopped by the old cancel (%v)", err)
	}
}
