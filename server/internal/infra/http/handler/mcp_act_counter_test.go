package handler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/redis"
)

func TestMemoryActCounter(t *testing.T) {
	c := newMemoryActCounter(2, time.Hour)
	ask := func(key string) bool {
		r, err := c.Allow(context.Background(), key)
		return err == nil && r.Allowed
	}
	if first, second, third := ask("a"), ask("a"), ask("a"); !first || !second || third || !ask("b") {
		t.Error("two in the window, for each key on its own")
	}
	c.seen["a"][0] = time.Now().Add(-2 * time.Hour)
	if !ask("a") || ask("a") {
		t.Error("one that is older than the window counts no more")
	}
}

type brokenCounter struct{}

func (brokenCounter) Allow(context.Context, string) (*redis.MiddlewareRateLimitResult, error) {
	return nil, errors.New("down")
}
