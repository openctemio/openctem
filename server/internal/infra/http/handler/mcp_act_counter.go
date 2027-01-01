package handler

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/redis"
)

// ActCounter counts what one key does in a window; the redis counters of the
// API implement it.
type ActCounter interface {
	Allow(ctx context.Context, key string) (*redis.MiddlewareRateLimitResult, error)
}

// memoryActCounter is a sliding window in this process.
type memoryActCounter struct {
	limit  int
	window time.Duration

	mu   sync.Mutex
	seen map[string][]time.Time
}

func newMemoryActCounter(limit int, window time.Duration) *memoryActCounter {
	return &memoryActCounter{limit: limit, window: window, seen: map[string][]time.Time{}}
}

func (c *memoryActCounter) Allow(_ context.Context, key string) (*redis.MiddlewareRateLimitResult, error) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, at := range c.seen {
		at = slices.DeleteFunc(at, func(t time.Time) bool { return now.Sub(t) >= c.window })
		if len(at) == 0 {
			delete(c.seen, k)
		} else {
			c.seen[k] = at
		}
	}
	at := c.seen[key]
	if len(at) >= c.limit {
		retry := now.Add(c.window)
		if len(at) > 0 {
			retry = at[0].Add(c.window)
		}
		return &redis.MiddlewareRateLimitResult{RetryAt: retry}, nil
	}
	c.seen[key] = append(at, now)
	return &redis.MiddlewareRateLimitResult{Allowed: true, Remaining: c.limit - len(at) - 1}, nil
}
