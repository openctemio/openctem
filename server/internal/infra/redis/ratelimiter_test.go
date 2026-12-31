package redis

import (
	"context"
	"os"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AllowN takes all of n or none of it, as a daily limit of records needs.
func TestAllowN_AllOrNothing_Redis(t *testing.T) {
	host, port := os.Getenv("REDIS_HOST"), os.Getenv("REDIS_PORT")
	if host == "" || port == "" {
		testdb.Skipf(t, "REDIS_HOST and REDIS_PORT not set")
	}
	c := goredis.NewClient(&goredis.Options{Addr: host + ":" + port, Password: os.Getenv("REDIS_PASSWORD")})
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	if err := c.Ping(ctx).Err(); err != nil {
		testdb.Skipf(t, "cannot reach Redis: %v", err)
	}
	prefix := "test-allown-" + time.Now().Format("150405.000000000")
	rl, err := NewRateLimiter(&Client{client: c}, prefix, 10, time.Hour, logger.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Del(context.Background(), prefix+":app") })
	a := NewMiddlewareAdapter(rl)
	for i, step := range []struct {
		n, remaining int
		allowed      bool
	}{
		{n: 7, allowed: true, remaining: 3},
		{n: 4, allowed: false, remaining: 3}, // over what is left: none is taken
		{n: 3, allowed: true, remaining: 0},
		{n: 1, allowed: false, remaining: 0},
	} {
		res, err := a.AllowN(ctx, "app", step.n)
		if err != nil {
			t.Fatal(err)
		}
		if res.Allowed != step.allowed || res.Remaining != step.remaining {
			t.Errorf("step %d, n=%d: allowed %v, %d left", i, step.n, res.Allowed, res.Remaining)
		}
	}
}
