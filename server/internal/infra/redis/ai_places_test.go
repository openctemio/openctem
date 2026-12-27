package redis

import (
	"context"
	"os"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/internal/infra/llm/placestest"
	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestAIPlaces_Redis(t *testing.T) {
	host, port := os.Getenv("REDIS_HOST"), os.Getenv("REDIS_PORT")
	if host == "" || port == "" {
		testdb.Skipf(t, "REDIS_HOST and REDIS_PORT not set")
	}
	c := goredis.NewClient(&goredis.Options{Addr: host + ":" + port})
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Ping(context.Background()).Err(); err != nil {
		testdb.Skipf(t, "cannot reach Redis: %v", err)
	}
	s := NewAIPlaces(&Client{client: c})
	placestest.Run(t, s, time.Sleep)
	later := func(conn string, d time.Duration) {
		// The clock is the server's: what it noted is made older instead.
		key := aiPacePrefix + conn
		for _, at := range []string{"rest", "cut", "asked", "began"} {
			if ok, err := c.HExists(t.Context(), key, at).Result(); err != nil || !ok {
				continue
			}
			if err := c.HIncrBy(t.Context(), key, at, -d.Milliseconds()).Err(); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("rests longer after each failed try", func(t *testing.T) { placestest.RestsLonger(t, s, time.Sleep, later) })
	t.Run("comes back after a refusal", func(t *testing.T) { placestest.ComesBack(t, s, time.Sleep, later) })
}
