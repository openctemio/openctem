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
	placestest.Run(t, NewAIPlaces(&Client{client: c}), time.Sleep)
}
