package middleware_test

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	redisinfra "github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// realRedis connects to the Redis of REDIS_HOST and REDIS_PORT.
func realRedis(t *testing.T) *redisinfra.Client {
	t.Helper()
	host := os.Getenv("REDIS_HOST")
	if host == "" {
		testdb.Skipf(t, "REDIS_HOST not set")
	}
	port, err := strconv.Atoi(os.Getenv("REDIS_PORT"))
	if err != nil {
		port = 6379
	}
	client, err := redisinfra.New(&config.RedisConfig{
		Host: host, Port: port, Password: os.Getenv("REDIS_PASSWORD"), PoolSize: 4,
		DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
	}, logger.NewNop())
	if err != nil {
		t.Fatalf("redis: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}
