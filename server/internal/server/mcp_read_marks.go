package server

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/redis"
)

// mcpReadMarks keeps in redis which MCP connection read the evidence of which
// finding, so that every replica of the API sees the same reads.
type mcpReadMarks struct{ client *redis.Client }

func (m mcpReadMarks) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := m.client.Get(ctx, key)
	if errors.Is(err, redis.ErrKeyNotFound) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (m mcpReadMarks) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return m.client.Set(ctx, key, value, ttl)
}
