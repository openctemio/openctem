package redis

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// AssistantRunStore counts each person's questions to the in-product
// assistant and tracks running answers across API instances
// (docs/architecture/ai-assistant.md). It holds ids and times only, never a
// question or an answer.
type AssistantRunStore struct {
	client *Client
}

// NewAssistantRunStore returns a store on client.
func NewAssistantRunStore(client *Client) *AssistantRunStore {
	return &AssistantRunStore{client: client}
}

var (
	// assistantTake counts one question against the hour and the day windows
	// together: refused by either, neither is counted. Returns {allowed,
	// milliseconds until the full window frees a question}.
	assistantTake = redis.NewScript(`
		local now = tonumber(ARGV[1])
		local wait = 0
		for i = 1, 2 do
			local window, limit = tonumber(ARGV[2 * i]), tonumber(ARGV[2 * i + 1])
			if limit > 0 then
				redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now - window)
				if redis.call('ZCARD', KEYS[i]) >= limit then
					local count = redis.call('ZCARD', KEYS[i])
					local free = redis.call('ZRANGE', KEYS[i], count - limit, count - limit, 'WITHSCORES')
					wait = math.max(wait, tonumber(free[2]) + window - now)
				end
			end
		end
		if wait > 0 then return {0, wait} end
		for i = 1, 2 do
			local window, limit = tonumber(ARGV[2 * i]), tonumber(ARGV[2 * i + 1])
			if limit > 0 then
				redis.call('ZADD', KEYS[i], now, ARGV[6])
				redis.call('PEXPIRE', KEYS[i], window)
			end
		end
		return {1, 0}
	`)
	// assistantEnd releases a claim only for the run that holds it.
	assistantEnd = redis.NewScript(`
		if redis.call('GET', KEYS[1]) == ARGV[1] then
			return redis.call('DEL', KEYS[1], KEYS[2])
		end
		return 0
	`)
	// assistantCancel marks the run that holds the conversation now, so a
	// cancel can never stop the next question.
	assistantCancel = redis.NewScript(`
		local run = redis.call('GET', KEYS[1])
		if run then redis.call('SET', KEYS[2], run, 'PX', ARGV[1]) end
		return 0
	`)
)

// Take counts one question of the person (0 = no limit on that window).
func (s *AssistantRunStore) Take(ctx context.Context, tenantID, userID, id string, hourly, daily int) (bool, time.Duration, error) {
	if hourly <= 0 && daily <= 0 {
		return true, 0, nil
	}
	res, err := assistantTake.Run(ctx, s.client.Client(), assistantAskedKeys(tenantID, userID),
		time.Now().UnixMilli(), time.Hour.Milliseconds(), hourly, (24 * time.Hour).Milliseconds(), daily, id).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(res) != 2 {
		return false, 0, errors.New("assistant: unexpected answer from the question counter")
	}
	return res[0] == 1, time.Duration(res[1]) * time.Millisecond, nil
}

func assistantAskedKeys(tenantID, userID string) []string {
	base := "assistant:asked:{" + tenantID + ":" + userID + "}"
	return []string{base + ":h", base + ":d"}
}

// GiveBack uncounts one question.
func (s *AssistantRunStore) GiveBack(ctx context.Context, tenantID, userID, id string) error {
	for _, key := range assistantAskedKeys(tenantID, userID) {
		if err := s.client.Client().ZRem(ctx, key, id).Err(); err != nil {
			return err
		}
	}
	return nil
}

func assistantRunKeys(conversationID string) []string {
	return []string{"assistant:run:{" + conversationID + "}", "assistant:cancel:{" + conversationID + "}"}
}

// Start claims the conversation for runID.
func (s *AssistantRunStore) Start(ctx context.Context, conversationID, runID string, ttl time.Duration) (bool, error) {
	return s.client.SetNX(ctx, assistantRunKeys(conversationID)[0], runID, ttl)
}

// Cancel asks the running answer to stop; nothing happens when none runs.
func (s *AssistantRunStore) Cancel(ctx context.Context, conversationID string, ttl time.Duration) error {
	return assistantCancel.Run(ctx, s.client.Client(), assistantRunKeys(conversationID), ttl.Milliseconds()).Err()
}

// Canceled reports whether runID was asked to stop.
func (s *AssistantRunStore) Canceled(ctx context.Context, conversationID, runID string) (bool, error) {
	v, err := s.client.Client().Get(ctx, assistantRunKeys(conversationID)[1]).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	return v == runID, err
}

// End releases the claim of runID.
func (s *AssistantRunStore) End(ctx context.Context, conversationID, runID string) error {
	return assistantEnd.Run(ctx, s.client.Client(), assistantRunKeys(conversationID), runID).Err()
}
