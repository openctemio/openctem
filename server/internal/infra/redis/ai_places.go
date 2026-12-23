package redis

import (
	"context"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/internal/infra/llm"
)

// AIPlaces keeps the places of each AI model connection across API replicas
// (llm.PlaceStore). They live in Redis and not in Postgres: a place is worth
// seconds, it is renewed while a call runs, and it must go by itself when a
// process dies, which a key that expires does without a sweep. Losing them
// costs a moment with a few calls too many, never a request: what waits is a
// row in Postgres. The keys hold no question, no answer and no person.
//
// Times are the Redis server's, so clocks of the replicas do not matter.
type AIPlaces struct{ client *Client }

// NewAIPlaces returns the store on client.
func NewAIPlaces(client *Client) *AIPlaces { return &AIPlaces{client: client} }

var _ llm.PlaceStore = (*AIPlaces)(nil)

const (
	aiPlacesPrefix = "ai:places:"
	aiHoldPrefix   = "ai:hold:"
	aiClaimPrefix  = "ai:claim:"
	// aiHoldTTL forgets a hold nobody asked about.
	aiHoldTTL = time.Hour
)

const aiNow = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
`

// aiEnter: KEYS places, hold, claims of people who wait; ARGV token, places for
// this kind of call, person, ttl ms, retry ms, claim ttl ms.
// Answers {ms to wait, held}; {0, 0} is a place.
var aiEnter = goredis.NewScript(aiNow + `
local left = tonumber(redis.call('HGET', KEYS[2], 'until') or '0') - now
if left > 0 then return {left, 1} end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
local free = tonumber(ARGV[2])
if redis.call('EXISTS', KEYS[2]) == 1 then free = 1 end
local used = redis.call('ZCARD', KEYS[1])
if ARGV[3] == '0' then used = used + redis.call('ZCARD', KEYS[3]) end
if used >= free then
  if ARGV[3] == '1' then
    redis.call('ZADD', KEYS[3], now + tonumber(ARGV[6]), ARGV[1])
    redis.call('PEXPIRE', KEYS[3], tonumber(ARGV[6]) * 2)
  end
  return {tonumber(ARGV[5]), 0}
end
redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[4]), ARGV[1])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[4]) * 2)
return {0, 0}
`)

var aiRenew = goredis.NewScript(aiNow + `
redis.call('ZADD', KEYS[1], 'XX', now + tonumber(ARGV[2]), ARGV[1])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[2]) * 2)
return 0
`)

// aiDown: KEYS hold; ARGV ago ms, min ms, max ms, ttl ms, told ms. Answers the hold.
var aiDown = goredis.NewScript(aiNow + `
local opened = tonumber(redis.call('HGET', KEYS[1], 'opened') or '0')
local told = math.min(tonumber(ARGV[5]), tonumber(ARGV[3]))
if opened > 0 and now - tonumber(ARGV[1]) <= opened then
  local ends = math.max(tonumber(redis.call('HGET', KEYS[1], 'until')), now + told)
  redis.call('HSET', KEYS[1], 'until', ends)
  return math.max(ends - now, tonumber(ARGV[2]))
end
local hold = math.min(math.max(2 * tonumber(redis.call('HGET', KEYS[1], 'backoff') or '0'), tonumber(ARGV[2])), tonumber(ARGV[3]))
redis.call('HSET', KEYS[1], 'backoff', hold, 'until', now + math.max(hold, told), 'opened', now)
redis.call('PEXPIRE', KEYS[1], ARGV[4])
return math.max(hold, told)
`)

var aiUp = goredis.NewScript(aiNow + `
local opened = tonumber(redis.call('HGET', KEYS[1], 'opened') or '0')
if opened > 0 and now - tonumber(ARGV[1]) > opened then redis.call('DEL', KEYS[1]) end
return 0
`)

// Enter implements llm.PlaceStore.
func (s *AIPlaces) Enter(ctx context.Context, conn, token string, places int, person bool, ttl time.Duration) (time.Duration, bool, error) {
	who := "1"
	if !person {
		who, places = "0", llm.BackgroundPlaces(places)
	}
	got, err := aiEnter.Run(ctx, s.client.Client(), []string{aiPlacesPrefix + conn, aiHoldPrefix + conn, aiClaimPrefix + conn},
		token, places, who, ttl.Milliseconds(), llm.PlaceRetry.Milliseconds(), llm.ClaimTTL.Milliseconds()).Int64Slice()
	if err != nil {
		return 0, false, err
	}
	return time.Duration(got[0]) * time.Millisecond, got[1] == 1, nil
}

// Renew implements llm.PlaceStore.
func (s *AIPlaces) Renew(ctx context.Context, conn, token string, ttl time.Duration) error {
	return aiRenew.Run(ctx, s.client.Client(), []string{aiPlacesPrefix + conn}, token, ttl.Milliseconds()).Err()
}

// Leave implements llm.PlaceStore.
func (s *AIPlaces) Leave(ctx context.Context, conn, token string) error {
	return s.client.Client().ZRem(ctx, aiPlacesPrefix+conn, token).Err()
}

// Down implements llm.PlaceStore.
func (s *AIPlaces) Down(ctx context.Context, conn string, ago, told time.Duration) (time.Duration, error) {
	ms, err := aiDown.Run(ctx, s.client.Client(), []string{aiHoldPrefix + conn},
		ago.Milliseconds(), llm.HoldMin.Milliseconds(), llm.HoldMax.Milliseconds(), aiHoldTTL.Milliseconds(), told.Milliseconds()).Int64()
	return time.Duration(ms) * time.Millisecond, err
}

// Up implements llm.PlaceStore.
func (s *AIPlaces) Up(ctx context.Context, conn string, ago time.Duration) error {
	return aiUp.Run(ctx, s.client.Client(), []string{aiHoldPrefix + conn}, ago.Milliseconds()).Err()
}
