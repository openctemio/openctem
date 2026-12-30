package redis

import (
	"context"
	"fmt"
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
	aiLimitPrefix  = "ai:limit:"
	// aiPacePrefix is what a connection that finds its number learned. A chosen
	// number does not look at it.
	aiPacePrefix = "ai:pace:"
	// aiLimitTTL forgets that a connection was slow, a day after its last call.
	aiLimitTTL = 24 * time.Hour
	// aiFailedPrefix keeps, for each finding the provider failed on, how many answers
	// it had given then ('#' counts them), for the day a run may wait.
	aiFailedPrefix = "ai:failed:"
	aiFailedTTL    = 25 * time.Hour
	// aiInTimePrefix is the list of the times of the last answers.
	aiInTimePrefix = "ai:intime:"
	aiInTimeTTL    = time.Hour
	// aiLatePrefix is the calls that were not answered in time, for the short while
	// they count together.
	aiLatePrefix = "ai:late:"
	// aiHoldTTL forgets a hold nobody asked about.
	aiHoldTTL = time.Hour
)

const aiNow = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
`

// aiEnter: KEYS places, hold, claims of people who wait, limit or pace; ARGV token,
// places (the start of one that finds its number), person, ttl ms, retry ms, claim
// ttl ms, from how many places on one stays free for people, the most places, ttl ms
// of the pace, demand ms (llm.DemandFor).
// Answers {ms to wait, held}; {0, 0} is a place.
var aiEnter = goredis.NewScript(aiNow + `
local left = tonumber(redis.call('HGET', KEYS[2], 'until') or '0') - now
if left > 0 then return {left, 1} end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
local free = math.min(tonumber(ARGV[8]), tonumber(redis.call('HGET', KEYS[4], 'n') or ARGV[2]))
if ARGV[3] == '0' and free >= tonumber(ARGV[7]) then free = free - 1 end
local away = redis.call('EXISTS', KEYS[2]) == 1
if away then free = 1 end
local used = redis.call('ZCARD', KEYS[1])
if ARGV[3] == '0' then used = used + redis.call('ZCARD', KEYS[3]) end
if used >= free then
  if ARGV[3] == '1' then
    redis.call('ZADD', KEYS[3], now + tonumber(ARGV[6]), ARGV[1])
    redis.call('PEXPIRE', KEYS[3], tonumber(ARGV[6]) * 2)
  end
  if tonumber(ARGV[2]) < tonumber(ARGV[8]) and not away then
    if now - tonumber(redis.call('HGET', KEYS[4], 'asked') or '0') > tonumber(ARGV[10]) then
      redis.call('HSET', KEYS[4], 'count', -tonumber(redis.call('HGET', KEYS[4], 'n') or ARGV[2]))
    end
    redis.call('HSET', KEYS[4], 'asked', now)
    redis.call('PEXPIRE', KEYS[4], ARGV[9])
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
redis.call('HDEL', KEYS[2], ARGV[2])
redis.call('LPUSH', KEYS[3], now)
redis.call('LTRIM', KEYS[3], 0, tonumber(ARGV[3]) - 1)
redis.call('PEXPIRE', KEYS[3], ARGV[4])
if opened == 0 or now - tonumber(ARGV[1]) > opened then
  redis.call('DEL', KEYS[1])
  if redis.call('EXISTS', KEYS[2]) == 1 then redis.call('HINCRBY', KEYS[2], '#', 1) end
end
return 0
`)

// aiFailedOn: KEYS failures; ARGV finding, ttl ms. Answers 1 when others were
// answered since it failed on this one before; -1 then stays in its place.
var aiFailedOn = goredis.NewScript(`
local first = redis.call('EXISTS', KEYS[1]) == 0
local answers = tonumber(redis.call('HGET', KEYS[1], '#') or '0')
local before = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or answers)
local itself = answers > before
redis.call('HSET', KEYS[1], '#', answers, ARGV[1], itself and -1 or answers)
if first then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return itself and 1 or 0
`)

// aiAlone ends a script for a call that failed after the hold (KEYS[2]) began: it
// was the only one, so it says nothing about how many at once are too many. ARGV[2]
// is '1' for an answer, '0' for a refusal, '2' for no answer in time; ARGV[3] ago ms.
const aiAlone = `
if ARGV[2] ~= '1' then
  local opened = tonumber(redis.call('HGET', KEYS[2], 'opened') or '0')
  if opened > 0 and now - tonumber(ARGV[3]) > opened then return 0 end
end
`

// aiOverload notes a late call in KEYS[3] and says whether those of the window are a
// sign that the model has too much to do (llm.PlaceStore.Late). KEYS[4] is the last
// answers, the newest first.
var aiOverload = fmt.Sprintf(`
local function overload(call)
  local from = now - %d * tonumber(ARGV[3])
  redis.call('ZADD', KEYS[3], now, call)
  redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', from)
  redis.call('PEXPIRE', KEYS[3], math.max(1000, now - from))
  local late, answers = redis.call('ZCARD', KEYS[3]), 0
  for _, at in ipairs(redis.call('LRANGE', KEYS[4], 0, -1)) do
    if tonumber(at) <= from then break end
    answers = answers + 1
  end
  return late >= 2 and answers < math.min(2 * late, %d)
end
`, llm.LateWindow, llm.InTimeKept)

// aiAdapt: KEYS limit, hold, late calls, answers; ARGV places, good, ago ms, answers for
// one more, ttl ms, the call.
var aiAdapt = goredis.NewScript(aiNow + aiAlone + aiOverload + `
local places = tonumber(ARGV[1])
local n = tonumber(redis.call('HGET', KEYS[1], 'n') or '0')
if ARGV[2] ~= '1' then
  if n > 0 and now - tonumber(ARGV[3]) <= tonumber(redis.call('HGET', KEYS[1], 'cut')) then return 0 end
  if ARGV[2] == '2' and not overload(ARGV[6]) then return 0 end
  redis.call('DEL', KEYS[3])
  if n == 0 or n > places then n = places end
  redis.call('HSET', KEYS[1], 'n', math.max(1, math.floor(n / 2)), 'good', 0, 'cut', now)
elseif n > 0 then
  if redis.call('HINCRBY', KEYS[1], 'good', 1) >= tonumber(ARGV[4]) then
    n = redis.call('HINCRBY', KEYS[1], 'n', 1)
    redis.call('HSET', KEYS[1], 'good', 0)
  end
  if n >= places then redis.call('DEL', KEYS[1]) return 0 end
else return 0 end
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 0
`)

// aiPace is llm.pace in one step, so that replicas do not decide twice. KEYS pace, hold,
// late calls, answers;
// ARGV start, good, ago ms, answers of a round, ttl ms, demand ms, rest after no
// gain ms, rest after a cut ms, from how many places on one stays free, the most
// places, the longest rest ms, how long after a cut another one is the same trouble
// ms (llm.CutAgainWithin), how often a round begins anew, the call, then the steps.
var aiPace = goredis.NewScript(aiNow + aiAlone + aiOverload + `
local key, start, most, round = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[10]), tonumber(ARGV[4])
local function get(f) return tonumber(redis.call('HGET', key, f) or '0') end
local function set(n) redis.call('HSET', key, 'n', n, 'count', -n) end
local function bg(p) if p >= tonumber(ARGV[9]) then return p - 1 end return p end
local kept = get('n')
local n = start
if kept > 0 then n = math.min(kept, most) end
local function pace()
  if ARGV[2] ~= '1' then
    local cut = get('cut')
    if cut > 0 and now - tonumber(ARGV[3]) <= cut then return end
    if ARGV[2] == '2' and not overload(ARGV[14]) then
      if kept > 0 and n >= math.max(start, get('back')) and get('anew') < tonumber(ARGV[13]) then
        redis.call('HINCRBY', key, 'anew', 1)
        redis.call('HSET', key, 'count', -n)
      end
      return
    end
    redis.call('DEL', KEYS[3])
    local pause = get('pause')
    if get('from') > 0 and pause > 0 then pause = math.min(2 * pause, tonumber(ARGV[11]))
    else pause = math.max(pause, tonumber(ARGV[8])) end
    local back = n
    if get('from') > 0 then back = get('from')
    elseif cut > 0 and now - cut < tonumber(ARGV[12]) then back = 0 end
    set(math.max(1, math.floor(n / 2)))
    redis.call('HSET', key, 'good', 0, 'back', back, 'cut', now, 'from', 0, 'anew', 0, 'pause', pause, 'rest', now + pause)
    return
  end
  if n < math.max(start, get('back')) then
    if redis.call('HINCRBY', key, 'good', 1) >= round then
      redis.call('HSET', key, 'good', 0)
      set(n + 1)
    end
    return
  end
  if kept == 0 or now - get('asked') > tonumber(ARGV[6]) then set(n) return end
  local count = redis.call('HINCRBY', key, 'count', 1)
  if count == 0 then redis.call('HSET', key, 'began', now) return end
  if count < round then return end
  redis.call('HSET', key, 'anew', 0)
  local took, from = now - get('began'), get('from')
  if from > 0 and 2 * bg(from) * get('took') < (bg(from) + bg(n)) * took then
    set(from)
    redis.call('HSET', key, 'from', 0, 'rest', now + tonumber(ARGV[7]))
    return
  end
  if from > 0 then redis.call('HSET', key, 'pause', 0) end
  from = 0
  if now >= get('rest') then
    for i = 15, #ARGV do
      local s = tonumber(ARGV[i])
      if 10 * bg(s) >= 14 * bg(n) then
        if s > n then
          redis.call('HSET', key, 'took', took)
          from, n = n, s
        end
        break
      end
    end
  end
  redis.call('HSET', key, 'from', from)
  set(n)
end
pace()
redis.call('PEXPIRE', key, ARGV[5])
return 0
`)

// aiUsed: KEYS places, limit or pace; ARGV places or the start, the most places.
// Answers {used, places now}.
var aiUsed = goredis.NewScript(aiNow + `
return {redis.call('ZCOUNT', KEYS[1], '(' .. string.format('%d', now), '+inf'),
  math.min(tonumber(ARGV[2]), tonumber(redis.call('HGET', KEYS[2], 'n') or ARGV[1]))}
`)

// limitKey is where the number of places a connection gets now is kept.
func limitKey(conn string, places int) string {
	if places < 0 {
		return aiPacePrefix + conn
	}
	return aiLimitPrefix + conn
}

// Adapt implements llm.PlaceStore.
func (s *AIPlaces) Adapt(ctx context.Context, conn string, places int, good bool, ago time.Duration) error {
	if good {
		return s.adapt(ctx, conn, places, "1", ago, "")
	}
	return s.adapt(ctx, conn, places, "0", ago, "")
}

// adapt runs the script of the connection; how is as in aiAlone.
func (s *AIPlaces) adapt(ctx context.Context, conn string, places int, how string, ago time.Duration, call string) error {
	keys := []string{limitKey(conn, places), aiHoldPrefix + conn, aiLatePrefix + conn, aiInTimePrefix + conn}
	if start, most := llm.PlaceRange(places); places < 0 {
		args := make([]any, 0, 14+len(llm.PlaceSteps))
		args = append(args, start, how, ago.Milliseconds(), llm.AnswersForOneMore, aiLimitTTL.Milliseconds(), llm.DemandFor.Milliseconds(),
			llm.RestAfterNoGain.Milliseconds(), llm.RestAfterCut.Milliseconds(), llm.PlacesWithOneFree, most, llm.LongestRest.Milliseconds(), llm.CutAgainWithin.Milliseconds(),
			llm.RoundsAnew, call)
		for _, s := range llm.PlaceSteps {
			args = append(args, s)
		}
		return aiPace.Run(ctx, s.client.Client(), keys, args...).Err()
	}
	return aiAdapt.Run(ctx, s.client.Client(), keys,
		places, how, ago.Milliseconds(), llm.AnswersForOneMore, aiLimitTTL.Milliseconds(), call).Err()
}

// Used implements llm.PlaceStore.
func (s *AIPlaces) Used(ctx context.Context, conn string, places int) (used, now int, err error) {
	start, most := llm.PlaceRange(places)
	got, err := aiUsed.Run(ctx, s.client.Client(), []string{aiPlacesPrefix + conn, limitKey(conn, places)}, start, most).Int64Slice()
	if err != nil {
		return 0, 0, err
	}
	return int(got[0]), int(got[1]), nil
}

// Enter implements llm.PlaceStore.
func (s *AIPlaces) Enter(ctx context.Context, conn, token string, places int, person bool, ttl time.Duration) (time.Duration, bool, error) {
	who := "1"
	if !person {
		who = "0"
	}
	start, most := llm.PlaceRange(places)
	got, err := aiEnter.Run(ctx, s.client.Client(), []string{aiPlacesPrefix + conn, aiHoldPrefix + conn, aiClaimPrefix + conn, limitKey(conn, places)},
		token, start, who, ttl.Milliseconds(), llm.PlaceRetry.Milliseconds(), llm.ClaimTTL.Milliseconds(), llm.PlacesWithOneFree,
		most, aiLimitTTL.Milliseconds(), llm.DemandFor.Milliseconds()).Int64Slice()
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
func (s *AIPlaces) Up(ctx context.Context, conn, finding string, ago time.Duration) error {
	return aiUp.Run(ctx, s.client.Client(), []string{aiHoldPrefix + conn, aiFailedPrefix + conn, aiInTimePrefix + conn},
		ago.Milliseconds(), finding, llm.InTimeKept, aiInTimeTTL.Milliseconds()).Err()
}

// Late implements llm.PlaceStore.
func (s *AIPlaces) Late(ctx context.Context, conn, call string, places int, took time.Duration) error {
	return s.adapt(ctx, conn, places, "2", took, call)
}

// FailedOn implements llm.PlaceStore.
func (s *AIPlaces) FailedOn(ctx context.Context, conn, finding string) (bool, error) {
	n, err := aiFailedOn.Run(ctx, s.client.Client(), []string{aiFailedPrefix + conn}, finding, aiFailedTTL.Milliseconds()).Int()
	return n == 1, err
}
