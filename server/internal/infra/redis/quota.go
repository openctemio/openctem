package redis

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// QuotaWindow is one limit of a Quota: at most Limit in any Window. Limit 0 is
// no limit; what is taken is counted all the same, so that a limit set later
// knows it. Counts are kept in slots of time, so a key has a fixed size
// whatever the limit is. A slot counts until all of it is outside the window:
// an entry can count one Slot too long, never too short.
type QuotaWindow struct {
	Key          string
	Limit        int
	Window, Slot time.Duration
}

// QuotaState is what a window holds. Used includes what was just taken.
type QuotaState struct {
	QuotaWindow
	Used  int
	slots map[int64]int
}

// Left is how much fits now; only a window with a limit has one.
func (s QuotaState) Left() int { return max(s.Limit-s.Used, 0) }

// Fits reports whether n more fit now.
func (s QuotaState) Fits(n int) bool { return s.Limit == 0 || s.Used+n <= s.Limit }

// FreeAt is when n fit, if nothing else is taken until then: the oldest slots
// end first. It is the zero time where n fit now. Where n is more than the
// limit it is when the window is empty.
func (s QuotaState) FreeAt(n int) time.Time {
	order := make([]int64, 0, len(s.slots))
	for slot := range s.slots {
		order = append(order, slot)
	}
	slices.Sort(order)
	var at time.Time
	for _, slot := range order {
		if s.Fits(n) {
			break
		}
		s.Used -= s.slots[slot]
		at = time.UnixMilli((slot + 1) * s.Slot.Milliseconds()).Add(s.Window)
	}
	return at
}

func (w QuotaWindow) slotAt(t time.Time) int64 { return t.UnixMilli() / w.Slot.Milliseconds() }

// oldest is the first slot that still counts at now.
func (w QuotaWindow) oldest(now time.Time) int64 { return w.slotAt(now.Add(-w.Window)) }

// keep is how long a key is kept after the last count.
func (w QuotaWindow) keep() time.Duration { return w.Window + 2*w.Slot }

// QuotaResult is the answer of Take, in the order of the windows.
type QuotaResult struct {
	// Taken: n was counted in every window; otherwise in none.
	Taken   bool
	At      time.Time
	Windows []QuotaState
}

func checkQuota(n int, windows []QuotaWindow) error {
	if n < 0 || len(windows) == 0 {
		return errors.New("quota: nothing to count")
	}
	for _, w := range windows {
		if w.Key == "" || w.Limit < 0 || w.Slot < time.Millisecond || w.Window < w.Slot {
			return errors.New("quota: a window needs a key, a length and a slot")
		}
	}
	return nil
}

// Quota counts amounts against several limits at once, in Redis, so that every
// process counts together. The limits are given with each call: they may
// change at any time. The keys of one call must have the same hash tag.
type Quota struct {
	client *Client
	now    func() time.Time
}

// NewQuota counts in client.
func NewQuota(client *Client) *Quota { return &Quota{client: client, now: time.Now} }

// takeScript reads every window and, when n fits in all, counts it in each.
// For each window it returns the slots that count, before n.
var takeScript = redis.NewScript(`
	local n = tonumber(ARGV[1])
	local fits = 1
	local out, dead = {}, {}
	for i, key in ipairs(KEYS) do
		local a = 2 + (i - 1) * 4
		local limit, oldest = tonumber(ARGV[a]), tonumber(ARGV[a + 2])
		local all = redis.call('HGETALL', key)
		local used, kept = 0, {}
		dead[i] = {}
		for j = 1, #all, 2 do
			if tonumber(all[j]) < oldest then
				table.insert(dead[i], all[j])
			else
				used = used + tonumber(all[j + 1])
				table.insert(kept, all[j])
				table.insert(kept, all[j + 1])
			end
		end
		if limit > 0 and used + n > limit then fits = 0 end
		out[i] = kept
	end
	if n > 0 and fits == 1 then
		for i, key in ipairs(KEYS) do
			local a = 2 + (i - 1) * 4
			if #dead[i] > 0 then redis.call('HDEL', key, unpack(dead[i])) end
			redis.call('HINCRBY', key, ARGV[a + 1], n)
			redis.call('PEXPIRE', key, ARGV[a + 3])
		end
	end
	return {fits, out}
`)

// Take counts n in every window, or in none when it does not fit in one of
// them. With n 0 it only reads.
func (q *Quota) Take(ctx context.Context, n int, windows ...QuotaWindow) (QuotaResult, error) {
	if err := checkQuota(n, windows); err != nil {
		return QuotaResult{}, err
	}
	now := q.now()
	keys, args := make([]string, len(windows)), []any{n}
	for i, w := range windows {
		keys[i] = w.Key
		args = append(args, w.Limit, w.slotAt(now), w.oldest(now), w.keep().Milliseconds())
	}
	res, err := takeScript.Run(ctx, q.client.client, keys, args...).Slice()
	if err != nil {
		return QuotaResult{}, fmt.Errorf("quota: %w", err)
	}
	if len(res) != 2 {
		return QuotaResult{}, fmt.Errorf("quota: unexpected answer of %d parts", len(res))
	}
	fits, ok1 := res[0].(int64)
	lists, ok2 := res[1].([]any)
	if !ok1 || !ok2 || len(lists) != len(windows) {
		return QuotaResult{}, errors.New("quota: unexpected answer")
	}
	slots := make([]map[int64]int, len(windows))
	for i := range windows {
		if slots[i], err = quotaSlots(lists[i]); err != nil {
			return QuotaResult{}, err
		}
	}
	return quotaResult(n, fits == 1, now, windows, slots), nil
}

func quotaSlots(v any) (map[int64]int, error) {
	list, ok := v.([]any)
	if !ok || len(list)%2 != 0 {
		return nil, errors.New("quota: unexpected slots")
	}
	out := make(map[int64]int, len(list)/2)
	for i := 0; i < len(list); i += 2 {
		slot, err1 := strconv.ParseInt(fmt.Sprint(list[i]), 10, 64)
		count, err2 := strconv.Atoi(fmt.Sprint(list[i+1]))
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("quota: slots: %w", err)
		}
		out[slot] = count
	}
	return out, nil
}

// quotaResult adds n to the slots it was counted in.
func quotaResult(n int, fits bool, now time.Time, windows []QuotaWindow, slots []map[int64]int) QuotaResult {
	out := QuotaResult{Taken: fits && n > 0, At: now, Windows: make([]QuotaState, len(windows))}
	for i, w := range windows {
		if out.Taken {
			slots[i][w.slotAt(now)] += n
		}
		used := 0
		for _, c := range slots[i] {
			used += c
		}
		out.Windows[i] = QuotaState{QuotaWindow: w, Used: used, slots: slots[i]}
	}
	return out
}

// MemoryQuota is a Quota of this process alone, for tests and for an
// installation without Redis.
type MemoryQuota struct {
	now func() time.Time

	mu    sync.Mutex
	swept time.Time
	keys  map[string]*memoryQuotaKey
}

type memoryQuotaKey struct {
	slots map[int64]int
	ends  time.Time
}

// NewMemoryQuota counts by now; nil is the real time.
func NewMemoryQuota(now func() time.Time) *MemoryQuota {
	if now == nil {
		now = time.Now
	}
	return &MemoryQuota{now: now, keys: map[string]*memoryQuotaKey{}}
}

// Take is Quota.Take.
func (q *MemoryQuota) Take(_ context.Context, n int, windows ...QuotaWindow) (QuotaResult, error) {
	if err := checkQuota(n, windows); err != nil {
		return QuotaResult{}, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	q.sweep(now)
	slots, fits := make([]map[int64]int, len(windows)), true
	for i, w := range windows {
		slots[i] = map[int64]int{}
		used := 0
		if k := q.keys[w.Key]; k != nil {
			for slot, c := range k.slots {
				if slot >= w.oldest(now) {
					slots[i][slot] = c
					used += c
				}
			}
		}
		fits = fits && (w.Limit == 0 || used+n <= w.Limit)
	}
	out := quotaResult(n, fits, now, windows, slots)
	if out.Taken {
		for i, w := range windows {
			// The caller holds slots too: both only read them from here on.
			q.keys[w.Key] = &memoryQuotaKey{slots: slots[i], ends: now.Add(w.keep())}
		}
	}
	return out, nil
}

// sweep forgets the keys nobody counted in for a whole window, once a minute.
func (q *MemoryQuota) sweep(now time.Time) {
	if now.Sub(q.swept) < time.Minute {
		return
	}
	q.swept = now
	for key, k := range q.keys {
		if now.After(k.ends) {
			delete(q.keys, key)
		}
	}
}

// QuotaKey is the key of one owner under name. Keys of different names with
// the same owner can be counted in one call, on a Redis cluster too.
func QuotaKey(name, owner, rest string) string {
	owner = strings.NewReplacer("{", "_", "}", "_").Replace(owner)
	return name + ":{" + owner + "}:" + rest
}
