package redis

import (
	"context"
	"os"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/internal/testdb"
)

type taker interface {
	Take(ctx context.Context, n int, windows ...QuotaWindow) (QuotaResult, error)
}

// quotas runs f against both counters, on a clock the test moves.
func quotas(t *testing.T, f func(t *testing.T, q taker, now *time.Time, key func(string) string)) {
	t.Helper()
	start := time.Date(2027, 1, 1, 10, 0, 20, 0, time.UTC)
	t.Run("memory", func(t *testing.T) {
		now := start
		f(t, NewMemoryQuota(func() time.Time { return now }), &now, func(s string) string { return s })
	})
	t.Run("redis", func(t *testing.T) {
		host, port := os.Getenv("REDIS_HOST"), os.Getenv("REDIS_PORT")
		if host == "" || port == "" {
			testdb.Skipf(t, "REDIS_HOST and REDIS_PORT not set")
		}
		c := goredis.NewClient(&goredis.Options{Addr: host + ":" + port, Password: os.Getenv("REDIS_PASSWORD")})
		t.Cleanup(func() { _ = c.Close() })
		if err := c.Ping(context.Background()).Err(); err != nil {
			testdb.Skipf(t, "cannot reach Redis: %v", err)
		}
		prefix := "test-quota-" + time.Now().Format("150405.000000000")
		var used []string
		t.Cleanup(func() { c.Del(context.Background(), used...) })
		now := start
		q := NewQuota(&Client{client: c})
		q.now = func() time.Time { return now }
		f(t, q, &now, func(s string) string {
			k := QuotaKey(prefix, "one", s)
			used = append(used, k)
			return k
		})
	})
}

func hourOf(key string, limit int) QuotaWindow {
	return QuotaWindow{Key: key, Limit: limit, Window: time.Hour, Slot: time.Minute}
}

func dayOf(key string, limit int) QuotaWindow {
	return QuotaWindow{Key: key, Limit: limit, Window: 24 * time.Hour, Slot: 15 * time.Minute}
}

func take(t *testing.T, q taker, n int, windows ...QuotaWindow) QuotaResult {
	t.Helper()
	res, err := q.Take(context.Background(), n, windows...)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// All of n in every window, or nothing in any.
func TestQuota_AllOrNothing(t *testing.T) {
	quotas(t, func(t *testing.T, q taker, _ *time.Time, key func(string) string) {
		hour, day := key("h"), key("d")
		if r := take(t, q, 7, hourOf(hour, 100), dayOf(day, 10)); !r.Taken || r.Windows[0].Left() != 93 || r.Windows[1].Left() != 3 {
			t.Fatalf("7 of 10: %+v", r)
		}
		if r := take(t, q, 4, hourOf(hour, 100), dayOf(day, 10)); r.Taken || r.Windows[0].Used != 7 || r.Windows[1].Used != 7 {
			t.Errorf("4 of 3 left: %+v", r)
		}
		if r := take(t, q, 0, hourOf(hour, 100), dayOf(day, 10)); r.Taken || r.Windows[0].Used != 7 || r.Windows[1].Used != 7 {
			t.Errorf("the refusal, or reading, was counted: %+v", r)
		}
		if r := take(t, q, 3, hourOf(hour, 100), dayOf(day, 10)); !r.Taken || r.Windows[1].Left() != 0 {
			t.Errorf("3 of 3 left: %+v", r)
		}
	})
}

// The time to wait for is when all of n fit, not when the first one leaves.
func TestQuota_RetryTimeIsWhenAllFit(t *testing.T) {
	quotas(t, func(t *testing.T, q taker, now *time.Time, key func(string) string) {
		start, h := *now, hourOf(key("h"), 10)
		at := func(minutes int) time.Time {
			return start.Truncate(time.Minute).Add(time.Duration(minutes) * time.Minute)
		}
		take(t, q, 2, h)
		*now = start.Add(10 * time.Minute)
		take(t, q, 5, h)
		*now = start.Add(20 * time.Minute)
		take(t, q, 3, h)
		r := take(t, q, 6, h)
		if r.Taken {
			t.Fatal("6 of 0 left")
		}
		for n, want := range map[int]time.Time{1: at(61), 2: at(61), 3: at(71), 7: at(71), 8: at(81)} {
			if got := r.Windows[0].FreeAt(n); !got.Equal(want) {
				t.Errorf("%d fit at %v, want %v", n, got.UTC(), want)
			}
		}
		// The promise holds, and not a second sooner.
		*now = at(71).Add(-time.Second)
		if r := take(t, q, 6, h); r.Taken {
			t.Error("6 fitted too soon")
		}
		*now = at(71)
		if r := take(t, q, 6, h); !r.Taken {
			t.Errorf("6 do not fit when promised: %+v", r)
		}
	})
}

// No hour ever holds more than the limit, wherever it starts.
func TestQuota_NoHourHoldsMore(t *testing.T) {
	quotas(t, func(t *testing.T, q taker, now *time.Time, key func(string) string) {
		h, start := hourOf(key("h"), 10), *now
		var taken []time.Time
		for i := range 400 {
			*now = start.Add(time.Duration(i) * 37 * time.Second)
			if take(t, q, 1, h).Taken {
				taken = append(taken, *now)
			}
		}
		if len(taken) < 30 {
			t.Fatalf("only %d in four hours", len(taken))
		}
		for i := 10; i < len(taken); i++ {
			if d := taken[i].Sub(taken[i-10]); d < time.Hour {
				t.Errorf("11 within %v", d)
			}
		}
	})
}

// A limit holds from the next call and knows what was taken without one.
func TestQuota_TheLimitMayChange(t *testing.T) {
	quotas(t, func(t *testing.T, q taker, _ *time.Time, key func(string) string) {
		k := key("h")
		if r := take(t, q, 5000, hourOf(k, 0)); !r.Taken || r.Windows[0].Used != 5000 {
			t.Fatalf("no limit: %+v", r)
		}
		if r := take(t, q, 1, hourOf(k, 200)); r.Taken || r.Windows[0].Left() != 0 {
			t.Errorf("lowered: %+v", r)
		}
		if r := take(t, q, 1, hourOf(k, 5001)); !r.Taken {
			t.Errorf("raised: %+v", r)
		}
	})
}

func TestQuota_RefusesAWindowItCannotCount(t *testing.T) {
	q := NewMemoryQuota(nil)
	for _, w := range []QuotaWindow{{}, {Key: "k", Window: time.Hour}, {Key: "k", Limit: -1, Window: time.Hour, Slot: time.Minute}} {
		if _, err := q.Take(context.Background(), 1, w); err == nil {
			t.Errorf("%+v was counted", w)
		}
	}
	if _, err := q.Take(context.Background(), -1, hourOf("k", 1)); err == nil {
		t.Error("a negative amount was counted")
	}
}

func TestMemoryQuota_ForgetsOldKeys(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	q := NewMemoryQuota(func() time.Time { return now })
	take(t, q, 1, hourOf("old", 0))
	now = now.Add(2 * time.Hour)
	take(t, q, 1, hourOf("new", 0))
	if len(q.keys) != 1 {
		t.Errorf("%d keys", len(q.keys))
	}
}
