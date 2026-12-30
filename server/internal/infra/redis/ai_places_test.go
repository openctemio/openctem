package redis

import (
	"context"
	"crypto/rand"
	"os"
	"strconv"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/internal/infra/llm"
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
		for _, key := range []string{aiPacePrefix + conn, aiLimitPrefix + conn} {
			for _, at := range []string{"rest", "cut", "asked", "began"} {
				if ok, err := c.HExists(t.Context(), key, at).Result(); err != nil || !ok {
					continue
				}
				if err := c.HIncrBy(t.Context(), key, at, -d.Milliseconds()).Err(); err != nil {
					t.Fatal(err)
				}
			}
		}
		late, err := c.ZRange(t.Context(), aiLatePrefix+conn, 0, -1).Result()
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range late {
			if err := c.ZIncrBy(t.Context(), aiLatePrefix+conn, -float64(d.Milliseconds()), call).Err(); err != nil {
				t.Fatal(err)
			}
		}
		answers, err := c.LRange(t.Context(), aiInTimePrefix+conn, 0, -1).Result()
		if err != nil {
			t.Fatal(err)
		}
		for i, at := range answers {
			ms, err := strconv.ParseInt(at, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.LSet(t.Context(), aiInTimePrefix+conn, int64(i), ms-d.Milliseconds()).Err(); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("rests longer after each failed try", func(t *testing.T) { placestest.RestsLonger(t, s, time.Sleep, later) })
	t.Run("comes back after a refusal", func(t *testing.T) { placestest.ComesBack(t, s, time.Sleep, later) })
	t.Run("late questions", func(t *testing.T) { placestest.Lates(t, s, time.Sleep, later) })
	// During an upgrade a server of the version before cuts too. It does not know
	// "back" and leaves what stands there.
	t.Run("a number an older server left behind", func(t *testing.T) {
		b := placestest.Busy{T: t, S: s, Pass: time.Sleep, Conn: "test:" + rand.Text()}
		b.Wait()
		if err := c.HSet(t.Context(), aiPacePrefix+b.Conn, "back", llm.MaxFoundPlaces, "n", 2, "good", 0, "from", 0,
			"cut", time.Now().Add(-time.Hour).UnixMilli(), "rest", time.Now().Add(time.Hour).UnixMilli()).Err(); err != nil {
			t.Fatal(err)
		}
		b.Answers(20*llm.AnswersForOneMore, 0)
		if n := b.Now(); n != llm.MaxFoundPlaces {
			t.Errorf("%d, want the earlier number %d and no more", n, llm.MaxFoundPlaces)
		}
		for _, want := range []int{8, 4} { // the second within 20 minutes: back to the start only
			time.Sleep(20 * time.Millisecond)
			if err := s.Adapt(t.Context(), b.Conn, llm.Found(2), false, 0); err != nil {
				t.Fatal(err)
			}
			if n := b.Now(); n != want {
				t.Errorf("%d after a cut, want %d", n, want)
			}
		}
		if back, err := c.HGet(t.Context(), aiPacePrefix+b.Conn, "back").Int(); err != nil || back != 0 {
			t.Errorf("%d is left behind (%v)", back, err)
		}
	})
}
