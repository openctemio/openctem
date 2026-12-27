package adminnotice

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type channel struct {
	err   error
	calls int
}

func (c *channel) DeliverAdmins(context.Context, string, string) error { c.calls++; return c.err }

func TestChannelsOutcome(t *testing.T) {
	down := errors.New("down")
	cases := map[string]struct {
		errs []error
		want error
	}{
		"none":                 {nil, ErrNoChannel},
		"all off":              {[]error{ErrNoChannel, ErrNoChannel}, ErrNoChannel},
		"one accepts":          {[]error{down, nil}, nil},
		"one off, one accepts": {[]error{ErrNoChannel, nil}, nil},
		"one off, one down":    {[]error{ErrNoChannel, down}, down},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var cs Channels
			var made []*channel
			for _, e := range c.errs {
				ch := &channel{err: e}
				made = append(made, ch)
				cs = append(cs, ch)
			}
			err := cs.DeliverAdmins(context.Background(), "s", "b")
			if !errors.Is(err, c.want) || (c.want == down && errors.Is(err, ErrNoChannel)) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			for i, ch := range made {
				if ch.calls != 1 {
					t.Fatalf("channel %d was asked %d times", i, ch.calls)
				}
			}
		})
	}
}

// flaky is a settings store that can stop answering.
type flaky struct {
	*consolesettingtest.Repo
	down   bool
	writes int
}

func (f *flaky) Get(ctx context.Context, key string) (platformsetting.State, error) {
	if f.down {
		return platformsetting.State{}, errors.New("db down")
	}
	return f.Repo.Get(ctx, key)
}

func (f *flaky) CreateIfAbsent(ctx context.Context, key string, s platformsetting.State) (bool, error) {
	if f.down {
		return false, errors.New("db down")
	}
	f.writes++
	return f.Repo.CreateIfAbsent(ctx, key, s)
}

func (f *flaky) Update(ctx context.Context, key string, v json.RawMessage, expected int, by shared.ID, at time.Time) (platformsetting.State, error) {
	if f.down {
		return platformsetting.State{}, errors.New("db down")
	}
	f.writes++
	return f.Repo.Update(ctx, key, v, expected, by, at)
}

func TestMemory(t *testing.T) {
	ctx := context.Background()
	repo := &flaky{Repo: consolesettingtest.NewRepo()}
	a := NewMemory[map[string]int](repo, "k", logger.NewNop())
	if v := a.Load(ctx); len(v) != 0 {
		t.Fatalf("empty store: %v", v)
	}
	a.Save(ctx, map[string]int{"x": 1})
	a.Load(ctx)
	a.Save(ctx, map[string]int{"x": 1})
	if repo.writes != 1 {
		t.Fatalf("an unchanged value is not written again: %d writes", repo.writes)
	}

	// Another process reads it, and continues while the store is down.
	b := NewMemory[map[string]int](repo, "k", logger.NewNop())
	if v := b.Load(ctx); v["x"] != 1 {
		t.Fatalf("after a restart: %v", v)
	}
	repo.down = true
	b.Save(ctx, map[string]int{"x": 2})
	if v := b.Load(ctx); v["x"] != 2 {
		t.Fatalf("store down: %v", v)
	}
	repo.down = false
	if v := b.Load(ctx); v["x"] != 2 {
		t.Fatalf("the unsaved copy is newer than the stored one: %v", v)
	}
	b.Save(ctx, map[string]int{"x": 2})
	if v := a.Load(ctx); v["x"] != 2 {
		t.Fatalf("not written after the store came back: %v", v)
	}

	// Two writers: the later one loses and reads the other's value.
	b.Load(ctx)
	a.Save(ctx, map[string]int{"x": 3})
	b.Save(ctx, map[string]int{"x": 4})
	if v := b.Load(ctx); v["x"] != 3 {
		t.Fatalf("after a conflict: %v", v)
	}
}
