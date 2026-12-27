package websocket

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	redislib "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// nobodyListens answers every PUBLISH with "no receivers".
type nobodyListens struct{}

func (nobodyListens) DialHook(next redislib.DialHook) redislib.DialHook { return next }
func (nobodyListens) ProcessPipelineHook(next redislib.ProcessPipelineHook) redislib.ProcessPipelineHook {
	return next
}
func (nobodyListens) ProcessHook(redislib.ProcessHook) redislib.ProcessHook {
	return func(_ context.Context, cmd redislib.Cmder) error {
		cmd.(*redislib.IntCmd).SetVal(0)
		return nil
	}
}

// While no instance listens on the bus, Redis takes the message and gives it
// to nobody: it has to reach this instance's own clients then.
func TestBridge_NobodyListening_DeliversLocally(t *testing.T) {
	rc := redislib.NewClient(&redislib.Options{Addr: "127.0.0.1:0"})
	rc.AddHook(nobodyListens{})
	hub := NewHub(logger.NewNop())
	NewRedisBridge(rc, hub, nil)

	go hub.BroadcastEvent("finding:1", map[string]string{"type": "activity_created"}, "tenant-A")
	select {
	case m := <-hub.broadcast:
		if m.Channel != "finding:1" || m.TenantID != "tenant-A" {
			t.Fatalf("delivered %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the event reached nobody")
	}
}

// A listener that ends (Redis away when the API started) starts again, until
// the API stops.
func TestBridge_RunListensAgain(t *testing.T) {
	var starts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	b := NewRedisBridge(redislib.NewClient(&redislib.Options{Addr: "127.0.0.1:0"}), NewHub(logger.NewNop()), nil)
	b.listen = func(context.Context) error {
		if starts.Add(1) == 3 {
			cancel()
		}
		return errors.New("redis away")
	}
	done := make(chan struct{})
	go func() { b.Run(ctx, time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not end with its context")
	}
	if got := starts.Load(); got != 3 {
		t.Errorf("listened %d times, want 3", got)
	}
}

// Past the limit nothing is subscribed, so nothing may be confirmed: the
// console shows "Live" on a confirmation.
func TestHandleSubscribe_LimitIsRefusedNotConfirmed(t *testing.T) {
	hub := NewHub(logger.NewNop())
	hub.SetAuthorizeFunc(func(*Client, string) bool { return true })
	c := &Client{hub: hub, logger: logger.NewNop(), send: make(chan []byte, 4), subscriptions: map[string]bool{}}
	for i := range maxSubscriptionsPerClient {
		c.subscriptions[string(rune('a'+i))] = true
	}
	answer := func(channel string) MessageType {
		t.Helper()
		c.handleSubscribe(&Message{Type: MessageTypeSubscribe, Channel: channel, RequestID: "r"})
		var m Message
		if err := json.Unmarshal(<-c.send, &m); err != nil {
			t.Fatal(err)
		}
		return m.Type
	}
	if got := answer("finding:new"); got != MessageTypeError {
		t.Errorf("past the limit the answer is %q, want an error", got)
	}
	if got := answer("a"); got != MessageTypeSubscribed {
		t.Errorf("a channel already subscribed is answered %q", got)
	}
}
