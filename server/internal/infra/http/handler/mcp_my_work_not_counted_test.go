package handler

import (
	"context"
	"strings"
	"testing"

	inboxapp "github.com/openctemio/openctem/server/internal/app/inbox"
)

type uncountedInbox struct{}

func (uncountedInbox) Summary(context.Context, inboxapp.Caller) (*inboxapp.Summary, error) {
	requested := int64(2)
	return &inboxapp.Summary{
		Queues:     inboxapp.Queues{Requested: &requested},
		NotCounted: []string{"assigned", "team"},
	}, nil
}

// my_work says which figures were not counted in time and gives no total.
func TestMCPMyWork_SaysNotCountedInTime(t *testing.T) {
	h := &MCPHandler{work: MCPWorkReaders{Inbox: uncountedInbox{}}}
	out := &myWorkAnswer{meta: map[string]any{}, data: map[string]any{}}
	if err := h.workWaiting(context.Background(), "t", "u", out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out.meta["waiting_total"]; ok {
		t.Errorf("waiting_total = %v, want none", out.meta["waiting_total"])
	}
	note, _ := out.meta["waiting_not_counted"].(string)
	if !strings.Contains(note, "not counted in time") || !strings.Contains(note, "assigned, team") {
		t.Errorf("waiting_not_counted = %q", note)
	}
	w, _ := out.meta["waiting"].(InboxQueuesResponse)
	if w.Assigned != nil || w.Requested == nil || *w.Requested != 2 {
		t.Errorf("waiting = %+v", w)
	}
}
