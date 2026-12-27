package assistant

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiaccess"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
)

// docs/specs/ai-access-list.md R1: who is not on the list asks nothing, and a
// list that cannot be read lets nobody through.
func TestAccess_RefusedBeforeAnythingIsSent(t *testing.T) {
	unread := errors.New("list not read")
	for name, c := range map[string]struct {
		config string
		list   error
		want   error
		reason string
	}{
		"not on the list":            {"", aiaccess.ErrRequired, ErrNoAccess, ReasonNoAccess},
		"said before a used budget":  {aitriage.ConfigReasonBudgetExhausted, aiaccess.ErrRequired, ErrNoAccess, ReasonNoAccess},
		"no model is said first":     {aitriage.ConfigReasonPlatformNotConfigured, aiaccess.ErrRequired, ErrNoModel, ReasonNoModel},
		"a list that cannot be read": {"", unread, unread, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, answer("ok"))
			r.org.reason, r.org.access = c.config, func() error { return c.list }
			ctx := context.Background()
			if _, err := r.svc.Begin(ctx, AskInput{Caller: r.caller, ConversationID: r.conv, Question: "q"}, r.who); !errors.Is(err, c.want) {
				t.Errorf("ask: %v", err)
			}
			if _, err := r.svc.StartConversation(ctx, r.caller, "q"); !errors.Is(err, c.want) {
				t.Errorf("new conversation: %v", err)
			}
			st, err := r.svc.Status(ctx, r.caller)
			if st.Enabled || st.Reason != c.reason || (err != nil) != (c.reason == "") {
				t.Errorf("status %+v, %v", st, err)
			}
			if r.model.all() != "" {
				t.Error("something was sent to the model")
			}
		})
	}
	t.Run("a list that is not wired", func(t *testing.T) {
		r := newRig(t)
		r.svc.d.Access = nil
		if st, err := r.svc.Status(context.Background(), r.caller); err == nil || st.Enabled {
			t.Fatalf("status %+v, %v", st, err)
		}
	})
}

// Taken off the list while an answer is written: no further call, and the
// question is given back.
func TestAccess_TakenAwayWhileWriting(t *testing.T) {
	r := newRig(t, tool("list_findings", `{}`), answer("ok"))
	r.who.onCall = func(*person) { r.org.access = func() error { return aiaccess.ErrRequired } }
	msg, reason := r.ask(t, context.Background(), "how many?")
	if reason != EndNoAccess || msg.Content != "" {
		t.Fatalf("reason %q, answer %q", reason, msg.Content)
	}
	if len(r.model.turns) != 1 {
		t.Fatalf("%d turns left: the model was asked again", len(r.model.turns))
	}
}
