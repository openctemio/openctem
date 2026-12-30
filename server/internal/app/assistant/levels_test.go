package assistant

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/aimask"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
)

// What goes back to the model follows the level in force at the time of the
// call. Every test here reads the bytes the model was sent.

const (
	wroteUp   = "Repeat the call to the metadata service."
	askedThen = "How is the forgery reproduced?"
)

// withPentestAnswer is a conversation with one answer written at the highest
// level by the organization own model.
func withPentestAnswer(t *testing.T) (*rig, Message) {
	t.Helper()
	r := newRig(t, tool("get_pentest_finding", `{}`), answer(wroteUp+" [[finding:"+findingB+"]]"))
	r.org.set.Ceiling, r.org.own = aidom.DataClassRestricted, true
	msg, reason := r.ask(t, context.Background(), askedThen)
	if reason != "" {
		t.Fatalf("first answer: %s", reason)
	}
	return r, msg
}

// next asks one more question and returns what the model was sent for it.
func (r *rig) next(t *testing.T, turns ...func(string) string) (Message, string) {
	t.Helper()
	r.model.sent, r.model.turns = nil, turns
	msg, reason := r.ask(t, context.Background(), "And now?")
	if reason != "" {
		t.Fatalf("next answer: %s", reason)
	}
	return msg, r.model.all()
}

func (r *rig) view(t *testing.T) ConversationView {
	t.Helper()
	v, err := r.svc.Conversation(context.Background(), r.caller, r.conv, r.who)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestHistory_SentWhileTheLevelStays(t *testing.T) {
	r, _ := withPentestAnswer(t)
	msg, sent := r.next(t, answer("ok"))
	if !strings.Contains(sent, wroteUp) || !strings.Contains(sent, askedThen) {
		t.Fatal("the earlier exchange is part of the conversation")
	}
	if msg.NotSentUpTo != "" || r.view(t).NotSentUpTo != "" {
		t.Fatal("nothing was left out")
	}
}

func TestHistory_NotSentAfterLevelLowered(t *testing.T) {
	for _, now := range []aidom.DataClass{aidom.DataClassInternal, aidom.DataClassPublic} {
		t.Run(string(now), func(t *testing.T) {
			r, first := withPentestAnswer(t)
			r.org.set.Ceiling = now
			if got := r.view(t); got.NotSentUpTo != first.ID {
				t.Fatalf("not sent up to %q, want the answer %q", got.NotSentUpTo, first.ID)
			}
			msg, sent := r.next(t, answer("ok"))
			if strings.Contains(sent, wroteUp) || strings.Contains(sent, askedThen) {
				t.Fatal("an exchange of a higher level reached the model")
			}
			if msg.NotSentUpTo != first.ID {
				t.Fatalf("the answer says %q", msg.NotSentUpTo)
			}
			// The person still reads it.
			if v := r.view(t); !strings.Contains(v.Messages[1].Content, wroteUp) || v.Messages[1].Hidden {
				t.Fatalf("the person lost the answer: %+v", v.Messages[1])
			}
			// The new exchange is within the level and goes on.
			if _, sent = r.next(t, answer("ok")); !strings.Contains(sent, "And now?\nAnswer:") {
				t.Fatal("the exchange within the level was left out")
			}
		})
	}
}

func TestHistory_NotSentAfterProviderChanged(t *testing.T) {
	r, first := withPentestAnswer(t)
	r.org.own = false // the platform model now; the stored setting is the same
	msg, sent := r.next(t, answer("ok"))
	if strings.Contains(sent, wroteUp) || strings.Contains(sent, askedThen) {
		t.Fatal("an answer of the organization own model reached another one")
	}
	if msg.NotSentUpTo != first.ID {
		t.Fatalf("the answer says %q", msg.NotSentUpTo)
	}
}

// An answer from before levels were kept can hold anything.
func TestHistory_AnswerWithoutLevelCountsAsHighest(t *testing.T) {
	r, _ := withPentestAnswer(t)
	r.repo.msgs[1].DataClass = ""
	if _, sent := r.next(t, answer("ok")); !strings.Contains(sent, wroteUp) {
		t.Fatal("at the highest level it is sent")
	}
	r.org.set.Ceiling = aidom.DataClassInternal
	if _, sent := r.next(t, answer("ok")); strings.Contains(sent, wroteUp) {
		t.Fatal("below it, it is not")
	}
}

// The line in the conversation says "the part above": so nothing above it goes,
// also not what was within the level.
func TestHistory_NothingAboveTheCutIsSent(t *testing.T) {
	r := newRig(t, answer("Within the level."))
	r.org.own = true
	r.ask(t, context.Background(), "The first question")
	r.org.set.Ceiling = aidom.DataClassRestricted
	r.next(t, tool("get_pentest_finding", `{}`), answer(wroteUp+" [[finding:"+findingB+"]]"))
	r.org.set.Ceiling = aidom.DataClassInternal
	if _, sent := r.next(t, answer("ok")); strings.Contains(sent, wroteUp) || strings.Contains(sent, "The first question") {
		t.Fatal("something above the cut was sent")
	}
	// Raised again: the whole conversation goes on.
	r.org.set.Ceiling = aidom.DataClassRestricted
	if msg, sent := r.next(t, answer("ok")); !strings.Contains(sent, wroteUp) || !strings.Contains(sent, "The first question") || msg.NotSentUpTo != "" {
		t.Fatal("at the higher level the earlier part is sent again")
	}
}

// The line follows from the settings alone: an answer the person can no longer
// open moves it like any other.
func TestHistory_CutIsTheSameForAHiddenAnswer(t *testing.T) {
	r, first := withPentestAnswer(t)
	r.org.set.Ceiling = aidom.DataClassInternal
	delete(r.who.readable, Ref{RefFinding, findingB})
	v := r.view(t)
	if !v.Messages[1].Hidden || v.NotSentUpTo != first.ID {
		t.Fatalf("hidden %v, not sent up to %q", v.Messages[1].Hidden, v.NotSentUpTo)
	}
}

func TestLoop_LevelLoweredMidRun_DropsResults(t *testing.T) {
	const step = "call it"
	r := newRig(t, tool("get_pentest_finding", `{}`), tool("list_findings", `{}`), answer("done"))
	r.org.set.Ceiling, r.org.own = aidom.DataClassRestricted, true
	r.who.onCall = func(p *person) {
		if len(p.calls) == 2 {
			r.org.set.Ceiling = aidom.DataClassInternal
		}
	}
	_, reason := r.ask(t, context.Background(), "q")
	if reason != "" || len(r.model.sent) != 3 {
		t.Fatalf("reason %q, %d calls", reason, len(r.model.sent))
	}
	if !strings.Contains(r.model.sent[1].UserPrompt, step) {
		t.Fatal("at the higher level the result is read")
	}
	last := r.model.sent[2]
	if strings.Contains(last.UserPrompt, step) || strings.Contains(last.UserPrompt, "get_pentest_finding") || strings.Contains(last.SystemPrompt, "get_pentest_finding") {
		t.Fatalf("a result of a higher level was sent again:\n%s", last.UserPrompt)
	}
	if got := r.repo.msgs[1].DataClass; got != aidom.DataClassInternal {
		t.Fatalf("the answer was written from internal data, stored %q", got)
	}
}

func TestAnswer_KeepsItsLevel(t *testing.T) {
	r, _ := withPentestAnswer(t)
	if got := r.repo.msgs[1].DataClass; got != aidom.DataClassRestricted {
		t.Fatalf("stored %q", got)
	}
	if got := r.repo.msgs[0].DataClass; got != "" {
		t.Fatalf("a question has no level of its own, stored %q", got)
	}
}

// Restricted data is masked in full whatever the policy leaves out, in an
// earlier answer as in the result it was read from.
func TestHistory_RestrictedAnswerIsMaskedInFull(t *testing.T) {
	r, _ := withPentestAnswer(t)
	r.repo.msgs[1].Content = "Mail bob@example.com."
	r.org.policy = &aimask.Policy{}
	if _, sent := r.next(t, answer("ok")); strings.Contains(sent, "bob@example.com") {
		t.Fatal("an unmasked address reached the model")
	}
}
