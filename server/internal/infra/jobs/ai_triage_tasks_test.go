package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/hibiken/asynq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type failingTriage struct {
	err, endErr  error
	calls, ended int
}

func (f *failingTriage) ProcessTriage(context.Context, shared.ID, shared.ID, shared.ID) error {
	f.calls++
	return f.err
}

func (f *failingTriage) GiveUp(context.Context, shared.ID, shared.ID) error {
	f.ended++
	return f.endErr
}

// A task that can never be read ends at once: the queue itself would bring it
// back for months.
func TestAITriageTask_UnreadableEndsAtOnce(t *testing.T) {
	id := shared.NewID().String()
	for name, payload := range map[string]string{
		"no JSON":        `{`,
		"bad result id":  `{"result_id":"x","tenant_id":"` + id + `","finding_id":"` + id + `"}`,
		"bad tenant id":  `{"result_id":"` + id + `","tenant_id":"x","finding_id":"` + id + `"}`,
		"bad finding id": `{"result_id":"` + id + `","tenant_id":"` + id + `","finding_id":"x"}`,
	} {
		f := &failingTriage{}
		h := NewAITriageTaskHandler(f, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err := h.HandleTriage(context.Background(), asynq.NewTask(TypeAITriage, []byte(payload))); !errors.Is(err, asynq.SkipRetry) || f.calls != 0 {
			t.Errorf("%s: %v, %d calls", name, err, f.calls)
		}
	}
}

// A row that cannot be taken is tried a few times; then it ends, and the job
// with it. While it cannot be ended either the job stays, but not forever.
func TestAITriageTask_FailuresEnd(t *testing.T) {
	away := errors.New("database away")
	for _, tc := range []struct {
		name           string
		endErr         error
		endsAt, asksAt int
	}{
		{"the row is ended", nil, aiTriageMaxFailures, 1},
		{"the row cannot be ended", away, 2 * aiTriageMaxFailures, aiTriageMaxFailures + 1},
	} {
		f := &failingTriage{err: away, endErr: tc.endErr}
		h := NewAITriageTaskHandler(f, slog.New(slog.NewTextHandler(io.Discard, nil)))
		n := 0
		for !errors.Is(h.again(context.Background(), away, n, shared.NewID(), shared.NewID()), asynq.SkipRetry) {
			if n++; n > 100 {
				t.Fatalf("%s: never ends", tc.name)
			}
		}
		if n != tc.endsAt || f.ended != tc.asksAt {
			t.Errorf("%s: ended after %d failures and %d tries to end the row", tc.name, n, f.ended)
		}
	}
}
