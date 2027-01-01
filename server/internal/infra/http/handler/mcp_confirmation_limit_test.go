package handler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// An application over a limit of confirmations is told which limit, that
// nothing changed, where the person answers what waits and until when, and how
// long to wait.
func TestMCP_TooManyConfirmationsIsALimit(t *testing.T) {
	ends := time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 7*3600))
	waiting := func(n int) (w []mcpoauth.WaitingConfirmation) {
		for i := range n {
			w = append(w, mcpoauth.WaitingConfirmation{URL: fmt.Sprintf("https://o.example/mcp/confirm/%d", i), ExpiresAt: ends.Add(time.Duration(i) * time.Minute)})
		}
		return w
	}
	in := time.Now().Add(4 * time.Minute)
	for name, c := range map[string]struct {
		err       mcpoauth.ConfirmationLimitError
		want, not []string
	}{
		"waiting": {mcpoauth.ConfirmationLimitError{RetryAt: in, Waiting: waiting(mcpoauth.MaxWaitingConfirmations)},
			[]string{"10 changes", "already wait", " https://o.example/mcp/confirm/0 ", " https://o.example/mcp/confirm/9 ", "the first ends at 2030-01-01T20:04:05Z", "after the user answers one, or after 240 seconds (4 minutes)"}, []string{"in an hour"}},
		"hour": {mcpoauth.ConfirmationLimitError{RetryAt: in, HourFull: true},
			[]string{"20 changes", "in an hour", "Ask again after a wait of 240 seconds (4 minutes)"}, []string{"waiting", "ends at", "after the user"}},
		"hour, one waits": {mcpoauth.ConfirmationLimitError{RetryAt: in, HourFull: true, Waiting: waiting(1)},
			[]string{"in an hour", "1 waiting", "/mcp/confirm/0 ", "after the user confirms one, or after 240 seconds (4 minutes)"}, nil},
		"now": {mcpoauth.ConfirmationLimitError{RetryAt: time.Now(), HourFull: true}, []string{"after a wait of 1 seconds (1 minutes)"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := classifyMCPError(fmt.Errorf("ask: %w", &c.err))
			if e.Code != mcpErrRateLimited || !strings.Contains(e.Message, "nothing was changed") || !e.Retryable || e.RetryAfterSeconds != waitSeconds(c.err.RetryAt) {
				t.Errorf("%+v", e)
			}
			answer := string(errorAnswer(e))
			say := "Open their links and answer them first."
			if len(c.err.Waiting) == 0 {
				say = "Try again later."
			}
			if !strings.HasPrefix(answer, `{"state":"nothing_changed","say":"NOT DONE. Too many changes `) || !strings.Contains(answer, say) {
				t.Errorf("the head of the answer: %.300s", answer)
			}
			if !strings.Contains(answer, fmt.Sprintf(`"retry_after_seconds":%d`, e.RetryAfterSeconds)) {
				t.Errorf("the answer does not say how long to wait: %s", answer)
			}
			for _, w := range c.want {
				if !strings.Contains(e.Message, w) {
					t.Errorf("lacks %q: %s", w, e.Message)
				}
			}
			for _, w := range c.not {
				if strings.Contains(e.Message, w) {
					t.Errorf("says %q: %s", w, e.Message)
				}
			}
		})
	}
}
