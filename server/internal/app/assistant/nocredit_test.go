package assistant

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/llm"
)

// No credit is not a declined question: the person is told what happened and,
// by the end reason, who can fix it.
func TestFailures_NoCreditIsNotRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		own  bool
		want string
	}{
		"the organization's own key": {own: true, want: "no_credit"},
		"the platform's key":         {own: false, want: "platform_no_credit"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.org.own = tc.own
			r.org.p = &scripted{replay: r.model, says: fails(llm.ErrQuota)}
			msg, reason := r.ask(t, context.Background(), "How many are open?")
			if reason != tc.want || msg.Counted {
				t.Fatalf("reason %q counted %v, want %q and not counted", reason, msg.Counted, tc.want)
			}
		})
	}
}
