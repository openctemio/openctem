package auth

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Ending a person's other access does not stop because the browser that asked
// for it went away.
func TestSessionsRevokedHooksOutliveTheRequest(t *testing.T) {
	var h SessionsRevokedHooks
	var got error
	var limited bool
	h.Add(func(ctx context.Context, _ shared.ID) {
		got = ctx.Err()
		_, limited = ctx.Deadline()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.Run(ctx, shared.NewID())
	if got != nil {
		t.Errorf("the hook got a finished context: %v", got)
	}
	if !limited {
		t.Error("the hook has no time limit")
	}
}
