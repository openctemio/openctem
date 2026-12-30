package handler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// An application over the limit of confirmations gets the answer of every other
// limit: what happened, that nothing changed, and how long to wait.
func TestMCP_TooManyConfirmationsIsALimit(t *testing.T) {
	e := classifyMCPError(fmt.Errorf("ask: %w", &mcpoauth.ConfirmationLimitError{RetryAt: time.Now().Add(4 * time.Minute)}))
	if e.Code != mcpErrRateLimited || !strings.Contains(e.Message, "nothing was changed") ||
		!strings.Contains(e.Message, "5 waiting and 20 unanswered or refused in an hour") || !strings.Contains(e.Message, "in 4 minutes") {
		t.Errorf("%+v", e)
	}
	if e := classifyMCPError(&mcpoauth.ConfirmationLimitError{RetryAt: time.Now()}); !strings.Contains(e.Message, "in 1 minutes") {
		t.Errorf("%+v", e)
	}
}
