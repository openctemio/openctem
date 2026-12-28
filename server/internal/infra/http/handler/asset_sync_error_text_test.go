package handler

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A bulk sync result says what went wrong in a sentence for the person; the
// inner error stays in the log.
func TestSyncErrorText_HidesTheCause(t *testing.T) {
	h := &AssetHandler{logger: logger.NewNop()}
	inner := errors.New(`pq: relation "asset_repositories" does not exist at 10.0.0.5:5432`)
	for _, err := range []error{inner, fmt.Errorf("failed to get repository: %w", inner)} {
		if got := h.syncErrorText(err, "a1"); got == "" || strings.Contains(got, "pq") || strings.Contains(got, "10.0.0.5") {
			t.Errorf("text %q shows the cause", got)
		}
	}
	if got := h.syncErrorText(fmt.Errorf("%w: only repository assets can be synced", shared.ErrValidation), "a1"); !strings.Contains(strings.ToLower(got), "only repository assets can be synced") {
		t.Errorf("text %q lost what the person can fix", got)
	}
}
