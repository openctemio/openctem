package finding

import (
	"errors"
	"testing"

	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// "Not your finding" has a code of its own, so a client can say who may report
// it instead of repeating an English sentence per finding.
func TestNotFixOwnerHasItsOwnRefusalCode(t *testing.T) {
	var d lc.Decision
	d.Blocked = []vulnerability.TransitionBlock{{Code: vulnerability.BlockNotFixOwner}}
	if got := refusalCodeOf(d, "done", errors.New("refused")); got != "not_fix_owner" {
		t.Fatalf("code = %q, want not_fix_owner", got)
	}
}
