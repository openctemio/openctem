package asset

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCheckContextChange(t *testing.T) {
	long := strings.Repeat("a", maxChangeReason+1)
	cases := []struct {
		name      string
		can       bool
		from, to  string
		reason    string
		wantErrIs error
	}{
		{"unchanged needs nothing", false, "critical", "critical", "", nil},
		{"omitted needs nothing", false, "critical", "", "", nil},
		{"raise needs permission", false, "low", "high", "", shared.ErrForbidden},
		{"raise with permission", true, "low", "high", "", nil},
		{"lower needs permission", false, "critical", "low", "why", shared.ErrForbidden},
		{"lower needs reason", true, "critical", "low", "  ", shared.ErrValidation},
		{"lower with reason", true, "critical", "low", "retired", nil},
		{"reason too long", true, "high", "medium", long, shared.ErrValidation},
	}
	for _, c := range cases {
		err := CheckContextChange(c.can, c.from, c.to, c.reason)
		if c.wantErrIs == nil && err != nil {
			t.Errorf("%s: unexpected %v", c.name, err)
		}
		if c.wantErrIs != nil && !errors.Is(err, c.wantErrIs) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.wantErrIs)
		}
	}
}
