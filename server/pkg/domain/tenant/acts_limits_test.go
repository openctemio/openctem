package tenant

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestActsLimitsValidation(t *testing.T) {
	for _, good := range []map[string]int{nil, {}, {"work": 0, "outside": 1, "day": MaxActsLimit}} {
		s := MCPSettings{ActsLimits: good}
		if err := s.Validate(); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	for _, bad := range []map[string]int{{"week": 1}, {"": 1}, {"work": -1}, {"day": MaxActsLimit + 1}} {
		s := MCPSettings{ActsLimits: bad}
		if err := s.Validate(); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

func TestBadStoredLimitIsTheDefault(t *testing.T) {
	s := MCPSettings{ActsLimits: map[string]int{"work": 0, "outside": -5, "day": MaxActsLimit + 1}}
	for l, want := range map[ActsLimit]struct {
		n  int
		ok bool
	}{ActsLimitWork: {0, true}, ActsLimitOutside: {1000, false}, ActsLimitDay: {50_000, false}} {
		if n, ok := s.ActsLimit(l); n != want.n || ok != want.ok {
			t.Errorf("%s: %d %t, want %+v", l, n, ok, want)
		}
	}
}

func TestActsLimitsLoosened(t *testing.T) {
	for name, c := range map[string]struct {
		before, after map[string]int
		want          bool
	}{
		"the same":                     {nil, map[string]int{"outside": 1000, "day": 50_000}, false},
		"lower":                        {nil, map[string]int{"work": 10, "day": 5}, false},
		"higher":                       {nil, map[string]int{"outside": 1001}, true},
		"no limit":                     {nil, map[string]int{"day": 0}, true},
		"back to a default of none":    {map[string]int{"work": 10}, nil, true},
		"one lower and another higher": {nil, map[string]int{"outside": 1, "day": 60_000}, true},
	} {
		if got := (MCPSettings{ActsLimits: c.after}).ActsLimitsLoosened(MCPSettings{ActsLimits: c.before}); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
