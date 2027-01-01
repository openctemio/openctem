package tenant

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ActsLimit names one limit of how many findings an application changes for a
// person (docs/specs/ai-acts.md, R12).
type ActsLimit string

const (
	// ActsLimitWork is an hour of work on findings that can be put back.
	ActsLimitWork ActsLimit = "work"
	// ActsLimitOutside is an hour of changes that reach a target or a ticket.
	ActsLimitOutside ActsLimit = "outside"
	// ActsLimitDay is a day of all changes together.
	ActsLimitDay ActsLimit = "day"
)

// What a limit counts in.
const (
	ActsPerHour = "hour"
	ActsPerDay  = "day"
)

// MaxActsLimit is the largest limit that can be set; more is no limit.
const MaxActsLimit = 1_000_000

// ActsLimits are all limits, in the order of the settings page.
func ActsLimits() []ActsLimit {
	return []ActsLimit{ActsLimitWork, ActsLimitOutside, ActsLimitDay}
}

// Default is the limit of an organization that chose none; 0 is no limit.
func (l ActsLimit) Default() int {
	switch l {
	case ActsLimitWork:
		return 0
	case ActsLimitOutside:
		return 1000
	default:
		return 50_000
	}
}

// PerDay reports whether the limit is one of a day, not of an hour.
func (l ActsLimit) PerDay() bool { return l != ActsLimitWork && l != ActsLimitOutside }

// Per is ActsPerDay or ActsPerHour.
func (l ActsLimit) Per() string {
	if l.PerDay() {
		return ActsPerDay
	}
	return ActsPerHour
}

// ActsLimit is the limit that holds; 0 is no limit. ok is false when the
// stored value is not one and the default holds instead.
func (s MCPSettings) ActsLimit(l ActsLimit) (n int, ok bool) {
	n, set := s.ActsLimits[string(l)]
	if !set {
		return l.Default(), true
	}
	if n < 0 || n > MaxActsLimit {
		return l.Default(), false
	}
	return n, true
}

// ActsLimitsLoosened reports whether a limit of s lets more through than the
// same limit of before.
func (s MCPSettings) ActsLimitsLoosened(before MCPSettings) bool {
	for _, l := range ActsLimits() {
		was, _ := before.ActsLimit(l)
		now, _ := s.ActsLimit(l)
		if was != 0 && (now == 0 || now > was) {
			return true
		}
	}
	return false
}

func validateActsLimits(limits map[string]int) error {
	known := map[string]bool{}
	for _, l := range ActsLimits() {
		known[string(l)] = true
	}
	for name, n := range limits {
		if !known[name] {
			return fmt.Errorf("%w: limits has an unknown name: work, outside or day", shared.ErrValidation)
		}
		if n < 0 || n > MaxActsLimit {
			return fmt.Errorf("%w: the limit %s must be 0 (no limit) to %d", shared.ErrValidation, name, MaxActsLimit)
		}
	}
	return nil
}
