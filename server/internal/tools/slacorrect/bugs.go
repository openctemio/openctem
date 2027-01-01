package slacorrect

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// fault is one platform fault whose deadlines may be corrected. Adding one is
// a code change that goes through review.
type fault struct {
	// before bounds the history rows the fault can have written: when the
	// release with the fix was running.
	before time.Time
	// from is the class the finding should have had (and has now); to is the
	// class the fault stored, which pulled the deadline.
	from, to vulnerability.PriorityClass
	// tool is the only tool the fault applied to.
	tool string
	// confidenceBelow is the confidence under which the fault applied.
	confidenceBelow int
}

// versionMatchCap2026 is the name of the first fault.
const versionMatchCap2026 = "version-match-cap-2026-11"

// faults are the faults this command knows.
var faults = map[string]fault{
	// A recompute stored a version match below the likely threshold without
	// its P2 cap, so the deadline moved to the P1 window and stayed there
	// after the class returned to P2. Fixed in v0.20.0.
	versionMatchCap2026: {
		before: time.Date(2026, 11, 5, 3, 0, 0, 0, time.UTC),
		from:   vulnerability.PriorityP2, to: vulnerability.PriorityP1,
		tool: softwarematch.ToolName, confidenceBelow: vulnmatch.LikelyThreshold,
	},
}

func bugNames() string {
	return strings.Join(slices.Sorted(maps.Keys(faults)), ", ")
}
