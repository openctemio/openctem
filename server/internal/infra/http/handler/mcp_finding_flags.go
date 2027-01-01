package handler

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The flags an application reads on a finding that was not seen in later
// checks (observation) or is held (verification_state). Neither says the
// finding is over, and no text here may suggest that it is.

// mcpHeldWords says each hold reason in words.
var mcpHeldWords = map[string]string{
	"edge_block_page":    "the match came from a block page of an edge protection",
	"throttled_response": "the match came from a rate-limit answer",
	"soft_404":           "the match came from an error page served as a success",
	"target_throttled":   "the target was throttling the scan",
	"timing_based":       "the check decides on response time alone",
	"oob_weak":           "the out-of-band proof is weak",
}

// mcpNotSeenSince is when an open finding was last seen, once later checks no
// longer report it.
func mcpNotSeenSince(f *vulnerability.Finding) *time.Time {
	if !f.Status().IsOpen() || f.ObservationState() != vulnerability.ObservationStale {
		return nil
	}
	t := f.LastSeenAt().UTC()
	return &t
}

// mcpHeld is the reasons of a finding that waits for its check.
func mcpHeld(f *vulnerability.Finding) []string {
	if !f.HeldNow() {
		return nil
	}
	return f.HoldReasons()
}

// mcpFlagNotes says the two flags of one finding in words.
func mcpFlagNotes(f *vulnerability.Finding) (notSeen, held string) {
	if since := mcpNotSeenSince(f); since != nil {
		subject := "The finding"
		if f.ToolName() == softwarematch.ToolName {
			subject = "The version"
		}
		notSeen = subject + " was not seen in later checks since " + since.Format(time.DateOnly) +
			". This does not mean it is fixed: check the software or ask for a retest."
	}
	if reasons := mcpHeld(f); len(reasons) > 0 {
		words := make([]string, 0, len(reasons))
		for _, r := range reasons {
			if w := mcpHeldWords[r]; w != "" {
				words = append(words, w+" ("+r+")")
			} else {
				words = append(words, r)
			}
		}
		held = "Held, not checked yet: " + strings.Join(words, "; ") + "."
	}
	return notSeen, held
}

// The words beside a list of which some rows carry a flag.
const mcpFlagsNote = "not_seen_since: later checks did not see it since then, which does not mean it is fixed " +
	"(check the software or ask for a retest). held: not checked yet, for the reasons named."

// mcpNotSeenNote says how many of a CVE's active findings later checks did
// not see.
func mcpNotSeenNote(f vulnerability.CVEExposureFindings) string {
	if f.NotSeen == 0 {
		return ""
	}
	count := fmt.Sprintf("%d of %d active findings were", f.NotSeen, f.Active)
	if f.NotSeen == f.Active {
		count = fmt.Sprintf("All %d active findings were", f.Active)
	}
	return count + " not seen in later checks. This does not mean they are fixed: check the software or ask for a retest."
}

// hasFindingFlags says whether some row carries a flag.
func hasFindingFlags(rows []mcpFindingDTO) bool {
	return slices.ContainsFunc(rows, func(d mcpFindingDTO) bool { return d.NotSeenSince != nil || len(d.Held) > 0 })
}
