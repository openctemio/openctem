package cirun

import (
	"fmt"
	"slices"
	"strings"
)

// What is known of an expected scan that no run of the pipeline is known to
// have done.
const (
	// ScanGapMissing: nothing did it. It fails the gate.
	ScanGapMissing = "missing"
	// ScanGapNotStated: a tool that can do it ran and did not say what it
	// did. A note: failing would stop every project with an older runner.
	ScanGapNotStated = "not_stated"
	// ScanGapNotSeenYet: the run did something else with a tool that can do
	// it, and jobs of the pipeline report in runs of their own, so another
	// one may still do it. A note.
	ScanGapNotSeenYet = "not_seen_yet"
)

// ScanGap is an expected scan that is not known to be done. Tool is set for
// ScanGapNotStated: the tool that did not say.
type ScanGap struct {
	Capability string `json:"capability"`
	State      string `json:"state"`
	Tool       string `json:"tool,omitempty"`
}

var capabilityNames = map[string]string{"sast": "SAST", "sca": "SCA", "secrets": "secrets", "iac": "IaC"}

func (g ScanGap) code() string {
	switch g.State {
	case ScanGapNotStated:
		return ReasonCapabilityNotStated
	case ScanGapNotSeenYet:
		return ReasonCapabilityNotSeenYet
	}
	return ReasonMissingCapability
}

func (g ScanGap) message() string {
	name := capabilityNames[g.Capability]
	if name == "" {
		name = g.Capability
	}
	switch g.State {
	case ScanGapNotStated:
		return fmt.Sprintf("a scan for %s is expected here. %s ran, but its results do not say if it did that scan. Run it as a job of openctem-ci 0.4.0 or later: scan --capability %s",
			name, g.Tool, g.Capability)
	case ScanGapNotSeenYet:
		return fmt.Sprintf("a scan for %s is expected here, and no job of this pipeline has reported one so far. If none does, Coverage on the CI/CD page shows it as missing", name)
	}
	return fmt.Sprintf("a scan for %s is expected here, and no job of this pipeline did it. Add the %s job, or take it off the scans expected of this repository", name, g.Capability)
}

// WithoutFailed drops the gaps of scans that failed: capability_failed
// already says why they are not there.
func WithoutFailed(gaps []ScanGap, failed []CapabilityState) []ScanGap {
	return slices.DeleteFunc(slices.Clone(gaps), func(g ScanGap) bool {
		return slices.ContainsFunc(failed, func(c CapabilityState) bool { return strings.EqualFold(c.Name, g.Capability) })
	})
}

// scanGaps are the snapshot's gaps; one from before the states existed only
// knew missing capabilities.
func (s JudgeSnapshot) scanGaps() []ScanGap {
	if len(s.ScanGaps) > 0 {
		return s.ScanGaps
	}
	var out []ScanGap
	for _, c := range s.MissingCapabilities {
		out = append(out, ScanGap{Capability: c, State: ScanGapMissing})
	}
	return out
}
