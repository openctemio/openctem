package sla

import "time"

// Clock is when a finding's SLA clock started and how often it restarted.
type Clock struct {
	// StartedAt: the start of the current clock (nil: the first detection).
	StartedAt *time.Time
	// LastReopenedAt: the finding's latest reopen, nil when never reopened.
	LastReopenedAt *time.Time
	// Restarts: regressions that gave the finding a fresh deadline.
	Restarts int
	// LastRestartTrigger: what detected the latest regression (scan, retest).
	LastRestartTrigger string
	// Correction: the latest time the platform's operator put back a deadline
	// a fault of the platform had moved, nil when never or taken back.
	Correction *Correction
}

// The reasons of the history entries a correction and its revert write.
const (
	ReasonPlatformCorrection         = "platform_correction"
	ReasonPlatformCorrectionReverted = "platform_correction_reverted"
)

// Correction is one deadline put back after a fault of the platform.
type Correction struct {
	// Bug names the fault.
	Bug string
	// From is the deadline the fault left, To the one put back.
	From, To time.Time
	At       time.Time
}
