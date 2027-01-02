package tenant

import (
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SectionClosure is the settings section key of ClosureSettings.
const SectionClosure = "closure"

// ClosingMode is how the organization lets the platform close findings
// without a person (docs/architecture/finding-verification-plan.md, "Closing
// mode").
type ClosingMode string

const (
	// ClosingModeAuto: the platform closes per the tier rule (a critical
	// finding that a plain scan no longer sees still waits for a person).
	ClosingModeAuto ClosingMode = "auto"
	// ClosingModeReview: every automatic close becomes a proposal a person
	// confirms.
	ClosingModeReview ClosingMode = "review"
	// ClosingModeOff: only a person closes findings.
	ClosingModeOff ClosingMode = "off"
)

// ProofToClose is how much proof a person needs to close a finding by hand
// (docs/architecture/finding-verification-plan.md, "Proof needed to close").
type ProofToClose string

const (
	// ProofNone: a note is enough at every tier; a critical or high finding
	// closed without proof is marked so ("closed without proof") and a
	// re-check is queued where one exists. The default (research note 549
	// OD-5).
	ProofNone ProofToClose = "none"
	// ProofCritical: critical, P0 and KEV findings need a retest that
	// confirmed the fix or a second person's checklist.
	ProofCritical ProofToClose = "critical"
	// ProofHigh: as ProofCritical, and high or P1 findings need the
	// checklist (or such a retest).
	ProofHigh ProofToClose = "high"
	// ProofEvery: as high, and whoever marked a fix applied closes no finding
	// alone, whatever its severity: another person verifies every fix.
	ProofEvery ProofToClose = "every"
)

// ClosureSettings is the organization's closing policy. The platform env
// INGEST_COVERAGE_AUTO_RESOLVE stays the ceiling: when it is off or dry_run
// nothing closes, whatever the mode.
type ClosureSettings struct {
	// Mode: empty (never saved) means auto, as for a new organization
	// (docs/architecture/finding-verification-plan.md); critical,
	// P0 and KEV findings a plain scan no longer sees still wait for a
	// person unless CriticalAutoClose. A saved mode is kept.
	Mode ClosingMode `json:"mode,omitempty"`
	// CriticalAutoClose lets a plain covered scan close critical, P0 and KEV
	// findings in auto mode. Off by default; only the owner may turn it on.
	CriticalAutoClose bool `json:"critical_auto_close"`
	// PendingMode, PendingCriticalAutoClose and PendingAt hold a loosening
	// chosen less than ClosureRelaxationDelay ago: it takes effect at
	// PendingAt (a stolen administrator session cannot loosen the policy
	// and use it in the same sitting, and the owners are told first).
	// Until then the stricter of the old and the new policy applies. Only
	// the platform writes them; a request's values are ignored.
	// ProofToClose: the proof a person's close needs; empty (never saved)
	// is ProofNone. Raising it applies at once; lowering it is for the owner,
	// waits ClosureRelaxationDelay and tells the owners and administrators.
	ProofToClose             ProofToClose `json:"proof_to_close,omitempty"`
	PendingMode              ClosingMode  `json:"pending_mode,omitempty"`
	PendingCriticalAutoClose *bool        `json:"pending_critical_auto_close,omitempty"`
	PendingAt                *time.Time   `json:"pending_at,omitempty"`
	// PendingProofToClose and PendingProofAt hold a lowering of the proof
	// level that still waits.
	PendingProofToClose ProofToClose `json:"pending_proof_to_close,omitempty"`
	PendingProofAt      *time.Time   `json:"pending_proof_at,omitempty"`
}

// ClosureRelaxationDelay is how long a loosening of the closing policy waits
// before it takes effect.
const ClosureRelaxationDelay = 24 * time.Hour

// Validate checks the mode and the proof level.
func (s ClosureSettings) Validate() error {
	switch s.ProofToClose {
	case "", ProofNone, ProofCritical, ProofHigh, ProofEvery:
	default:
		return fmt.Errorf("%w: proof_to_close must be none, critical, high or every", shared.ErrValidation)
	}
	switch s.Mode {
	case "", ClosingModeAuto, ClosingModeReview, ClosingModeOff:
		return nil
	}
	return fmt.Errorf("%w: mode must be auto, review or off", shared.ErrValidation)
}

// EffectiveProofToClose returns the proof level, none when never saved.
func (s ClosureSettings) EffectiveProofToClose() ProofToClose {
	if s.ProofToClose == "" {
		return ProofNone
	}
	return s.ProofToClose
}

// proofRank orders the proof levels by how much they ask.
func proofRank(p ProofToClose) int {
	switch p {
	case ProofEvery:
		return 3
	case ProofHigh:
		return 2
	case ProofCritical:
		return 1
	default:
		return 0
	}
}

// LowersProof reports whether going to next asks for less proof.
func (s ClosureSettings) LowersProof(next ClosureSettings) bool {
	return proofRank(next.EffectiveProofToClose()) < proofRank(s.EffectiveProofToClose())
}

// EffectiveMode returns the mode, auto when never saved.
func (s ClosureSettings) EffectiveMode() ClosingMode {
	if s.Mode == "" {
		return ClosingModeAuto
	}
	return s.Mode
}

// closingModeRank orders the modes by how much the platform closes alone.
func closingModeRank(m ClosingMode) int {
	switch m {
	case ClosingModeAuto:
		return 2
	case ClosingModeReview:
		return 1
	default:
		return 0
	}
}

// Loosens reports whether going from s to next lets the platform close more
// findings without a person: a mode with more automation, or critical
// findings taken out of review.
func (s ClosureSettings) Loosens(next ClosureSettings) bool {
	if closingModeRank(next.EffectiveMode()) > closingModeRank(s.EffectiveMode()) {
		return true
	}
	return next.CriticalAutoClose && !s.CriticalAutoClose
}

// proofWaitingAt reports whether a lowering of the proof level waits at now.
func (s ClosureSettings) proofWaitingAt(now time.Time) bool {
	return s.PendingProofAt != nil && now.Before(*s.PendingProofAt)
}

// PendingProofIn answers the waiting lower proof level and when it takes
// effect, when one still waits at now.
func (s ClosureSettings) PendingProofIn(now time.Time) (ProofToClose, *time.Time, bool) {
	if !s.proofWaitingAt(now) {
		return "", nil, false
	}
	return s.PendingProofToClose, s.PendingProofAt, true
}

// hasPending reports whether a loosening is stored.
func (s ClosureSettings) hasPending() bool { return s.PendingAt != nil }

// EffectiveAt is the policy in force at now, without pending fields: the
// pending loosening once its time has come, else the stored policy.
func (s ClosureSettings) EffectiveAt(now time.Time) ClosureSettings {
	out := ClosureSettings{Mode: s.Mode, CriticalAutoClose: s.CriticalAutoClose, ProofToClose: s.ProofToClose}
	if s.PendingProofAt != nil && !now.Before(*s.PendingProofAt) {
		out.ProofToClose = s.PendingProofToClose
	}
	if s.hasPending() && !now.Before(*s.PendingAt) {
		out.Mode = s.PendingMode
		if s.PendingCriticalAutoClose != nil {
			out.CriticalAutoClose = *s.PendingCriticalAutoClose
		}
	}
	return out
}

// PendingIn answers the waiting loosening and when it takes effect, when one
// still waits at now.
func (s ClosureSettings) PendingIn(now time.Time) (ClosureSettings, *time.Time, bool) {
	if !s.hasPending() || !now.Before(*s.PendingAt) {
		return ClosureSettings{}, nil, false
	}
	next := ClosureSettings{Mode: s.PendingMode}
	if s.PendingCriticalAutoClose != nil {
		next.CriticalAutoClose = *s.PendingCriticalAutoClose
	}
	return next, s.PendingAt, true
}

// ViewAt is the policy in force at now, with the waiting loosening (if any)
// in the pending fields: what readers and the settings page see.
func (s ClosureSettings) ViewAt(now time.Time) ClosureSettings {
	out := s.EffectiveAt(now)
	if next, at, ok := s.PendingIn(now); ok {
		crit := next.CriticalAutoClose
		out.PendingMode, out.PendingCriticalAutoClose, out.PendingAt = next.Mode, &crit, at
	}
	if s.proofWaitingAt(now) {
		out.PendingProofToClose, out.PendingProofAt = s.PendingProofToClose, s.PendingProofAt
	}
	return out
}

// stricter is, field by field, the policy that closes less alone.
func stricter(a, b ClosureSettings) ClosureSettings {
	out := ClosureSettings{CriticalAutoClose: a.CriticalAutoClose && b.CriticalAutoClose}
	out.Mode = a.EffectiveMode()
	if closingModeRank(b.EffectiveMode()) < closingModeRank(out.Mode) {
		out.Mode = b.EffectiveMode()
	}
	return out
}

// Choose sets the policy chosen at now (mode, critical auto-close and proof
// level of next are read). A choice that does not loosen the policy in force
// applies at once and cancels a waiting loosening. A loosening waits
// ClosureRelaxationDelay; meanwhile the stricter of the policy in force and
// the new one applies, so the tightening part of a mixed change takes
// effect at once. A lower proof level waits the same delay; choosing the
// same lower level again keeps the time already running. It answers whether
// anything waits.
func (s *ClosureSettings) Choose(next ClosureSettings, now time.Time) (bool, error) {
	proof := next.ProofToClose
	next = ClosureSettings{Mode: next.Mode, CriticalAutoClose: next.CriticalAutoClose}
	if err := next.Validate(); err != nil {
		return false, err
	}
	if err := (ClosureSettings{ProofToClose: proof}).Validate(); err != nil {
		return false, err
	}
	current := s.EffectiveAt(now)

	var pendingProof ProofToClose
	var pendingProofAt *time.Time
	if current.LowersProof(ClosureSettings{ProofToClose: proof}) {
		pendingProof = ClosureSettings{ProofToClose: proof}.EffectiveProofToClose()
		if s.proofWaitingAt(now) && s.PendingProofToClose == pendingProof {
			pendingProofAt = s.PendingProofAt
		} else {
			at := now.Add(ClosureRelaxationDelay).UTC()
			pendingProofAt = &at
		}
		proof = current.ProofToClose
	}

	waits := current.Loosens(next)
	if !waits {
		*s = next
	} else {
		at := now.Add(ClosureRelaxationDelay).UTC()
		crit := next.CriticalAutoClose
		*s = stricter(current, next)
		s.PendingMode, s.PendingCriticalAutoClose, s.PendingAt = next.EffectiveMode(), &crit, &at
	}
	s.ProofToClose, s.PendingProofToClose, s.PendingProofAt = proof, pendingProof, pendingProofAt
	return waits || pendingProofAt != nil, nil
}

// CancelPending drops every waiting loosening; the policy in force at now
// stays (a loosening whose time has come is in force and stays).
func (s *ClosureSettings) CancelPending(now time.Time) bool {
	waiting := (s.hasPending() && now.Before(*s.PendingAt)) || s.proofWaitingAt(now)
	*s = s.EffectiveAt(now)
	return waiting
}

// UpdateClosureSettings updates only the closing policy.
func (t *Tenant) UpdateClosureSettings(cs ClosureSettings) error {
	if err := cs.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.Closure = cs
	return t.UpdateSettings(settings)
}
