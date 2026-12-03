package tenant

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SectionBranchState is the settings section key of how a finding's
// per-branch state is shown (docs/architecture/branch-only-findings.md).
const SectionBranchState = "branch_state"

// DefaultBranchStaleAfterDays is how long an open occurrence counts as
// current when the organization has not chosen.
const DefaultBranchStaleAfterDays = 30

// MaxBranchStaleAfterDays bounds the setting.
const MaxBranchStaleAfterDays = 365

// BranchStateSettings is how a finding's per-branch state is shown. An open
// occurrence last seen more than StaleAfterDays ago reads "not scanned since
// <date>": the branch has not been scanned since, so its state is unknown.
// It changes no status; zero means the default.
type BranchStateSettings struct {
	StaleAfterDays int `json:"stale_after_days,omitempty"`
}

// EffectiveStaleAfterDays is StaleAfterDays, or the default when unset.
func (s BranchStateSettings) EffectiveStaleAfterDays() int {
	if s.StaleAfterDays <= 0 {
		return DefaultBranchStaleAfterDays
	}
	return s.StaleAfterDays
}

// Validate checks the bounds (1 to MaxBranchStaleAfterDays days).
func (s BranchStateSettings) Validate() error {
	if s.StaleAfterDays < 1 || s.StaleAfterDays > MaxBranchStaleAfterDays {
		return fmt.Errorf("%w: stale_after_days must be between 1 and %d", shared.ErrValidation, MaxBranchStaleAfterDays)
	}
	return nil
}

// UpdateBranchStateSettings replaces the section.
func (t *Tenant) UpdateBranchStateSettings(s BranchStateSettings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.BranchState = s
	return t.UpdateSettings(settings)
}
