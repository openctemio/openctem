package tenant

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SectionOwnerConfirmation is the settings section key of the owner
// confirmation policy.
const SectionOwnerConfirmation = "owner_confirmation"

// Owner confirmation bounds (docs/architecture/owner-confirmation.md).
const (
	DefaultOwnerConfirmationIntervalDays = 180
	MinOwnerConfirmationIntervalDays     = 30
	MaxOwnerConfirmationIntervalDays     = 730
)

// OwnerConfirmationSettings is the organization's policy for asking the
// owners of key assets to confirm they still own them. It is on unless the
// organization turns it off, and it never blocks anything. The zero value is
// the default.
type OwnerConfirmationSettings struct {
	// Disabled turns the periodic question off.
	Disabled bool `json:"disabled,omitempty"`
	// IntervalDays is how long a confirmation lasts before the owner is asked
	// again. 0 means 180; allowed 30 to 730.
	IntervalDays int `json:"interval_days,omitempty"`
}

// Enabled reports whether owners are asked.
func (s OwnerConfirmationSettings) Enabled() bool { return !s.Disabled }

// EffectiveIntervalDays returns the interval, the default when unset.
func (s OwnerConfirmationSettings) EffectiveIntervalDays() int {
	if s.IntervalDays <= 0 {
		return DefaultOwnerConfirmationIntervalDays
	}
	return s.IntervalDays
}

// Validate checks the interval against its bounds.
func (s OwnerConfirmationSettings) Validate() error {
	if s.IntervalDays != 0 && (s.IntervalDays < MinOwnerConfirmationIntervalDays || s.IntervalDays > MaxOwnerConfirmationIntervalDays) {
		return fmt.Errorf("%w: owner_confirmation.interval_days must be between %d and %d",
			shared.ErrValidation, MinOwnerConfirmationIntervalDays, MaxOwnerConfirmationIntervalDays)
	}
	return nil
}

// UpdateOwnerConfirmationSettings updates only the owner confirmation policy.
func (t *Tenant) UpdateOwnerConfirmationSettings(s OwnerConfirmationSettings) error {
	settings := t.TypedSettings()
	settings.OwnerConfirmation = s
	return t.UpdateSettings(settings)
}
