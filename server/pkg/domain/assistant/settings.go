// Package assistant is the in-product assistant's domain: the organization's
// settings and each person's conversations. Design and the permission rule:
// docs/architecture/ai-assistant.md.
package assistant

import (
	"context"
	"fmt"
	"time"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Bounds and defaults of the settings.
const (
	DefaultRetentionDays = 30
	MinRetentionDays     = 1
	MaxRetentionDays     = 365
	DefaultHourlyLimit   = 30
	DefaultDailyLimit    = 200
	// MaxLimit bounds a per-person limit (0 = unlimited).
	MaxLimit = 100000
)

// Settings is the organization's assistant settings.
type Settings struct {
	// Enabled turns the assistant on for the organization's members. It
	// needs the organization's AI to be on as well.
	Enabled bool `json:"enabled"`
	// Ceiling is the most sensitive data class sent to the model.
	Ceiling aidom.DataClass `json:"ceiling"`
	// RestrictedFor is the connection the ceiling restricted was chosen for.
	RestrictedFor *tenant.AITopLevel `json:"-"`
	// RestrictedEnded (At): restricted is stored and does not count for the
	// connection. It is not stored.
	RestrictedEnded bool `json:"-"`
	// KeepPrompts stores the masked text sent to the model with each answer.
	KeepPrompts bool `json:"keep_prompts"`
	// RetentionDays is how long a conversation is kept after its last
	// message.
	RetentionDays int `json:"retention_days"`
	// HourlyLimit and DailyLimit cap the questions one person asks (0 =
	// unlimited).
	HourlyLimit int `json:"hourly_limit"`
	DailyLimit  int `json:"daily_limit"`

	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
}

// DefaultSettings are the settings nobody changed: off, internal data, no
// full prompts kept, 30 days, 30 questions an hour and 200 a day.
func DefaultSettings() Settings {
	return Settings{
		Ceiling:       aidom.DataClassInternal,
		RetentionDays: DefaultRetentionDays,
		HourlyLimit:   DefaultHourlyLimit,
		DailyLimit:    DefaultDailyLimit,
	}
}

// StoredSettings is the stored form of the settings. Its pointer fields tell
// an absent field from a zero one, so a stored {} or a partial object reads
// as the defaults.
type StoredSettings struct {
	Enabled       *bool           `json:"enabled"`
	Ceiling       aidom.DataClass `json:"ceiling"`
	KeepPrompts   *bool           `json:"keep_prompts"`
	RetentionDays *int            `json:"retention_days"`
	HourlyLimit   *int            `json:"hourly_limit"`
	DailyLimit    *int            `json:"daily_limit"`
	UpdatedAt     *time.Time      `json:"updated_at"`
	UpdatedBy     string          `json:"updated_by"`

	RestrictedFor *tenant.AITopLevel `json:"restricted_for,omitempty"`
}

// Normalized fills missing fields with the defaults and replaces invalid
// ones, failing closed: an unreadable ceiling is internal, an unreadable
// retention or limit is its default.
func (s Settings) Normalized() Settings {
	d := DefaultSettings()
	switch s.Ceiling {
	case aidom.DataClassPublic, aidom.DataClassInternal, aidom.DataClassRestricted:
	default:
		s.Ceiling = d.Ceiling
	}
	if s.RetentionDays < MinRetentionDays || s.RetentionDays > MaxRetentionDays {
		s.RetentionDays = d.RetentionDays
	}
	if s.HourlyLimit < 0 || s.HourlyLimit > MaxLimit {
		s.HourlyLimit = d.HourlyLimit
	}
	if s.DailyLimit < 0 || s.DailyLimit > MaxLimit {
		s.DailyLimit = d.DailyLimit
	}
	return s
}

// FromStored decodes the stored object's fields over the defaults.
func FromStored(st StoredSettings) Settings {
	s := DefaultSettings()
	if st.Enabled != nil {
		s.Enabled = *st.Enabled
	}
	if st.Ceiling != "" {
		s.Ceiling = st.Ceiling
	}
	if st.KeepPrompts != nil {
		s.KeepPrompts = *st.KeepPrompts
	}
	if st.RetentionDays != nil {
		s.RetentionDays = *st.RetentionDays
	}
	if st.HourlyLimit != nil {
		s.HourlyLimit = *st.HourlyLimit
	}
	if st.DailyLimit != nil {
		s.DailyLimit = *st.DailyLimit
	}
	s.UpdatedAt, s.UpdatedBy, s.RestrictedFor = st.UpdatedAt, st.UpdatedBy, st.RestrictedFor
	return s.Normalized()
}

// ToStored is the stored form of s.
func (s Settings) ToStored() StoredSettings {
	return StoredSettings{
		Enabled: &s.Enabled, Ceiling: s.Ceiling, KeepPrompts: &s.KeepPrompts,
		RetentionDays: &s.RetentionDays, HourlyLimit: &s.HourlyLimit, DailyLimit: &s.DailyLimit,
		UpdatedAt: s.UpdatedAt, UpdatedBy: s.UpdatedBy, RestrictedFor: s.RestrictedFor,
	}
}

// Validate checks the editable fields.
func (s Settings) Validate() error {
	switch s.Ceiling {
	case aidom.DataClassPublic, aidom.DataClassInternal, aidom.DataClassRestricted:
	default:
		return fmt.Errorf("%w: the most sensitive data sent is public, internal or restricted", shared.ErrValidation)
	}
	if s.RetentionDays < MinRetentionDays || s.RetentionDays > MaxRetentionDays {
		return fmt.Errorf("%w: conversations are kept %d to %d days", shared.ErrValidation, MinRetentionDays, MaxRetentionDays)
	}
	if s.HourlyLimit < 0 || s.HourlyLimit > MaxLimit || s.DailyLimit < 0 || s.DailyLimit > MaxLimit {
		return fmt.Errorf("%w: a limit is 0 (unlimited) to %d", shared.ErrValidation, MaxLimit)
	}
	return nil
}

// Loosening reasons: a change that sends more, keeps more or allows more.
const (
	LoosenEnabled       = "enabled"
	LoosenCeilingRaised = "ceiling_raised"
	LoosenKeepPrompts   = "keep_prompts"
	LoosenRetention     = "retention_longer"
	LoosenLimits        = "limits_raised"
)

// raised reports a limit that allows more (0 is unlimited).
func raised(before, next int) bool {
	if next == 0 {
		return before != 0
	}
	return before != 0 && next > before
}

// At is the settings in force for a connection.
func (s Settings) At(conn tenant.AIConnection) Settings {
	stored := s.Ceiling
	s.Ceiling = aidom.CeilingFor(stored, s.RestrictedFor, conn)
	s.RestrictedEnded = s.RestrictedEnded || s.Ceiling != stored
	return s
}

// Loosened lists what next loosens compared with before. A loosening is a
// person's decision on a recent sign-in.
func Loosened(before, next Settings) []string {
	var out []string
	if next.Enabled && !before.Enabled {
		out = append(out, LoosenEnabled)
	}
	if next.Ceiling.Rank() > before.Ceiling.Rank() {
		out = append(out, LoosenCeilingRaised)
	}
	if next.KeepPrompts && !before.KeepPrompts {
		out = append(out, LoosenKeepPrompts)
	}
	if next.RetentionDays > before.RetentionDays {
		out = append(out, LoosenRetention)
	}
	if raised(before.HourlyLimit, next.HourlyLimit) || raised(before.DailyLimit, next.DailyLimit) {
		out = append(out, LoosenLimits)
	}
	return out
}

// SettingsRepository reads and writes the settings.
type SettingsRepository interface {
	// GetAssistant returns the settings; no row or {} is the default.
	GetAssistant(ctx context.Context, tenantID shared.ID) (Settings, error)
	// SaveAssistant writes next, creating the settings row if needed, only while
	// the settings are still before; false: they changed meanwhile.
	SaveAssistant(ctx context.Context, tenantID shared.ID, before, next Settings) (bool, error)
}
