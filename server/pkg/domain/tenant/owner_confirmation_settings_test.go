package tenant

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestOwnerConfirmationSettings(t *testing.T) {
	var zero OwnerConfirmationSettings
	if !zero.Enabled() || zero.EffectiveIntervalDays() != 180 {
		t.Fatalf("zero value must be on with 180 days, got enabled=%v days=%d", zero.Enabled(), zero.EffectiveIntervalDays())
	}
	if err := zero.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []int{30, 90, 730} {
		if err := (OwnerConfirmationSettings{IntervalDays: d}).Validate(); err != nil {
			t.Errorf("%d days must be valid: %v", d, err)
		}
	}
	for _, d := range []int{-1, 1, 29, 731, 100000} {
		err := (OwnerConfirmationSettings{IntervalDays: d}).Validate()
		if !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%d days must be refused, got %v", d, err)
		}
	}
	if (OwnerConfirmationSettings{Disabled: true}).Enabled() {
		t.Error("Disabled must turn it off")
	}
}

func TestOwnerConfirmationSectionRegistered(t *testing.T) {
	if !IsSettingsSection(SectionOwnerConfirmation) {
		t.Fatal("owner_confirmation must be a typed settings section")
	}
	s, errs := SettingsFromMapChecked(map[string]any{SectionOwnerConfirmation: map[string]any{"disabled": true, "interval_days": 60}})
	if len(errs) != 0 || !s.OwnerConfirmation.Disabled || s.OwnerConfirmation.IntervalDays != 60 {
		t.Fatalf("decode: %+v %v", s.OwnerConfirmation, errs)
	}
}

func TestSettingsValidateRefusesBadOwnerConfirmation(t *testing.T) {
	s := DefaultSettings()
	s.OwnerConfirmation = OwnerConfirmationSettings{IntervalDays: 5}
	if err := s.Validate(); err == nil {
		t.Fatal("settings with interval 5 must be refused")
	}
}
