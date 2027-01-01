package tenant

import (
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// field is the stored switch of a key of this section.
func (s *SecondPersonSettings) field(key string) (**bool, bool) {
	switch key {
	case SecondPersonAssetOwner:
		return &s.AssetOwner, true
	case SecondPersonAIRequests:
		return &s.AIRequests, true
	case SecondPersonVerifyFix:
		return &s.VerifyFix, true
	case SecondPersonBulkLimit:
		return &s.BulkLimit, true
	case SecondPersonContentSource:
		return &s.ContentSource, true
	}
	return nil, false
}

// Saved is the stored choice of a switch of this section, nil when never
// chosen.
func (s SecondPersonSettings) Saved(key string) *bool {
	if f, ok := s.field(key); ok {
		return *f
	}
	return nil
}

// EffectiveAt reports whether the switch is on at now.
func (s SecondPersonSettings) EffectiveAt(key string, now time.Time) bool {
	v := s.Saved(key)
	if v == nil || !*v {
		return false
	}
	at, waiting := s.PendingOff[key]
	return !waiting || now.Before(at)
}

// PendingOffIn is when the switch stops being required, if a turn-off waits.
func (s SecondPersonSettings) PendingOffIn(key string, now time.Time) *time.Time {
	at, ok := s.PendingOff[key]
	if !ok || !now.Before(at) || !s.EffectiveAt(key, now) {
		return nil
	}
	return &at
}

// Set chooses a switch at now. On applies at once and cancels a waiting
// turn-off. Off waits SecondPersonOffDelay when the switch is on; saving it
// again keeps the time already running.
func (s *SecondPersonSettings) Set(key string, on bool, now time.Time) error {
	f, ok := s.field(key)
	if !ok {
		return fmt.Errorf("%w: unknown second person setting %q", shared.ErrValidation, key)
	}
	if !on && s.EffectiveAt(key, now) {
		if s.PendingOffIn(key, now) == nil {
			if s.PendingOff == nil {
				s.PendingOff = map[string]time.Time{}
			}
			s.PendingOff[key] = now.Add(SecondPersonOffDelay).UTC()
		}
		return nil
	}
	v := on
	*f = &v
	s.dropPending(key)
	return nil
}

func (s *SecondPersonSettings) dropPending(key string) {
	delete(s.PendingOff, key)
	if len(s.PendingOff) == 0 {
		s.PendingOff = nil
	}
}

// CancelPending keeps a switch on whose turn-off still waits.
func (s *SecondPersonSettings) CancelPending(key string, now time.Time) bool {
	if s.PendingOffIn(key, now) == nil {
		return false
	}
	s.dropPending(key)
	return true
}

// Settle writes down the turn-offs whose time has come and returns their
// keys, sorted.
func (s *SecondPersonSettings) Settle(now time.Time) []string {
	var done []string
	for key, at := range s.PendingOff {
		if now.Before(at) {
			continue
		}
		if f, ok := s.field(key); ok {
			off := false
			*f = &off
			done = append(done, key)
		}
	}
	for _, key := range done {
		s.dropPending(key)
	}
	slices.Sort(done)
	return done
}

// HighRiskSecondApproverAt reports whether a second person is required for
// high-risk automations and AI knowledge at now.
func (s SecuritySettings) HighRiskSecondApproverAt(now time.Time) bool {
	return s.HighRiskSecondApprover &&
		(s.HighRiskSecondApproverOffAt == nil || now.Before(*s.HighRiskSecondApproverOffAt))
}

// SetHighRiskSecondApprover chooses it at now, with the rule of the switches
// above: on at once, off after SecondPersonOffDelay.
func (s *SecuritySettings) SetHighRiskSecondApprover(on bool, now time.Time) {
	if !on && s.HighRiskSecondApproverAt(now) {
		if s.HighRiskSecondApproverOffAt == nil {
			at := now.Add(SecondPersonOffDelay).UTC()
			s.HighRiskSecondApproverOffAt = &at
		}
		return
	}
	s.HighRiskSecondApprover, s.HighRiskSecondApproverOffAt = on, nil
}
