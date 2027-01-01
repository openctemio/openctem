package tenant

// The organization's finding approval settings
// (server/docs/architecture/finding-status-lifecycle.md, "Approvals").

import (
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SectionFindingApprovals is the settings section key.
const SectionFindingApprovals = "finding_approvals"

// maxContactEmailLen bounds the backup contact address.
const maxContactEmailLen = 254

// FindingApprovalSettings is how the organization governs finding
// false-positive and accepted-risk decisions.
type FindingApprovalSettings struct {
	// BackupContactEmail is told whenever the sole member of the
	// organization approves their own request (an advisor or auditor who is
	// not a member). Empty: nobody outside is told.
	BackupContactEmail string `json:"backup_contact_email,omitempty"`
	// FPApproval is who decides a false positive: all (a second person
	// always), high_and_above (a second person only for a material finding)
	// or off (one person). Empty: the organization never chose, and
	// FPApprovalDefault (off) applies.
	FPApproval string `json:"fp_approval,omitempty"`
	// PendingFPApproval is a lower level chosen less than
	// FPApprovalLoweringDelay ago; it takes effect at
	// PendingFPApprovalAt. Raising the level is immediate and clears it.
	PendingFPApproval   string     `json:"pending_fp_approval,omitempty"`
	PendingFPApprovalAt *time.Time `json:"pending_fp_approval_at,omitempty"`
	// AcceptApproval is who decides an accepted risk, with the same levels
	// and the same material classifier as FPApproval: all (a second person
	// always), high_and_above or off. Empty: never chosen, FPApprovalDefault
	// (off) applies. Suppression rules,
	// group decisions and requests made by automation never follow it.
	AcceptApproval string `json:"accept_approval,omitempty"`
	// PendingAcceptApproval is a lower level chosen less than
	// FPApprovalLoweringDelay ago; it takes effect at
	// PendingAcceptApprovalAt. Raising the level is immediate and clears it.
	PendingAcceptApproval   string     `json:"pending_accept_approval,omitempty"`
	PendingAcceptApprovalAt *time.Time `json:"pending_accept_approval_at,omitempty"`
	// SecondLookPercent is the share (0-10) of single-person false
	// positives flagged for a second person to look at.
	SecondLookPercent int `json:"second_look_percent,omitempty"`
	// PendingSecondLookPercent is a lower share chosen less than
	// FPApprovalLoweringDelay ago; it takes effect at PendingSecondLookAt.
	// Raising the share is immediate and clears it.
	PendingSecondLookPercent *int       `json:"pending_second_look_percent,omitempty"`
	PendingSecondLookAt      *time.Time `json:"pending_second_look_at,omitempty"`
	// Policy is the organization's approval policy (RFC-111): tiers by
	// risk, the security pool, exclusions, caps and what a material change
	// does. It only adds constraints above the platform floors.
	Policy approvalpolicy.Policy `json:"policy,omitzero"`
	// PendingPolicy is a policy that relaxes something, chosen less than
	// approvalpolicy.RelaxationDelay ago; it takes effect at
	// PendingPolicyAt. Until then Policy (the stricter of the old and the
	// new, field by field) applies.
	PendingPolicy   *approvalpolicy.Policy `json:"pending_policy,omitempty"`
	PendingPolicyAt *time.Time             `json:"pending_policy_at,omitempty"`
}

// EffectivePolicy is the approval policy in force at now: a pending policy
// once its time has come, else the stored one.
func (s FindingApprovalSettings) EffectivePolicy(now time.Time) approvalpolicy.Policy {
	if s.PendingPolicy != nil && s.PendingPolicyAt != nil && !now.Before(*s.PendingPolicyAt) {
		return *s.PendingPolicy
	}
	return s.Policy
}

// SetPolicy chooses a new approval policy at now. A policy that only
// tightens applies at once and cancels a pending relaxation. A policy that
// relaxes anything waits approvalpolicy.RelaxationDelay (a stolen
// administrator session cannot lower the bar and use it in the same
// sitting); until then the stricter of the current and the new policy
// applies, so the tightening part of a mixed change takes effect at once.
// It answers whether the change waits.
func (s *FindingApprovalSettings) SetPolicy(p approvalpolicy.Policy, now time.Time) (bool, error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	next := p.Normalized()
	current := s.EffectivePolicy(now).Normalized()
	if !approvalpolicy.Relaxes(current, next) {
		s.Policy, s.PendingPolicy, s.PendingPolicyAt = next, nil, nil
		return false, nil
	}
	at := now.Add(approvalpolicy.RelaxationDelay).UTC()
	s.Policy, s.PendingPolicy, s.PendingPolicyAt = approvalpolicy.Stricter(current, next), &next, &at
	return true, nil
}

// EffectiveSecondLookPercent is the share in force at now: a pending lower
// share once its time has come, else the stored share.
func (s FindingApprovalSettings) EffectiveSecondLookPercent(now time.Time) int {
	if s.PendingSecondLookPercent != nil && s.PendingSecondLookAt != nil && !now.Before(*s.PendingSecondLookAt) {
		return *s.PendingSecondLookPercent
	}
	return s.SecondLookPercent
}

// SetSecondLookPercent chooses a new share at now: a higher or equal share
// applies at once and cancels a pending lowering; a lower one waits
// FPApprovalLoweringDelay, like a lower false-positive level (fewer second
// looks is a relaxation).
func (s *FindingApprovalSettings) SetSecondLookPercent(p int, now time.Time) error {
	if p < 0 || p > MaxSecondLookPercent {
		return fmt.Errorf("%w: second_look_percent must be 0 to %d", shared.ErrValidation, MaxSecondLookPercent)
	}
	current := s.EffectiveSecondLookPercent(now)
	if p >= current {
		s.SecondLookPercent, s.PendingSecondLookPercent, s.PendingSecondLookAt = p, nil, nil
		return nil
	}
	at := now.Add(FPApprovalLoweringDelay).UTC()
	s.SecondLookPercent, s.PendingSecondLookPercent, s.PendingSecondLookAt = current, &p, &at
	return nil
}

// EffectiveFPApproval is the level in force at now: a pending lower level
// once its time has come, else the stored level (FPApprovalDefault when
// the organization never chose one).
func (s FindingApprovalSettings) EffectiveFPApproval(now time.Time) string {
	return effectiveLevel(s.FPApproval, s.PendingFPApproval, s.PendingFPApprovalAt, now)
}

// SetFPApproval chooses a new level at now. A level at or above the one in
// force applies at once and cancels a pending lowering; a lower level waits
// FPApprovalLoweringDelay (so a stolen administrator session
// cannot lower the bar and use it in the same sitting, and the other
// approvers are told first).
func (s *FindingApprovalSettings) SetFPApproval(level string, now time.Time) error {
	level, err := ParseFPApprovalLevel(level)
	if err != nil {
		return err
	}
	stored, pending, at := setLevel(s.EffectiveFPApproval(now), level, now)
	at = keepRunning(s.PendingFPApproval, s.PendingFPApprovalAt, pending, at, now)
	s.FPApproval, s.PendingFPApproval, s.PendingFPApprovalAt = stored, pending, at
	return nil
}

// EffectiveAcceptApproval is the risk acceptance level in force at now: a
// pending lower level once its time has come, else the stored level
// (FPApprovalDefault when the organization never chose one).
func (s FindingApprovalSettings) EffectiveAcceptApproval(now time.Time) string {
	return effectiveLevel(s.AcceptApproval, s.PendingAcceptApproval, s.PendingAcceptApprovalAt, now)
}

// SetAcceptApproval chooses a new risk acceptance level at now, with the
// rule of SetFPApproval: raising is immediate and cancels a pending
// lowering; lowering waits FPApprovalLoweringDelay.
func (s *FindingApprovalSettings) SetAcceptApproval(level string, now time.Time) error {
	level, err := parseApprovalLevel("accept_approval", level)
	if err != nil {
		return err
	}
	stored, pending, at := setLevel(s.EffectiveAcceptApproval(now), level, now)
	at = keepRunning(s.PendingAcceptApproval, s.PendingAcceptApprovalAt, pending, at, now)
	s.AcceptApproval, s.PendingAcceptApproval, s.PendingAcceptApprovalAt = stored, pending, at
	return nil
}

// PendingAcceptApprovalIn answers the waiting lower risk acceptance level
// and its time, when one waits at now.
func (s FindingApprovalSettings) PendingAcceptApprovalIn(now time.Time) (string, *time.Time) {
	if s.PendingAcceptApproval != "" && s.PendingAcceptApprovalAt != nil && now.Before(*s.PendingAcceptApprovalAt) {
		return s.PendingAcceptApproval, s.PendingAcceptApprovalAt
	}
	return "", nil
}

// effectiveLevel is a level in force at now: the pending one once its time
// has come, else the stored one (FPApprovalDefault when never chosen). A
// saved level, "all" included, is kept exactly as saved.
func effectiveLevel(stored, pending string, pendingAt *time.Time, now time.Time) string {
	if pending != "" && pendingAt != nil && !now.Before(*pendingAt) {
		return pending
	}
	if stored == "" {
		return FPApprovalDefault
	}
	return stored
}

// FPApprovalChosen reports whether the organization saved a false-positive
// level (false: the default applies).
func (s FindingApprovalSettings) FPApprovalChosen() bool {
	return s.FPApproval != "" || s.PendingFPApproval != ""
}

// AcceptApprovalChosen reports whether the organization saved a risk
// acceptance level (false: the default applies).
func (s FindingApprovalSettings) AcceptApprovalChosen() bool {
	return s.AcceptApproval != "" || s.PendingAcceptApproval != ""
}

// setLevel answers the stored level, the pending level and its time after
// choosing next while current is in force: at or above current applies at
// once; below waits FPApprovalLoweringDelay with current kept meanwhile.
func setLevel(current, next string, now time.Time) (stored, pending string, pendingAt *time.Time) {
	if FPApprovalLevelRank(next) >= FPApprovalLevelRank(current) {
		return next, "", nil
	}
	at := now.Add(FPApprovalLoweringDelay).UTC()
	return current, next, &at
}

// keepRunning is the time of a lowering: the one already running when the
// same lower level still waits, so saving it again neither extends nor
// shortens it.
func keepRunning(oldLevel string, oldAt *time.Time, level string, at *time.Time, now time.Time) *time.Time {
	if level != "" && level == oldLevel && oldAt != nil && now.Before(*oldAt) {
		return oldAt
	}
	return at
}

// CancelPending drops every waiting lowering (false-positive and risk
// acceptance levels, second look share, relaxing policy) so the values in force at now stay. A change
// whose time has already come is in force and stays.
func (s *FindingApprovalSettings) CancelPending(now time.Time) {
	// A level never chosen stays unset (it keeps following the default);
	// only a level with a waiting lowering is written down.
	if s.PendingFPApproval != "" {
		s.FPApproval = s.EffectiveFPApproval(now)
	}
	if s.PendingAcceptApproval != "" {
		s.AcceptApproval = s.EffectiveAcceptApproval(now)
	}
	s.SecondLookPercent = s.EffectiveSecondLookPercent(now)
	s.Policy = s.EffectivePolicy(now)
	s.PendingFPApproval, s.PendingFPApprovalAt = "", nil
	s.PendingAcceptApproval, s.PendingAcceptApprovalAt = "", nil
	s.PendingSecondLookPercent, s.PendingSecondLookAt = nil, nil
	s.PendingPolicy, s.PendingPolicyAt = nil, nil
}

// Normalized validates s and returns the cleaned copy.
func (s FindingApprovalSettings) Normalized() (FindingApprovalSettings, error) {
	s.BackupContactEmail = strings.ToLower(strings.TrimSpace(s.BackupContactEmail))
	if s.FPApproval != "" {
		if _, err := ParseFPApprovalLevel(s.FPApproval); err != nil {
			return s, err
		}
	}
	if s.PendingFPApproval != "" {
		if _, err := ParseFPApprovalLevel(s.PendingFPApproval); err != nil {
			return s, err
		}
	}
	for _, v := range []string{s.AcceptApproval, s.PendingAcceptApproval} {
		if v == "" {
			continue
		}
		if _, err := parseApprovalLevel("accept_approval", v); err != nil {
			return s, err
		}
	}
	if err := s.Policy.Validate(); err != nil {
		return s, err
	}
	if s.PendingPolicy != nil {
		if err := s.PendingPolicy.Validate(); err != nil {
			return s, err
		}
	}
	if s.SecondLookPercent < 0 || s.SecondLookPercent > MaxSecondLookPercent {
		return s, fmt.Errorf("%w: second_look_percent must be 0 to %d", shared.ErrValidation, MaxSecondLookPercent)
	}
	if s.BackupContactEmail != "" {
		addr, err := mail.ParseAddress(s.BackupContactEmail)
		if err != nil || addr.Address != s.BackupContactEmail || len(s.BackupContactEmail) > maxContactEmailLen {
			return s, fmt.Errorf("%w: backup_contact_email must be one email address", shared.ErrValidation)
		}
	}
	return s, nil
}

// UpdateFindingApprovalSettings replaces the section after validating it.
func (t *Tenant) UpdateFindingApprovalSettings(s FindingApprovalSettings) error {
	n, err := s.Normalized()
	if err != nil {
		return err
	}
	settings := t.TypedSettings()
	settings.FindingApprovals = n
	return t.UpdateSettings(settings)
}

// Approval levels (false positive and risk acceptance), strictest first.
const (
	// FPApprovalAll: every false positive needs a second person.
	FPApprovalAll = "all"
	// FPApprovalHighAndAbove: only a material finding needs a second person
	// (FPFacts.Material); others one person may decide.
	FPApprovalHighAndAbove = "high_and_above"
	// FPApprovalOff: one person may decide any false positive.
	FPApprovalOff = "off"
)

// FPApprovalDefault is the level of an organization that never chose one,
// for false positives and accepted risks alike: one person holding the
// approve permission decides (a rule that blocks work is off until the
// organization turns it on). The floors stay whatever the
// level: a person who owns the asset, lacks the approve permission, or a
// request made by automation or AI still needs a second person, and every
// decision made alone is audited.
const FPApprovalDefault = FPApprovalOff

// FPApprovalLevelRank orders the levels: a higher rank asks for more
// approvals. An unknown level ranks as the strictest.
func FPApprovalLevelRank(level string) int {
	switch level {
	case FPApprovalOff:
		return 0
	case FPApprovalHighAndAbove:
		return 1
	}
	return 2
}

// ParseFPApprovalLevel validates a level ("" is FPApprovalDefault).
func ParseFPApprovalLevel(s string) (string, error) {
	return parseApprovalLevel("fp_approval", s)
}

// parseApprovalLevel validates the level of field ("" is FPApprovalDefault).
func parseApprovalLevel(field, s string) (string, error) {
	switch strings.TrimSpace(s) {
	case "":
		return FPApprovalDefault, nil
	case FPApprovalAll:
		return FPApprovalAll, nil
	case FPApprovalHighAndAbove:
		return FPApprovalHighAndAbove, nil
	case FPApprovalOff:
		return FPApprovalOff, nil
	}
	return "", fmt.Errorf("%w: %s must be all, high_and_above or off", shared.ErrValidation, field)
}

// FPApprovalLoweringDelay is how long a lower approval level (false
// positive or risk acceptance) waits before it takes effect (raising takes
// effect at once).
const FPApprovalLoweringDelay = 24 * time.Hour

// MaxSecondLookPercent bounds the share of single-person false positives
// sent to a second person for a look.
const MaxSecondLookPercent = 10

// ApprovalLoweringScheduled reports a change that schedules a lowering: a
// lower false-positive or risk acceptance level, a lower second-look share
// or a relaxing policy newly waiting (or rescheduled) in after.
func ApprovalLoweringScheduled(before, after FindingApprovalSettings) bool {
	newly := func(b, a *time.Time) bool { return a != nil && (b == nil || !a.Equal(*b)) }
	return newly(before.PendingFPApprovalAt, after.PendingFPApprovalAt) ||
		newly(before.PendingAcceptApprovalAt, after.PendingAcceptApprovalAt) ||
		newly(before.PendingSecondLookAt, after.PendingSecondLookAt) ||
		newly(before.PendingPolicyAt, after.PendingPolicyAt)
}
