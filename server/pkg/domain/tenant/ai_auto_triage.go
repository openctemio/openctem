package tenant

// The organization's automatic AI triage policy (docs/architecture/ai-triage.md,
// "Automatic triage"): whether new findings are sent to the AI provider
// without a person asking, for which severities, and after what delay.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxAutoTriageDelaySeconds bounds the wait before a new finding is
// triaged automatically (one hour).
const MaxAutoTriageDelaySeconds = 3600

// autoTriageSeverityOrder is the order severities are stored and shown in.
var autoTriageSeverityOrder = []string{"critical", "high", "medium", "low", "info"}

// AutoTriagePolicy is the automatic triage part of AISettings.
type AutoTriagePolicy struct {
	Enabled      bool
	Severities   []string
	DelaySeconds int
	// By is the person automatic triage counts by (a user id): the last who saved
	// it and could use AI. Empty: saved before that was kept.
	By string
}

// AutoTriageResponsible is the person automatic triage counts by: AutoTriageBy,
// else who turned AI on. Zero: nobody, so nothing is sent.
func (s AISettings) AutoTriageResponsible() shared.ID {
	by := s.AutoTriageBy
	if by == "" {
		by = s.EnabledBy
	}
	id, err := shared.IDFromString(by)
	if err != nil {
		return shared.ID{}
	}
	return id
}

// AutoTriagePolicy returns the policy part of the settings.
func (s AISettings) AutoTriagePolicy() AutoTriagePolicy {
	return AutoTriagePolicy{
		Enabled:      s.AutoTriageEnabled,
		Severities:   slices.Clone(s.AutoTriageSeverities),
		DelaySeconds: s.AutoTriageDelaySeconds,
		By:           s.AutoTriageBy,
	}
}

// Normalized validates the policy and returns it with the severities lower
// case, deduplicated and in severity order.
func (p AutoTriagePolicy) Normalized() (AutoTriagePolicy, error) {
	seen := make(map[string]bool, len(p.Severities))
	for _, sev := range p.Severities {
		sev = strings.ToLower(strings.TrimSpace(sev))
		if !slices.Contains(autoTriageSeverityOrder, sev) {
			return AutoTriagePolicy{}, fmt.Errorf("%w: invalid severity %q", shared.ErrValidation, sev)
		}
		seen[sev] = true
	}
	out := AutoTriagePolicy{Enabled: p.Enabled, Severities: []string{}, DelaySeconds: p.DelaySeconds, By: p.By}
	for _, sev := range autoTriageSeverityOrder {
		if seen[sev] {
			out.Severities = append(out.Severities, sev)
		}
	}
	if p.DelaySeconds < 0 || p.DelaySeconds > MaxAutoTriageDelaySeconds {
		return AutoTriagePolicy{}, fmt.Errorf("%w: delay_seconds must be 0 to %d", shared.ErrValidation, MaxAutoTriageDelaySeconds)
	}
	if p.Enabled && len(out.Severities) == 0 {
		return AutoTriagePolicy{}, fmt.Errorf("%w: choose at least one severity to triage automatically", shared.ErrValidation)
	}
	return out, nil
}

// AutoTriageLoosened reports a change that sends more finding content to the
// AI provider without a person asking: turning automatic triage on, or
// adding a severity while it is on. Turning it off, removing severities and
// any change of the delay are not loosening.
func AutoTriageLoosened(before, after AutoTriagePolicy) bool {
	if !after.Enabled {
		return false
	}
	if !before.Enabled {
		return true
	}
	for _, sev := range after.Severities {
		if !slices.ContainsFunc(before.Severities, func(b string) bool { return strings.EqualFold(b, sev) }) {
			return true
		}
	}
	return false
}

// AutoTriagePolicyRepository writes the organization's automatic triage
// policy (the policy column of tenant_ai_settings); every key is written, so
// the platform defaults no longer apply once an administrator saved it.
type AutoTriagePolicyRepository interface {
	// SaveAutoTriagePolicy writes p only while the stored form is still stored
	// (AISettings.StoredPolicy); false: it changed meanwhile.
	SaveAutoTriagePolicy(ctx context.Context, tenantID shared.ID, stored string, p AutoTriagePolicy) (bool, error)
}
