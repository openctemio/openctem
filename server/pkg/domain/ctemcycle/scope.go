package ctemcycle

import (
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A cycle's scope is read from its charter, which is fixed once the cycle is
// activated: a charter naming business services limits the cycle to their
// assets, any other charter covers the whole organization. How many assets the
// snapshot holds never decides which of the two it is.
const (
	ScopeServices     = "services"
	ScopeOrganization = "organization"
)

// ServiceIDs splits the charter's in_scope_services into the entries that are
// service ids and the rest (charters written before the service picker hold
// names, which select nothing).
func ServiceIDs(charter map[string]any) (ids, other []string) {
	list, _ := charter["in_scope_services"].([]any)
	for _, v := range list {
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		// Canonical form only: uuid.Parse also takes "urn:uuid:..." which
		// Postgres rejects.
		if _, err := uuid.Parse(s); err != nil || len(s) != 36 {
			other = append(other, s)
			continue
		}
		ids = append(ids, s)
	}
	return ids, other
}

// ServiceScoped reports whether the charter limits the cycle to services.
func ServiceScoped(charter map[string]any) bool {
	ids, _ := ServiceIDs(charter)
	return len(ids) > 0
}

// ScopeKind names a charter's scope: ScopeServices or ScopeOrganization.
func ScopeKind(charter map[string]any) string {
	if ServiceScoped(charter) {
		return ScopeServices
	}
	return ScopeOrganization
}

// ErrNoAssets refuses an activation whose scope snapshot would be empty.
var (
	ErrNoAssets        = fmt.Errorf("%w: the cycle has no assets", shared.ErrValidation)
	ErrNoServiceAssets = fmt.Errorf("%w: the services in scope have no assets", ErrNoAssets)
)

// IsNoAssets reports whether an activation was refused for an empty scope.
func IsNoAssets(err error) bool { return errors.Is(err, ErrNoAssets) }

// MeasuredOnNoAssets: the cycle's snapshot is empty, so nothing was measured.
const MeasuredOnNoAssets = "no_assets"

// MetricServiceScoped (value 1) marks the metrics of a cycle limited to
// services. It is stored with them, so figures stored before open P0/P1 were
// counted on the cycle's own assets can be told from figures stored after.
const MetricServiceScoped = "service_scoped"

// Reasons of a criterion that no figure of the cycle can judge.
const (
	ReasonNoAssets         = "the cycle has no assets"
	ReasonOrganizationWide = "measured on the whole organization, not on the services in this cycle"
)

// Figures that exist only as organization totals.
var organizationOnly = []string{MetricRiskBefore, MetricRiskAfter, MetricRiskReductionPct, MetricScopeDriftSize}

// OrganizationWideKeys lists, for a cycle limited to services, the figures in
// metrics that count the whole organization. It is nil for a cycle covering the
// whole organization: those totals are its own.
func OrganizationWideKeys(serviceScoped bool, metrics map[string]float64) []string {
	if !serviceScoped {
		return nil
	}
	// Figures stored without the marker predate open P0/P1 on the cycle's
	// assets; stored without an asset count they predate any narrowing.
	marked := metrics[MetricServiceScoped] > 0
	measured := metrics[MetricScopeAssets] > 0
	var out []string
	for key := range metrics {
		switch {
		case key == MetricScopeAssets || key == MetricServiceScoped:
		case !measured,
			slices.Contains(organizationOnly, key),
			!marked && (key == MetricP0OpenAtClose || key == MetricP1OpenAtClose):
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// View returns the stored evaluation as it may be shown today: a cycle with no
// assets met nothing and missed nothing, and a cycle limited to services is not
// judged on an organization total. The stored evaluation is not changed.
func (e *CharterEvaluation) View(serviceScoped, noAssets bool) *CharterEvaluation {
	if e == nil {
		return nil
	}
	// An evaluation made since this rule already judged nothing on a total.
	if !noAssets && (!serviceScoped || e.ServiceScoped) {
		return e
	}
	out := *e
	out.Criteria = slices.Clone(e.Criteria)
	out.Met, out.Unmet, out.NotMeasurable, out.CompletionRate = 0, 0, 0, nil
	onOrganization := e.MeasuredOn != MeasuredOnCycleScope
	for i := range out.Criteria {
		c := &out.Criteria[i]
		switch {
		case noAssets:
			c.Outcome, c.Reason, c.Actual = CriterionNotMeasurable, ReasonNoAssets, nil
		case c.MetricKey != "" && (onOrganization || slices.Contains(organizationOnly, c.MetricKey) ||
			c.MetricKey == MetricP0OpenAtClose || c.MetricKey == MetricP1OpenAtClose):
			c.Outcome, c.Reason, c.Actual = CriterionNotMeasurable, ReasonOrganizationWide, nil
		}
		out.count(c.Outcome)
	}
	out.rate()
	if noAssets {
		out.MeasuredOn = MeasuredOnNoAssets
	}
	return &out
}

func (e *CharterEvaluation) count(o CriterionOutcome) {
	switch o {
	case CriterionMet:
		e.Met++
	case CriterionUnmet:
		e.Unmet++
	default:
		e.NotMeasurable++
	}
}

func (e *CharterEvaluation) rate() {
	if measurable := e.Met + e.Unmet; measurable > 0 {
		rate := round2(100 * float64(e.Met) / float64(measurable))
		e.CompletionRate = &rate
	}
}
