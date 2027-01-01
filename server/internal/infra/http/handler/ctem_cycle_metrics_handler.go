package handler

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ctemcycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// metricKeyOrder is the stable order metrics are emitted in the trend
// series so the UI renders a consistent set of lines.
var metricKeyOrder = []string{
	ctemcycle.MetricMTTRHours,
	ctemcycle.MetricFindingsOpened,
	ctemcycle.MetricFindingsResolved,
	ctemcycle.MetricPClassChurn,
	ctemcycle.MetricValidationCoverage,
	ctemcycle.MetricScopeDriftSize,
}

// GetMetrics returns the persisted metrics for one cycle. When a closed
// cycle has none yet (e.g. it was closed before this feature shipped),
// they are computed and persisted lazily so historical cycles are never
// empty.
func (h *CTEMCycleHandler) GetMetrics(w http.ResponseWriter, r *http.Request) {
	if h.metrics == nil {
		apierror.InternalServerError("metrics not available").WriteJSON(w)
		return
	}
	tid, cid, ok := h.tenantAndCycle(w, r, cycleNotFound)
	if !ok {
		return
	}
	if !h.allowOrgMetrics(w, r, tid) {
		return
	}
	tenantID, id := tid.String(), cid.String()

	// Confirm the cycle belongs to the tenant and learn its status, and
	// whether it has success criteria that were never evaluated (a cycle
	// closed before charter evaluation existed).
	status, needsEvaluation, err := h.repo.MetricsState(r.Context(), tid, cid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}

	rec, err := h.repo.Get(r.Context(), tid, cid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, cycleResource)
		return
	}
	noAssets := cycleHasNoAssets(rec)

	stored, err := h.metrics.Get(r.Context(), tid, cid)
	if err != nil {
		h.logger.Error("ctem cycle metrics: get", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	// Lazy compute-on-read for closed cycles with no metrics yet.
	computed := false
	// A cycle with no assets keeps the figures already stored (they are not
	// shown), so it is only computed when there are none.
	if status == "closed" && (len(stored) == 0 || (needsEvaluation && !noAssets)) {
		h.persistMetrics(r.Context(), tenantID, id)
		stored, err = h.metrics.Get(r.Context(), tid, cid)
		if err != nil {
			h.logger.Error("ctem cycle metrics: get after lazy compute", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		computed = len(stored) > 0
	}

	values := make(map[string]float64, len(stored))
	for _, m := range stored {
		if _, seen := values[m.MetricType]; !seen {
			values[m.MetricType] = m.Value
		}
	}
	orgWide := shownCycleMetrics(ctemcycle.ServiceScoped(rec.Charter), values)
	shown := make([]ctemcycle.StoredMetric, 0, len(stored))
	for _, m := range stored {
		if _, ok := values[m.MetricType]; ok {
			shown = append(shown, m)
		}
	}
	if noAssets {
		// Whatever was stored counted the organization: none of it is the
		// cycle's.
		values, shown, orgWide = map[string]float64{ctemcycle.MetricScopeAssets: 0}, []ctemcycle.StoredMetric{}, []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cycle_id":          id,
		"status":            status,
		"computed_lazily":   computed,
		"metrics":           shown,
		"values":            values,
		"scope_kind":        ctemcycle.ScopeKind(rec.Charter),
		"no_assets":         noAssets,
		"organization_wide": orgWide,
	})
}

// shownCycleMetrics turns a cycle's stored values into the ones to show, and
// returns the figures among them that count the whole organization.
func shownCycleMetrics(serviceScoped bool, values map[string]float64) []string {
	orgWide := ctemcycle.OrganizationWideKeys(serviceScoped, values)
	if serviceScoped && values[ctemcycle.MetricServiceScoped] == 0 {
		// A rate stored without the marker may have judged organization totals.
		delete(values, ctemcycle.MetricCharterCompletionRate)
		orgWide = slices.DeleteFunc(orgWide, func(k string) bool { return k == ctemcycle.MetricCharterCompletionRate })
	}
	delete(values, ctemcycle.MetricServiceScoped)
	if orgWide == nil {
		return []string{}
	}
	return orgWide
}

// trendSeriesPoint is one (cycle, value) sample in a metric's series.
type trendSeriesPoint struct {
	CycleID  string `json:"cycle_id"`
	Name     string `json:"name"`
	ClosedAt string `json:"closed_at"`
	// Value is null when the cycle has no sample for the metric (MTTR or
	// validation coverage of a cycle that remediated nothing).
	Value *float64 `json:"value"`
	// OrganizationWide: the cycle is limited to services but this value counts
	// the whole organization.
	OrganizationWide bool `json:"organization_wide,omitempty"`
}

// MetricsTrend returns, across the tenant's closed cycles, each metric's
// series over time plus a transparent maturity breakdown. The maturity
// score is never a single opaque number — every weighted component is
// returned with its raw value, sub-score, weight and contribution (see
// ctemcycle.ComputeMaturity).
func (h *CTEMCycleHandler) MetricsTrend(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	if h.metrics == nil {
		apierror.InternalServerError("metrics not available").WriteJSON(w)
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	if !h.allowOrgMetrics(w, r, tid) {
		return
	}

	cycles, err := h.metrics.ListClosedForTenant(r.Context(), tid)
	if err != nil {
		h.logger.Error("ctem cycle metrics: trend list", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	// Per-metric series over time (cycles are already ordered ascending).
	series := make(map[string][]trendSeriesPoint, len(metricKeyOrder))
	for _, key := range metricKeyOrder {
		series[key] = make([]trendSeriesPoint, 0, len(cycles))
	}
	summaries := make([]map[string]any, 0, len(cycles))
	for _, c := range cycles {
		orgWide := shownCycleMetrics(c.ServiceScoped, c.Metrics)
		closedAt := c.ClosedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
		for _, key := range metricKeyOrder {
			series[key] = append(series[key], trendSeriesPoint{
				CycleID:          c.CycleID.String(),
				Name:             c.Name,
				ClosedAt:         closedAt,
				Value:            metricValue(c, key),
				OrganizationWide: slices.Contains(orgWide, key),
			})
		}
		summaries = append(summaries, map[string]any{
			"cycle_id":          c.CycleID.String(),
			"name":              c.Name,
			"closed_at":         closedAt,
			"metrics":           c.Metrics,
			"organization_wide": orgWide,
		})
	}

	maturity := ctemcycle.ComputeMaturity(cycles)

	writeJSON(w, http.StatusOK, map[string]any{
		"cycles_analyzed": len(cycles),
		"cycles":          summaries,
		"series":          series,
		"maturity":        maturity,
	})
}

// persistMetrics computes and persists a cycle's metrics best-effort, then
// evaluates the charter's success criteria against them. The evaluation's
// completion rate is stored as the charter_completion_rate metric and the
// per-criterion verdicts on ctem_cycles.charter_evaluation.
//
// Returns the evaluation, or nil when there was nothing to evaluate (no
// criteria) or a step failed. Errors are logged, never surfaced — callers
// must not depend on it succeeding (Close must still close; GetMetrics
// still returns what is stored).
func (h *CTEMCycleHandler) persistMetrics(ctx context.Context, tenantID, cycleID string) *ctemcycle.CharterEvaluation {
	if h.metrics == nil {
		return nil
	}
	tid, cid, ok := h.parseIDs(tenantID, cycleID)
	if !ok {
		h.logger.Warn("ctem cycle metrics: bad ids; skipping compute",
			"tenant_id", sanitizeLogField(tenantID), "cycle_id", sanitizeLogField(cycleID))
		return nil
	}
	set, err := h.metrics.Compute(ctx, tid, cid)
	if err != nil {
		h.logger.Warn("ctem cycle metrics: compute failed", "cycle_id", sanitizeLogField(cycleID), "error", err)
		return nil
	}

	criteria, err := h.metrics.GetSuccessCriteria(ctx, tid, cid)
	if err != nil {
		// Still persist the metrics; only the evaluation is skipped.
		h.logger.Warn("ctem cycle metrics: load success criteria failed", "cycle_id", sanitizeLogField(cycleID), "error", err)
		criteria = nil
	}
	var ev *ctemcycle.CharterEvaluation
	if len(criteria) > 0 {
		// Stored even when every row was blank, so the lazy path in
		// GetMetrics does not re-evaluate the same empty charter forever.
		e := ctemcycle.EvaluateCharter(criteria, set, time.Now())
		ev = &e
		if e.CompletionRate != nil {
			set[ctemcycle.MetricCharterCompletionRate] = *e.CompletionRate
		}
	}

	if err := h.metrics.UpsertBatch(ctx, tid, cid, set); err != nil {
		h.logger.Warn("ctem cycle metrics: persist failed", "cycle_id", sanitizeLogField(cycleID), "error", err)
	}
	if ev == nil {
		return nil
	}
	if err := h.metrics.SaveCharterEvaluation(ctx, tid, cid, *ev); err != nil {
		h.logger.Warn("ctem cycle metrics: persist charter evaluation failed", "cycle_id", sanitizeLogField(cycleID), "error", err)
		return nil
	}
	return ev
}

func (h *CTEMCycleHandler) parseIDs(tenantID, cycleID string) (shared.ID, shared.ID, bool) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return shared.ID{}, shared.ID{}, false
	}
	cid, err := shared.IDFromString(cycleID)
	if err != nil {
		return shared.ID{}, shared.ID{}, false
	}
	return tid, cid, true
}

// allowOrgMetrics: the cycle metrics are computed over the whole
// organization, so a restricted member needs dashboards:org:view (or full
// data access) to see them; they cannot be narrowed to their scope. It writes
// the refusal and reports false when the caller may not read them.
func (h *CTEMCycleHandler) allowOrgMetrics(w http.ResponseWriter, r *http.Request, tenantID shared.ID) bool {
	ok, err := h.orgMetricsVisible(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("ctem cycle metrics: resolve data scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return false
	}
	if !ok {
		apierror.Forbidden("cycle metrics cover the whole organization: they need the dashboards:org:view permission or full data access").
			WithDetails(middleware.PermissionDeniedDetails{AnyOf: orgFiguresPermissions()}).
			WriteJSON(w)
		return false
	}
	return true
}

// orgMetricsVisible is the rule behind allowOrgMetrics: an unrestricted
// viewer, or one holding dashboards:org:view, may read figures computed over
// the whole organization. An unwired enforcer is an error (fail closed).
func (h *CTEMCycleHandler) orgMetricsVisible(ctx context.Context, tenantID shared.ID) (bool, error) {
	scope, _, err := h.dataScope.ViewerScope(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return !scope.Restricted(), nil
}

// withVisibleEvaluation leaves out of a cycle the charter evaluation (the
// verdicts are computed from organization-wide metrics) for a viewer who may
// not read organization metrics; the rest of the cycle stays readable. Any
// error leaves it out.
func (h *CTEMCycleHandler) withVisibleEvaluation(ctx context.Context, tenantID string, c CTEMCycleResponse) CTEMCycleResponse {
	if c.CharterEvaluation == nil {
		return c
	}
	tid, err := shared.IDFromString(tenantID)
	if err == nil {
		var ok bool
		if ok, err = h.orgMetricsVisible(ctx, tid); ok && err == nil {
			return c
		}
	}
	if err != nil {
		h.logger.Error("ctem cycle: resolve data scope for the charter evaluation", "error", err)
	}
	c.CharterEvaluation = nil
	return c
}

// metricValue is the cycle's value for key, or nil when it has none.
func metricValue(c ctemcycle.CycleMetrics, key string) *float64 {
	if v, ok := c.Lookup(key); ok {
		return &v
	}
	return nil
}
