package handler

// Triage fields on asset list rows (research/124, RFC-054 §15): the asset's
// attribution and what an active scan would do with it now, from the same
// checks the dispatcher runs (the active-scan gate, then the scope
// exclusions), so a row's "not in scope: passive only" badge never
// disagrees with a scan, and whether a scope entry covers the asset
// (scope_status), from the same scope authority the gate matches against.
// "Scan allowed" and "covered" are separate answers: with the organization's
// unclassified-scans setting on, a scan reaches an asset no entry covers
// (low-impact checks), so the row must not read "in scope" from scan_allowed
// alone. Asked for with
// ?with_triage=true; read for the page only (at most the page size), in the
// caller's tenant. A failed read leaves the fields out (the list is still
// served) and is logged: the UI then shows the state as unknown, never as
// scannable.

import (
	"context"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/easm"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssetTriage is what triage needs per row.
type AssetTriage struct {
	// AttributionState: confirmed (also for an asset with no record),
	// discovered, needs_review, candidate, dependency, monitor_only or
	// rejected.
	AttributionState string `json:"attribution_state"`
	// Confidence is the attribution confidence, 0-100 (100 without a record).
	Confidence   int  `json:"confidence"`
	HumanDecided bool `json:"human_decided"`
	// ScanAllowed: an active scan may reach the asset now.
	ScanAllowed bool `json:"scan_allowed"`
	// ScanBlockedBy is the gate's answer when it may not (discovered,
	// unattributed, out_of_scope, rejected, ...), ScanRefusalCode its
	// refusal code.
	ScanBlockedBy   string `json:"scan_blocked_by,omitempty"`
	ScanRefusalCode string `json:"scan_refusal_code,omitempty"`
	// ScopeStatus is the asset list's scope status vocabulary (the
	// ?scope_status= filter values): in_scope (a scope entry covers it),
	// not_covered (no scope entry covers it), excluded (an active scope
	// exclusion matches it) or internal (a private or internal name, or a
	// type the internet scope does not judge: scan zones decide).
	ScopeStatus string `json:"scope_status"`
}

// AssetTriageScope answers, for a page of the tenant's assets, whether a
// scope entry covers each (*easm.ActiveGate: the scope authority the
// dispatch gate matches against).
type AssetTriageScope interface {
	ScopeStatuses(ctx context.Context, tenantID shared.ID, assets []*asset.Asset) (map[string]string, error)
}

// AssetTriageGate is the active-scan gate (*easm.ActiveGate).
type AssetTriageGate interface {
	ActiveCheckBlocked(ctx context.Context, tenantID shared.ID, assetIDs []string) (map[string]attribution.State, error)
}

// AssetTriageRecords reads attribution records (*postgres.AttributionRepository).
type AssetTriageRecords interface {
	Records(ctx context.Context, tenantID shared.ID, assetIDs []string) (map[string]attribution.Record, error)
}

// AssetTriageExclusions reports which assets an active scope exclusion
// matches, failing closed (*scope.Service).
type AssetTriageExclusions interface {
	ExcludedTargets(ctx context.Context, tenantID string, candidates []scopeapp.ExclusionCandidate) (map[shared.ID]bool, error)
}

// SetTriage wires the triage fields. Without it ?with_triage is ignored.
func (h *AssetHandler) SetTriage(g AssetTriageGate, r AssetTriageRecords, x AssetTriageExclusions, sc AssetTriageScope) {
	h.triageGate, h.triageRecords, h.triageExclusions, h.triageScope = g, r, x, sc
}

// triageScopeStatus maps the gate's scope status to the asset list's
// vocabulary (assetlist.ScopeStatus*). An unknown answer is not_covered:
// never shown as covered without the scope authority saying so.
func triageScopeStatus(gate string) string {
	switch gate {
	case easm.ScopeStatusInScope:
		return assetlist.ScopeStatusInScope
	case easm.ScopeStatusInternal, easm.ScopeStatusNotApplicable:
		return assetlist.ScopeStatusInternal
	}
	return assetlist.ScopeStatusNotCovered
}

func (h *AssetHandler) addTriage(r *http.Request, tenantID string, out []*AssetResponse, assets []*asset.Asset) {
	if h.triageGate == nil || h.triageRecords == nil || h.triageExclusions == nil || h.triageScope == nil || len(out) == 0 ||
		r.URL.Query().Get("with_triage") != "true" {
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return
	}
	ids := make([]string, 0, len(out))
	for _, a := range out {
		ids = append(ids, a.ID)
	}
	ctx := r.Context()
	recs, err := h.triageRecords.Records(ctx, tid, ids)
	if err != nil {
		h.logger.Warn("asset triage: attribution not read", "error", logger.SanitizeError(err))
		return
	}
	blocked, err := h.triageGate.ActiveCheckBlocked(ctx, tid, ids)
	if err != nil {
		h.logger.Warn("asset triage: active-scan gate not read", "error", logger.SanitizeError(err))
		return
	}
	cands := make([]scopeapp.ExclusionCandidate, 0, len(assets))
	for _, a := range assets {
		cands = append(cands, scopeapp.ExclusionCandidate{ID: a.ID(),
			Values: scopeapp.AssetExclusionValues(a.Type().String(), a.Name(), a.Properties())})
	}
	excluded, err := h.triageExclusions.ExcludedTargets(ctx, tenantID, cands)
	if err != nil {
		h.logger.Warn("asset triage: exclusions not read", "error", logger.SanitizeError(err))
		return
	}
	scopes, err := h.triageScope.ScopeStatuses(ctx, tid, assets)
	if err != nil {
		h.logger.Warn("asset triage: scope coverage not read", "error", logger.SanitizeError(err))
		return
	}
	for _, a := range out {
		t := &AssetTriage{AttributionState: string(attribution.StateConfirmed), Confidence: 100, ScanAllowed: true,
			ScopeStatus: triageScopeStatus(scopes[a.ID])}
		if rec, ok := recs[a.ID]; ok {
			t.AttributionState, t.Confidence, t.HumanDecided = string(rec.State), rec.Confidence, rec.HumanDecided
		}
		if st, no := blocked[a.ID]; no {
			t.ScanAllowed = false
			t.ScanBlockedBy = string(st)
			t.ScanRefusalCode = scansvc.RefusalCodeForState(st)
		}
		if id, err := shared.IDFromString(a.ID); err == nil && excluded[id] {
			t.ScopeStatus = assetlist.ScopeStatusExcluded
		}
		if t.ScopeStatus == assetlist.ScopeStatusExcluded {
			// The dispatcher drops an excluded target before the gate
			// runs, so the exclusion is its answer.
			t.ScanAllowed = false
			t.ScanBlockedBy = scopedom.RefusalExcluded
			t.ScanRefusalCode = scopedom.RefusalExcluded
		}
		a.Triage = t
	}
}
