package handler

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	scanrundom "github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Who may see a run (research/62 §8). A scan run is read under scans:read in
// the caller's tenant. A run about a finding (kind retest) also exposes that
// finding's target and the check's output, so it needs findings:read and the
// finding in the caller's data scope and pentest campaigns; otherwise it is
// not found, exactly like the finding itself.

// runFindingScope checks who may open a finding (*datascope.Enforcer).
type runFindingScope interface {
	findingScope
	Resolve(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error)
}

// runReader reads one run of a tenant (*scanrun.Service).
type runReader interface {
	GetRun(ctx context.Context, tenantID, runID string) (*scanrundom.Run, error)
}

// SetRunReader replaces the run lookup the access check uses (tests).
func (h *ScanWorkflowHandler) SetRunReader(r runReader) { h.runLookup = r }

// SetFindingScope wires the check runs about a finding need.
func (h *ScanWorkflowHandler) SetFindingScope(s runFindingScope) { h.findingScope = s }

// runVisible reports whether the caller may see run.
func (h *ScanWorkflowHandler) runVisible(ctx context.Context, tenantID shared.ID, run *scanrundom.Run) bool {
	if !isFindingRun(run.KindOrDefault()) {
		return true
	}
	if !middleware.HasPermission(ctx, "findings:read") {
		return false
	}
	findingID, ok := subjectID(run.Subject, "finding_id")
	if !ok || h.findingScope == nil {
		return false
	}
	return h.findingScope.AssertFinding(ctx, tenantID, findingID) == nil &&
		h.findingScope.AssertFindingCampaign(ctx, tenantID, findingID) == nil
}

// guardedRun answers 404 and returns false when the run in the path is not the
// caller's to see (another tenant's, or a run about a finding outside the
// caller's reach).
func (h *ScanWorkflowHandler) guardedRun(w http.ResponseWriter, r *http.Request) (*scanrundom.Run, bool) {
	tenant := middleware.GetTenantID(r.Context())
	tenantID, err := shared.IDFromString(tenant)
	if err != nil {
		apierror.NotFound("Run").WriteJSON(w)
		return nil, false
	}
	lookup := h.runLookup
	if lookup == nil {
		lookup = h.service
	}
	run, err := lookup.GetRun(r.Context(), tenant, chi.URLParam(r, "id"))
	if err != nil {
		h.handleServiceError(w, err)
		return nil, false
	}
	if !h.runVisible(r.Context(), tenantID, run) {
		apierror.NotFound("Run").WriteJSON(w)
		return nil, false
	}
	return run, true
}

// guardRun is guardedRun for a handler that does not need the run.
func (h *ScanWorkflowHandler) guardRun(w http.ResponseWriter, r *http.Request) bool {
	_, ok := h.guardedRun(w, r)
	return ok
}

// listHidesFindingRuns reports whether the runs list leaves out runs about a
// finding for this caller: without findings:read, or with a restricted data
// scope (each such run would need its own finding check; the caller opens
// them from the finding instead).
func (h *ScanWorkflowHandler) listHidesFindingRuns(ctx context.Context, tenantID shared.ID) bool {
	if h.findingScope == nil || !middleware.HasPermission(ctx, "findings:read") {
		return true
	}
	scope, err := h.findingScope.Resolve(ctx, tenantID)
	return err != nil || scope != nil
}

// runAssetScope is the data scope that limits the assets a run's map and outputs
// show. A handler that cannot tell who asks refuses.
func (h *ScanWorkflowHandler) runAssetScope(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error) {
	if h.findingScope == nil {
		return nil, datascope.ErrNotConfigured
	}
	return h.findingScope.Resolve(ctx, tenantID)
}

// runCampaignReader is the person whose pentest campaigns limit the runs and
// tasks about findings a list shows; nil when none do.
func (h *ScanWorkflowHandler) runCampaignReader(ctx context.Context) *shared.ID {
	if h.findingScope == nil {
		return onNoCampaign()
	}
	return h.findingScope.CampaignReader(ctx)
}

// onNoCampaign is the reader of a handler that cannot tell who asks: somebody
// on no pentest campaign's team, so its lists leave out every pentest finding.
func onNoCampaign() *shared.ID { return &shared.ID{} }

// isFindingRun reports whether runs of kind are about a finding (and so
// follow the finding's access rules).
func isFindingRun(kind scanrundom.RunKind) bool {
	return kind == scanrundom.RunKindRetest || kind == scanrundom.RunKindValidation
}

func subjectID(subject map[string]any, key string) (shared.ID, bool) {
	raw, ok := subject[key].(string)
	if !ok {
		return shared.ID{}, false
	}
	id, err := shared.IDFromString(raw)
	return id, err == nil
}
