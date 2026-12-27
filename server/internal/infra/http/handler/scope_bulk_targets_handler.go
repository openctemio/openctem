package handler

// Changes to several scope entries at once, from the Scope list's selection.
//
// One request changes up to 200 entries with one action. Each entry goes
// through the same service call as a change of that one entry (the same
// permission, the same approval and CI trust rules), so a batch can do
// nothing a person could not do row by row. A batch that widens testing (an
// entry put into effect, a higher intensity, a later or no end date) asks for
// one recent re-authentication for the whole batch, checked before any row
// changes.
//
// Results are per row, not all-or-nothing: every row that changed is kept
// and audited on its own (one audit entry per entry, each carrying the
// batch id), and every row that did not says why, in the words and codes a
// single change would answer. Entries the caller may not see (another
// organization's, a private program's they are not a member of) answer
// not found, like a missing id.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Bulk entry actions.
const (
	bulkActivate   = "activate"
	bulkDeactivate = "deactivate"
	bulkSetTier    = "set_max_tier"
	bulkSetExpiry  = "set_expiry"
	bulkAddTags    = "add_tags"
	bulkRemoveTags = "remove_tags"
)

// maxEntryTags is the most tags one entry keeps (UpdateTargetInput.Tags).
const maxEntryTags = 20

// BulkScopeTargetActionRequest changes up to 200 entries with one action.
type BulkScopeTargetActionRequest struct {
	// Action: activate, deactivate, set_max_tier, set_expiry, add_tags or
	// remove_tags. Deleting has its own route (bulk/delete).
	Action    string   `json:"action" validate:"required,oneof=activate deactivate set_max_tier set_expiry add_tags remove_tags"`
	TargetIDs []string `json:"target_ids" validate:"required,min=1,max=200,dive,uuid"`
	// MaxTier: the highest intensity (set_max_tier): t0, t1 or t2.
	MaxTier string `json:"max_tier,omitempty" validate:"omitempty,oneof=t0 t1 t2"`
	// ExpiresAt: the new end date (set_expiry); ClearExpiry: no end date.
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ClearExpiry bool       `json:"clear_expiry,omitempty"`
	// Tags to add or remove (add_tags, remove_tags).
	Tags []string `json:"tags,omitempty" validate:"omitempty,max=20,dive,min=1,max=50"`
}

// BulkScopeTargetActionResult is one entry's outcome.
type BulkScopeTargetActionResult struct {
	ID string `json:"id"`
	OK bool   `json:"ok"`
	// Status: the entry's status after the change (pending when it waits
	// for approvals).
	Status string `json:"status,omitempty"`
	// Code and Message: why it did not change, as a change of this one
	// entry would answer.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// BulkScopeTargetActionResponse lists every entry's outcome in request order.
type BulkScopeTargetActionResponse struct {
	// BatchID is on every audit entry of the batch.
	BatchID  string                        `json:"batch_id"`
	Action   string                        `json:"action"`
	Affected int                           `json:"affected"`
	Failed   int                           `json:"failed"`
	Results  []BulkScopeTargetActionResult `json:"results"`
}

// BulkScopeTargetPreviewRequest asks what a bulk change would do.
type BulkScopeTargetPreviewRequest struct {
	// Action: activate (assets entering scope), or deactivate, delete or
	// exclude (assets leaving scope).
	Action    string   `json:"action" validate:"required,oneof=activate deactivate delete exclude"`
	TargetIDs []string `json:"target_ids" validate:"required,min=1,max=500,dive,uuid"`
}

// BulkScopeTargetPreviewResponse is the impact on the caller's visible
// inventory.
type BulkScopeTargetPreviewResponse struct {
	// AssetsEntering: assets no entry in effect covers today that the
	// change brings into scope. AssetsLeaving: assets only these entries
	// keep in scope today.
	AssetsEntering int `json:"assets_entering"`
	AssetsLeaving  int `json:"assets_leaving"`
	// Unknown: the count did not finish in time (a very large inventory);
	// the counts are then 0 and mean nothing.
	Unknown bool `json:"unknown,omitempty"`
}

// ScopeProviderCountResponse is one provider whose shared addresses the
// organization's entries name.
type ScopeProviderCountResponse struct {
	Provider string `json:"provider"`
	Class    string `json:"class"`
	Entries  int    `json:"entries"`
}

// ScopeProviderCountsResponse lists them by name.
type ScopeProviderCountsResponse struct {
	Providers []ScopeProviderCountResponse `json:"providers"`
}

// BulkTargetAction handles POST /api/v1/scope/targets/bulk/actions
// @Summary      Change several scope entries at once
// @Description  Applies one action to up to 200 entries: activate, deactivate, set_max_tier, set_expiry, add_tags or remove_tags. Each entry goes through the same rules as a change of that one entry (permission, approvals under Strict scan approval, CI trust and program management). A batch that widens testing asks for one recent re-authentication, checked before any entry changes. Results are per entry, in request order; each change is audited on its own with the batch id. An entry the caller may not see answers not_found.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      BulkScopeTargetActionRequest  true  "Action and entries"
// @Success      200   {object}  BulkScopeTargetActionResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/bulk/actions [post]
func (h *ScopeHandler) BulkTargetAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	var req BulkScopeTargetActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	switch req.Action {
	case bulkSetTier:
		if req.MaxTier == "" {
			apierror.BadRequest("max_tier is required").WriteJSON(w)
			return
		}
	case bulkSetExpiry:
		if req.ClearExpiry == (req.ExpiresAt != nil) {
			apierror.BadRequest("send expires_at or clear_expiry").WriteJSON(w)
			return
		}
		if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
			apierror.BadRequest("expires_at must be in the future").WriteJSON(w)
			return
		}
	case bulkAddTags, bulkRemoveTags:
		if len(req.Tags) == 0 {
			apierror.BadRequest("tags are required").WriteJSON(w)
			return
		}
	}
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}

	ids := uniqueIDs(req.TargetIDs)
	out := BulkScopeTargetActionResponse{BatchID: shared.NewID().String(), Action: req.Action,
		Results: make([]BulkScopeTargetActionResult, 0, len(ids))}
	// Read every entry first: a widening batch is confirmed once, before
	// any entry changes.
	befores := make(map[string]*scopedom.Target, len(ids))
	widens := false
	now := time.Now()
	for _, id := range ids {
		t, err := h.service.GetTarget(ctx, tenantID, id)
		if err != nil || hiddenProgramEntry(t, hidden) {
			continue
		}
		befores[id] = t
		widens = widens || bulkWidens(req, t, now)
	}
	if widens {
		if err := h.service.RequireStepUp(ctx, scopeActor(r)); err != nil {
			h.handleServiceError(w, "Scope target", err)
			return
		}
	}
	ctx, tellWaiting := h.service.GatherWaitingNotices(ctx)
	defer tellWaiting()
	r = r.WithContext(ctx)
	for _, id := range ids {
		before, ok := befores[id]
		if !ok {
			out.Results = append(out.Results, BulkScopeTargetActionResult{ID: id, Code: "NOT_FOUND", Message: "Scope target not found"})
			out.Failed++
			continue
		}
		after, action, err := h.bulkApply(r, tenantID, id, before, req)
		if err != nil {
			code, msg := h.rowError(err)
			out.Results = append(out.Results, BulkScopeTargetActionResult{ID: id, Code: code, Message: msg})
			out.Failed++
			continue
		}
		h.auditTargetBatch(r, action, id, before, after, out.BatchID)
		if req.Action == bulkActivate {
			h.startWaits(tenantID, after)
		}
		out.Results = append(out.Results, BulkScopeTargetActionResult{ID: id, OK: true, Status: after.Status().String()})
		out.Affected++
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// bulkApply runs one entry's change through the service call a change of
// that one entry uses.
func (h *ScopeHandler) bulkApply(r *http.Request, tenantID, id string, before *scopedom.Target,
	req BulkScopeTargetActionRequest,
) (*scopedom.Target, audit.Action, error) {
	ctx := r.Context()
	switch req.Action {
	case bulkActivate:
		t, err := h.service.ActivateTarget(ctx, id, tenantID, scopeActor(r))
		return t, audit.ActionScopeTargetActivated, err
	case bulkDeactivate:
		t, err := h.service.DeactivateTarget(ctx, id, tenantID)
		return t, audit.ActionScopeTargetDeactivated, err
	}
	in := scope.UpdateTargetInput{Actor: scopeActor(r)}
	switch req.Action {
	case bulkSetTier:
		tier := req.MaxTier
		in.MaxTier = &tier
	case bulkSetExpiry:
		in.ExpiresAt, in.ClearExpiry = req.ExpiresAt, req.ClearExpiry
	case bulkAddTags, bulkRemoveTags:
		tags := mergeTags(before.Tags(), req.Tags, req.Action == bulkAddTags)
		if len(tags) > maxEntryTags {
			return nil, "", shared.NewDomainError("SCOPE_TOO_MANY_TAGS", "an entry keeps at most 20 tags", shared.ErrValidation)
		}
		in.Tags = tags
	}
	t, err := h.service.UpdateTarget(ctx, id, tenantID, in)
	return t, audit.ActionScopeTargetUpdated, err
}

// bulkWidens reports whether the change widens what scans may do with t:
// putting it into effect, a higher intensity, a later end or none.
func bulkWidens(req BulkScopeTargetActionRequest, t *scopedom.Target, now time.Time) bool {
	switch req.Action {
	case bulkActivate:
		return !t.InEffect(now)
	case bulkSetTier:
		tier, err := scopedom.ParseTier(req.MaxTier)
		return err != nil || tier > t.MaxTier()
	case bulkSetExpiry:
		exp := t.ExpiresAt()
		if exp == nil {
			return false // permanent already: any end date narrows
		}
		return req.ClearExpiry || (req.ExpiresAt != nil && req.ExpiresAt.After(*exp))
	}
	return false
}

// rowError answers an entry's failure as a change of that one entry would:
// the same status mapping, read back as code and message.
func (h *ScopeHandler) rowError(err error) (string, string) {
	rec := httptest.NewRecorder()
	h.handleServiceError(rec, "Scope target", err)
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code == "" {
		return "FAILED", "The change failed"
	}
	return body.Code, body.Message
}

// PreviewBulkTargetAction handles POST /api/v1/scope/targets/bulk/preview
// @Summary      What a bulk change of scope entries would do
// @Description  Counts the caller's visible inventory assets the change moves: activate brings assets into scope (assets_entering: no entry in effect covers them today); deactivate, delete and exclude take assets out (assets_leaving: only these entries keep them in scope today). Read-only; narrowed to the caller's data scope.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      BulkScopeTargetPreviewRequest  true  "Action and entries"
// @Success      200   {object}  BulkScopeTargetPreviewResponse
// @Failure      400   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/bulk/preview [post]
func (h *ScopeHandler) PreviewBulkTargetAction(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	var req BulkScopeTargetPreviewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	direction := scope.ImpactLeaving
	if req.Action == bulkActivate {
		direction = scope.ImpactEntering
	}
	// Entries of private programs the caller may not see count for nothing
	// (as they answer not_found to the action itself).
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	visible, err := h.service.VisibleTargetIDs(r.Context(), tenantID, uniqueIDs(req.TargetIDs), hidden)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	if len(visible) == 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(BulkScopeTargetPreviewResponse{})
		return
	}
	n, err := h.service.EntryChangeImpact(r.Context(), tenantID, visible, direction)
	if errors.Is(err, scope.ErrImpactNotCounted) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(BulkScopeTargetPreviewResponse{Unknown: true})
		return
	}
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	out := BulkScopeTargetPreviewResponse{}
	if direction == scope.ImpactEntering {
		out.AssetsEntering = n
	} else {
		out.AssetsLeaving = n
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// ListTargetProviders handles GET /api/v1/scope/targets/providers
// @Summary      Providers whose shared addresses the scope entries name
// @Description  The providers (CDN, cloud, hosted service) whose published shared address ranges the organization's entries name, with how many entries each, by name: the options of the list's shared provider filter (GET /scope/targets?provider=).
// @Tags         Scope
// @Produce      json
// @Success      200  {object}  ScopeProviderCountsResponse
// @Security     BearerAuth
// @Router       /scope/targets/providers [get]
func (h *ScopeHandler) ListTargetProviders(w http.ResponseWriter, r *http.Request) {
	counts, err := h.service.ProviderCounts(r.Context(), middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	out := ScopeProviderCountsResponse{Providers: make([]ScopeProviderCountResponse, 0, len(counts))}
	for _, c := range counts {
		out.Providers = append(out.Providers, ScopeProviderCountResponse{Provider: c.Provider, Class: c.Class, Entries: c.Entries})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// hiddenProgramEntry reports whether t is an entry of a program the caller
// may not see.
func hiddenProgramEntry(t *scopedom.Target, hidden []string) bool {
	if t == nil {
		return true
	}
	pid := t.ProgramID()
	return pid != nil && slices.Contains(hidden, pid.String())
}

// uniqueIDs keeps the first of each id, in order.
func uniqueIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		k := strings.ToLower(id)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// mergeTags adds or removes tags (case-insensitive), keeping the entry's
// order.
func mergeTags(current, change []string, add bool) []string {
	has := func(list []string, v string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, v) })
	}
	out := make([]string, 0, len(current)+len(change))
	for _, t := range current {
		if add || !has(change, t) {
			out = append(out, t)
		}
	}
	if add {
		for _, t := range change {
			if t = strings.TrimSpace(t); t != "" && !has(out, t) {
				out = append(out, t)
			}
		}
	}
	return out
}
