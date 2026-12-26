package handler

// POST /api/v1/scope/exclusions/bulk and /bulk/preview: mark many inventory
// assets out of scope in one request (research/124, RFC-054 §15.8).

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// BulkScopeExclusionItem is one exclusion of a bulk request.
type BulkScopeExclusionItem struct {
	// ExclusionType: domain, subdomain, ip_address, ip_range, cidr, url or
	// repository.
	ExclusionType string `json:"exclusion_type" validate:"required,max=50"`
	Pattern       string `json:"pattern" validate:"required,max=500"`
}

// BulkCreateScopeExclusionsRequest is a list of exclusions to add.
type BulkCreateScopeExclusionsRequest struct {
	Items []BulkScopeExclusionItem `json:"items" validate:"required,min=1,max=200,dive"`
	// Reason is recorded on every exclusion (default: marked out of scope
	// from the inventory).
	Reason string `json:"reason" validate:"max=1000"`
	// Kind: why they are out of scope (default do_not_scan). not_ours and
	// retired close the open findings of what they match unless ExpiresAt
	// is set (an end date only pauses scanning).
	Kind      string     `json:"kind,omitempty" validate:"omitempty,oneof=do_not_scan not_ours retired"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// ConfirmCritical confirms closing open critical, P0 or KEV findings;
	// without it such a request is refused with
	// EXCLUSION_CLOSES_CRITICAL_FINDINGS (409) and nothing is written.
	ConfirmCritical bool `json:"confirm_critical,omitempty"`
}

// BulkScopeExclusionResult is what happened to one item, in request order.
type BulkScopeExclusionResult struct {
	ExclusionType string `json:"exclusion_type"`
	Pattern       string `json:"pattern"`
	// Result: created, exists or refused (BulkScopeResult*).
	Result  string `json:"result"`
	ID      string `json:"id,omitempty"`
	Status  string `json:"status,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// NeedsFullAccess: the exclusion waits for approval by somebody with
	// access to all assets.
	NeedsFullAccess bool `json:"needs_full_access,omitempty"`
	// HiddenAddress: it waits because it also covers an asset on an address of
	// the name that the caller cannot see.
	HiddenAddress bool `json:"hidden_address,omitempty"`
}

// BulkCreateScopeExclusionsResponse lists every item's result and the counts.
type BulkCreateScopeExclusionsResponse struct {
	Results  []BulkScopeExclusionResult `json:"results"`
	Created  int                        `json:"created"`
	Existing int                        `json:"existing"`
	Refused  int                        `json:"refused"`
	// Approval: who can approve the added exclusions that wait. Unset when
	// none waits. An exclusion that waits is not in effect: scans may still
	// reach what it names.
	Approval *ExclusionApprovalResponse `json:"approval,omitempty"`
}

// BulkCreateExclusions handles POST /api/v1/scope/exclusions/bulk
// @Summary      Mark many assets out of scope
// @Description  Add up to 200 scope exclusions in one request (exact names, a parent-domain wildcard, an address range). Each item is added as POST /scope/exclusions would add it: pattern validation, duplicates, the Strict approval rule and the signer ledger apply per item, and each added exclusion is audited. An exclusion only narrows what may be scanned; undo with POST /scope/exclusions/bulk/delete (re-authentication required). Every item gets a result: created or exists (with the exclusion's status: only active is in effect, a pending one waits for approval and scans may still reach what it names), or refused (a code and a message). approval says who can approve the added ones that wait.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      BulkCreateScopeExclusionsRequest  true  "The exclusions"
// @Success      200   {object}  BulkCreateScopeExclusionsResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      503   {object}  apierror.Error  "SCOPE_EXCLUSION_MATCH_TIMEOUT: counting the matching assets ran out of time; nothing was saved"
// @Security     BearerAuth
// @Router       /scope/exclusions/bulk [post]
func (h *ScopeHandler) BulkCreateExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	var req BulkCreateScopeExclusionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	outcomes, err := h.service.CreateExclusions(r.Context(), scope.BulkExclusionsInput{
		TenantID: tenantID, Items: bulkExclusionItems(req.Items), Reason: req.Reason,
		CreatedBy: middleware.GetUserID(r.Context()), Kind: req.Kind, ExpiresAt: req.ExpiresAt,
		ConfirmCritical: req.ConfirmCritical,
	})
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	out := BulkCreateScopeExclusionsResponse{Results: make([]BulkScopeExclusionResult, 0, len(outcomes))}
	r = r.WithContext(scope.WithRequestPeople(r.Context()))
	waits := h.bulkExclusionsWait(r, outcomes)
	out.Approval = h.exclusionApproval(r, addedExclusions(outcomes))
	for _, o := range outcomes {
		res := BulkScopeExclusionResult{ExclusionType: o.Item.ExclusionType, Pattern: o.Item.Pattern}
		switch {
		case o.Err == nil:
			res.Result, res.ID, res.Status = BulkScopeResultCreated, o.Exclusion.ID().String(), o.Exclusion.Status().String()
			res.ExclusionType, res.Pattern = o.Exclusion.ExclusionType().String(), o.Exclusion.Pattern()
			res.NeedsFullAccess, res.HiddenAddress = waits[res.ID].Waits, waits[res.ID].HiddenAddress
			h.auditExclusion(r, audit.ActionScopeExclusionCreated, res.ID, nil, o.Exclusion)
			out.Created++
		default:
			var dup *scopedom.DuplicateError
			if errors.As(o.Err, &dup) {
				res.Result, res.ID, res.Status = BulkScopeResultExists, dup.Existing.ID.String(), dup.Existing.Status.String()
				out.Existing++
				break
			}
			res.Result = BulkScopeResultRefused
			res.Code, res.Message = bulkItemRefusal(o.Err)
			out.Refused++
		}
		out.Results = append(out.Results, res)
	}
	if out.Created > 0 {
		h.logger.Info("scope exclusions added in bulk", "created", out.Created, "existing", out.Existing, "refused", out.Refused)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// bulkExclusionsWait answers, by id, which added exclusions wait for somebody
// with access to all assets.
func (h *ScopeHandler) bulkExclusionsWait(r *http.Request, outcomes []scope.BulkExclusionOutcome) map[string]scope.ExclusionWait {
	added := addedExclusions(outcomes)
	waits, err := h.service.ExclusionsNeedFullAccess(r.Context(), middleware.MustGetTenantID(r.Context()), added)
	if err != nil {
		h.logger.Warn("scope exclusion approval", "error", logger.SanitizeError(err))
		return nil
	}
	out := make(map[string]scope.ExclusionWait, len(added))
	for i, e := range added {
		out[e.ID().String()] = waits[i]
	}
	return out
}

func addedExclusions(outcomes []scope.BulkExclusionOutcome) []*scopedom.Exclusion {
	added := make([]*scopedom.Exclusion, 0, len(outcomes))
	for _, o := range outcomes {
		if o.Err == nil {
			added = append(added, o.Exclusion)
		}
	}
	return added
}

// PreviewScopeExclusionsRequest is the exclusions to preview.
type PreviewScopeExclusionsRequest struct {
	Items []BulkScopeExclusionItem `json:"items" validate:"required,min=1,max=200,dive"`
}

// ScopeExclusionPreviewItem is what one exclusion would match.
type ScopeExclusionPreviewItem struct {
	ExclusionType string `json:"exclusion_type"`
	Pattern       string `json:"pattern"`
	// Matched is how many of the caller's visible inventory assets it would
	// match; Sample up to ten of their names.
	Matched int      `json:"matched"`
	Sample  []string `json:"sample"`
	// OpenFindings is how many open findings those assets have: what a
	// permanent not_ours or retired exclusion would close.
	OpenFindings int `json:"open_findings"`
	// CriticalFindings is how many of them are critical, P0 or KEV: closing
	// those needs confirm_critical.
	CriticalFindings int `json:"critical_findings"`
	// KeptOpenFindings is how many of the open findings a person decided to
	// keep open.
	KeptOpenFindings int `json:"kept_open_findings"`
	// ClosingNeedsFullAccess is true when the caller has limited data access
	// and this is not an exact hostname or IP: as a not_ours or retired rule
	// it needs full data access.
	ClosingNeedsFullAccess bool `json:"closing_needs_full_access,omitempty"`
	// ClosingWaits: as a permanent not_ours or retired exclusion it would wait
	// for approval by somebody with access to all assets, because the caller
	// does not see every asset it matches, or it matches none.
	ClosingWaits bool `json:"closing_waits,omitempty"`
	// HiddenAddress: it would wait because it also covers an asset on an
	// address of the name that the caller cannot see.
	HiddenAddress bool `json:"hidden_address,omitempty"`
	// ResolvingNames is, for an address, range or CIDR, how many of the
	// caller's visible names resolve to a dedicated address inside it: the
	// exclusion stops scanning them too. ResolvingSample lists up to ten.
	ResolvingNames  int      `json:"resolving_names"`
	ResolvingSample []string `json:"resolving_sample"`
	// OtherNames is, for a name or repository, how many more of the caller's
	// visible assets it leaves out because they had the name before, were
	// merged with an asset that had it, or record it as their host name.
	// They are not in Matched. OtherNamesSample lists up to ten.
	OtherNames       int      `json:"other_names"`
	OtherNamesSample []string `json:"other_names_sample"`
	// WholeSite is set for a URL that covers a whole site. Web tools then leave
	// out everything on its host: SiteTargets is how many more of the caller's
	// visible assets that is (not in Matched), SiteTargetsSample up to ten.
	WholeSite         bool     `json:"whole_site,omitempty"`
	SiteTargets       int      `json:"site_targets"`
	SiteTargetsSample []string `json:"site_targets_sample"`
	// Edge is set when the pattern is a provider's shared front end (an
	// address, or a range wholly inside a published CDN, edge, hosting or
	// shared cloud range): only the address is excluded, and names served
	// through it stay in scans (NamesUnaffected).
	Edge            *EdgeLabel `json:"edge,omitempty"`
	NamesUnaffected bool       `json:"names_unaffected,omitempty"`
	// Code and Message say why the item would be refused.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// PreviewScopeExclusionsResponse is the preview, in request order.
type PreviewScopeExclusionsResponse struct {
	Items []ScopeExclusionPreviewItem `json:"items"`
}

// PreviewBulkExclusions handles POST /api/v1/scope/exclusions/bulk/preview
// @Summary      Preview marking assets out of scope
// @Description  For each candidate exclusion, how many of the caller's visible inventory assets it would match (data scope applies) and up to ten of their names, or why it would be refused. For an address, range or CIDR it also counts the names that resolve to a dedicated address inside it (they are excluded too), for a name the assets that had it before (they are left out too), for a URL of a whole site the other assets on its host (web tools leave them out too), or marks a provider's shared front end, whose names stay in scans. Nothing is written.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      PreviewScopeExclusionsRequest  true  "The exclusions"
// @Success      200   {object}  PreviewScopeExclusionsResponse
// @Failure      400   {object}  apierror.Error
// @Failure      503   {object}  apierror.Error  "SCOPE_EXCLUSION_MATCH_TIMEOUT: counting the matching assets ran out of time; nothing was saved"
// @Security     BearerAuth
// @Router       /scope/exclusions/bulk/preview [post]
func (h *ScopeHandler) PreviewBulkExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	var req PreviewScopeExclusionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	previews, err := h.service.PreviewExclusions(r.Context(), tenantID, bulkExclusionItems(req.Items))
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	out := PreviewScopeExclusionsResponse{Items: make([]ScopeExclusionPreviewItem, 0, len(previews))}
	for _, p := range previews {
		out.Items = append(out.Items, previewItem(p))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// previewItem is the answer for one previewed exclusion.
func previewItem(p scope.ExclusionPreview) ScopeExclusionPreviewItem {
	item := ScopeExclusionPreviewItem{ExclusionType: p.Item.ExclusionType, Pattern: p.Item.Pattern,
		Matched: p.Match.Matched, Sample: p.Match.Sample, OpenFindings: p.Match.OpenFindings,
		CriticalFindings:       p.Match.CriticalFindings,
		KeptOpenFindings:       p.Match.KeptOpenFindings,
		ClosingNeedsFullAccess: p.ClosingNeedsFullAccess, ClosingWaits: p.ClosingWaits, HiddenAddress: p.HiddenAddress}
	if item.Sample == nil {
		item.Sample = []string{}
	}
	item.ResolvingNames, item.ResolvingSample = p.Match.Names, p.Match.NameSample
	if item.ResolvingSample == nil {
		item.ResolvingSample = []string{}
	}
	item.OtherNames, item.OtherNamesSample = p.Match.OtherNames, p.Match.OtherNameSample
	if item.OtherNamesSample == nil {
		item.OtherNamesSample = []string{}
	}
	item.WholeSite, item.SiteTargets, item.SiteTargetsSample = p.Match.WholeSite, p.Match.SiteTargets, p.Match.SiteTargetSample
	if item.SiteTargetsSample == nil {
		item.SiteTargetsSample = []string{}
	}
	if p.Edge != nil {
		item.Edge = &EdgeLabel{Class: string(p.Edge.Class), Provider: p.Edge.Provider, Address: strings.TrimSpace(p.Item.Pattern)}
		item.NamesUnaffected = true
	}
	if p.Err != nil {
		item.Code, item.Message = bulkItemRefusal(p.Err)
	}
	return item
}

func bulkExclusionItems(in []BulkScopeExclusionItem) []scope.BulkExclusionItem {
	out := make([]scope.BulkExclusionItem, 0, len(in))
	for _, it := range in {
		out = append(out, scope.BulkExclusionItem{ExclusionType: it.ExclusionType, Pattern: it.Pattern})
	}
	return out
}
