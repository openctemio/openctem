package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// BranchHandler handles branch-related HTTP requests.
type BranchHandler struct {
	service      *asset.BranchService
	assetService *asset.AssetService // for tenant ownership validation (S-2)
	scans        BranchScanReader
	validator    *validator.Validator
	logger       *logger.Logger
}

// NewBranchHandler creates a new branch handler.
func NewBranchHandler(svc *asset.BranchService, v *validator.Validator, log *logger.Logger) *BranchHandler {
	return &BranchHandler{
		service:   svc,
		validator: v,
		logger:    log,
	}
}

// SetAssetService wires the asset service used for repository ownership checks
// (S-2: branch handler must verify the URL repo belongs to caller's tenant).
func (h *BranchHandler) SetAssetService(svc *asset.AssetService) {
	h.assetService = svc
}

// BranchScanReader reads the last CI run of each branch of a repository, and
// which of the named branches something else scanned.
type BranchScanReader interface {
	BranchScans(ctx context.Context, tenantID, repositoryID shared.ID, names []string) (map[string]*cirun.BranchScan, error)
}

// SetBranchScans lets the branch list say which branches can be compared with
// the default branch. Without it the list says nothing about it.
func (h *BranchHandler) SetBranchScans(r BranchScanReader) { h.scans = r }

// addComparable says of every branch but the default one whether its findings
// can be compared with the default branch's, and why not. The caller checked
// that the repository is the tenant's and in the person's data scope. When it
// cannot be read the fields stay out, and a client shows no difference.
func (h *BranchHandler) addComparable(r *http.Request, repositoryID string, out []BranchResponse) {
	if h.scans == nil || len(out) == 0 {
		return
	}
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		return
	}
	repoID, err := shared.IDFromString(repositoryID)
	if err != nil {
		return
	}
	name, known, err := h.defaultBranchName(r.Context(), repositoryID, out)
	if err != nil {
		h.logger.Warn("branch list: default branch not read", "error", logger.SanitizeError(err))
		return
	}
	names := make([]string, 0, len(out)+1)
	for i := range out {
		names = append(names, out[i].Name)
	}
	if known {
		names = append(names, name)
	}
	scans, err := h.scans.BranchScans(r.Context(), tenantID, repoID, names)
	if err != nil {
		h.logger.Warn("branch list: last runs not read", "error", logger.SanitizeError(err))
		return
	}
	var def *cirun.BranchScan
	if known {
		def = scans[name]
	}
	for i := range out {
		if out[i].IsDefault {
			continue
		}
		why := cirun.NotComparableReason(def, scans[out[i].Name])
		ok := why == ""
		out[i].Comparable, out[i].NotComparableReason = &ok, why
	}
}

// defaultBranchName is the repository's default branch, which may be on
// another page of the list.
func (h *BranchHandler) defaultBranchName(ctx context.Context, repositoryID string, page []BranchResponse) (string, bool, error) {
	for i := range page {
		if page[i].IsDefault {
			return page[i].Name, true, nil
		}
	}
	yes := true
	res, err := h.service.ListBranches(ctx, asset.ListBranchesInput{RepositoryID: repositoryID, IsDefault: &yes, Page: 1, PerPage: 1})
	if err != nil || len(res.Data) == 0 {
		return "", false, err
	}
	return res.Data[0].Name(), true, nil
}

// ensureRepoOwnedByTenant verifies that the repository referenced in the URL
// belongs to the caller's tenant. Returns true if valid; on failure writes
// 404 (treat as not-found to avoid leaking existence) and returns false.
//
// Security rationale (S-2 audit): without this check, a member of tenant A
// could mutate branches of tenant B's repository by guessing its UUID. We use
// the asset service (repository assets are stored in `assets` table with
// asset_type='repository') because it already enforces tenant scoping in SQL.
func (h *BranchHandler) ensureRepoOwnedByTenant(w http.ResponseWriter, r *http.Request, repoIDStr string) bool {
	if h.assetService == nil {
		// Service not wired (test environment): be conservative and allow.
		return true
	}
	tenantID := middleware.MustGetTenantID(r.Context())
	if _, err := shared.IDFromString(repoIDStr); err != nil {
		apierror.BadRequest("Invalid repository ID").WriteJSON(w)
		return false
	}
	// The repository must also be in the caller's data scope (Layer 2):
	// its branches carry commit authors and scan state, and the writes
	// change it. Out of scope answers 404, like a missing repository.
	if _, err := h.assetService.GetAssetInCallerScope(r.Context(), tenantID, repoIDStr); err != nil {
		// Asset service returns shared.ErrNotFound when the repo doesn't exist
		// OR isn't owned by this tenant. Either way the answer is 404 — never
		// 403 (would leak that the resource exists in another tenant).
		apierror.NotFound("Repository").WriteJSON(w)
		return false
	}
	return true
}

// BranchResponse represents a branch in API responses.
type BranchResponse struct {
	ID                     string     `json:"id"`
	RepositoryID           string     `json:"repository_id"`
	Name                   string     `json:"name"`
	Type                   string     `json:"type"`
	IsDefault              bool       `json:"is_default"`
	IsProtected            bool       `json:"is_protected"`
	LastCommitSHA          string     `json:"last_commit_sha,omitempty"`
	LastCommitMessage      string     `json:"last_commit_message,omitempty"`
	LastCommitAuthor       string     `json:"last_commit_author,omitempty"`
	LastCommitAuthorAvatar string     `json:"last_commit_author_avatar,omitempty"`
	LastCommitAt           *time.Time `json:"last_commit_at,omitempty"`
	ScanOnPush             bool       `json:"scan_on_push"`
	ScanOnPR               bool       `json:"scan_on_pr"`
	LastScanID             string     `json:"last_scan_id,omitempty"`
	LastScannedAt          *time.Time `json:"last_scanned_at,omitempty"`
	ScanStatus             string     `json:"scan_status"`
	QualityGateStatus      string     `json:"quality_gate_status"`
	FindingsTotal          int        `json:"findings_total"`
	FindingsCritical       int        `json:"findings_critical"`
	FindingsHigh           int        `json:"findings_high"`
	FindingsMedium         int        `json:"findings_medium"`
	FindingsLow            int        `json:"findings_low"`
	KeepWhenInactive       bool       `json:"keep_when_inactive"`
	RetentionDays          *int       `json:"retention_days,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
	// Comparable: the number of findings can be compared with the default
	// branch's (both scanned whole by the same tools, everything stored).
	// In the list only; absent for the default branch.
	Comparable *bool `json:"comparable,omitempty"`
	// NotComparableReason, when not comparable: partial, upload_refused,
	// never_scanned, different_tools, default_not_scanned,
	// default_incomplete, not_judged or default_not_judged.
	NotComparableReason string `json:"not_comparable_reason,omitempty"`
}

// toBranchResponse converts a domain branch to API response.
func toBranchResponse(b *branch.Branch) BranchResponse {
	resp := BranchResponse{
		ID:                     b.ID().String(),
		RepositoryID:           b.RepositoryID().String(),
		Name:                   b.Name(),
		Type:                   b.Type().String(),
		IsDefault:              b.IsDefault(),
		IsProtected:            b.IsProtected(),
		LastCommitSHA:          b.LastCommitSHA(),
		LastCommitMessage:      b.LastCommitMessage(),
		LastCommitAuthor:       b.LastCommitAuthor(),
		LastCommitAuthorAvatar: b.LastCommitAuthorAvatar(),
		LastCommitAt:           b.LastCommitAt(),
		ScanOnPush:             b.ScanOnPush(),
		ScanOnPR:               b.ScanOnPR(),
		LastScannedAt:          b.CurrentScannedAt(),
		ScanStatus:             b.CurrentScanStatus().String(),
		QualityGateStatus:      b.QualityGateStatus().String(),
		FindingsTotal:          b.FindingsTotal(),
		FindingsCritical:       b.FindingsCritical(),
		FindingsHigh:           b.FindingsHigh(),
		FindingsMedium:         b.FindingsMedium(),
		FindingsLow:            b.FindingsLow(),
		KeepWhenInactive:       b.KeepWhenInactive(),
		RetentionDays:          b.RetentionDays(),
		CreatedAt:              b.CreatedAt(),
		UpdatedAt:              b.UpdatedAt(),
	}
	if b.LastScanID() != nil {
		resp.LastScanID = b.LastScanID().String()
	}
	return resp
}

// CreateBranchRequest represents the request to create a branch.
type CreateBranchRequest struct {
	Name          string `json:"name" validate:"required,min=1,max=255"`
	BranchType    string `json:"type" validate:"required,branch_type"`
	IsDefault     bool   `json:"is_default"`
	IsProtected   bool   `json:"is_protected"`
	LastCommitSHA string `json:"last_commit_sha" validate:"max=40"`
}

// UpdateBranchRequest represents the request to update a branch.
type UpdateBranchRequest struct {
	IsProtected            *bool   `json:"is_protected"`
	LastCommitSHA          *string `json:"last_commit_sha" validate:"omitempty,max=40"`
	LastCommitMessage      *string `json:"last_commit_message" validate:"omitempty,max=1000"`
	LastCommitAuthor       *string `json:"last_commit_author" validate:"omitempty,max=100"`
	LastCommitAuthorAvatar *string `json:"last_commit_author_avatar" validate:"omitempty,max=500"`
	ScanOnPush             *bool   `json:"scan_on_push"`
	ScanOnPR               *bool   `json:"scan_on_pr"`
	KeepWhenInactive       *bool   `json:"keep_when_inactive"`
	RetentionDays          *int    `json:"retention_days" validate:"omitempty,min=0,max=365"`
}

// handleValidationError converts validation errors to API errors.
func (h *BranchHandler) handleValidationError(w http.ResponseWriter, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		apiErrors := make([]apierror.ValidationError, len(validationErrors))
		for i, ve := range validationErrors {
			apiErrors[i] = apierror.ValidationError{
				Field:   ve.Field,
				Message: ve.Message,
			}
		}
		apierror.ValidationFailed("Validation failed", apiErrors).WriteJSON(w)
		return
	}
	apierror.BadRequest("Validation error").WriteJSON(w)
}

// handleServiceError converts service errors to API errors.
func (h *BranchHandler) handleServiceError(w http.ResponseWriter, err error) {
	apierror.WriteServiceError(w, h.logger, err, "Branch")
}

// List handles GET /api/v1/repositories/{repository_id}/branches
// @Summary      List branches
// @Description  Retrieves all branches for a repository
// @Tags         Branches
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string  true   "Repository ID"
// @Param        name          query     string  false  "Part of the name, any case"
// @Param        exact_name    query     string  false  "The whole name, case-sensitive"
// @Param        can_be_default query    bool    false  "Only branches: no pull or merge requests, forks or tags"
// @Param        types         query     string  false  "Filter by types (comma-separated)"
// @Param        is_default    query     bool    false  "Filter by default branch"
// @Param        scan_status   query     string  false  "Filter by scan status"
// @Param        sort          query     string  false  "Sort field"
// @Param        page          query     int     false  "Page number"  default(1)
// @Param        per_page      query     int     false  "Items per page"  default(20)
// @Success      200  {object}  map[string]interface{}
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches [get]
func (h *BranchHandler) List(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	if repositoryID == "" {
		apierror.BadRequest("Repository ID is required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	query := r.URL.Query()
	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := asset.ListBranchesInput{
		RepositoryID: repositoryID,
		Name:         query.Get("name"),
		ExactName:    query.Get("exact_name"),
		CanBeDefault: query.Get("can_be_default") == queryParamTrue,
		BranchTypes:  parseQueryArray(query.Get("types")),
		IsDefault:    parseQueryBoolPtr(query.Get("is_default")),
		ScanStatus:   query.Get("scan_status"),
		Sort:         query.Get("sort"),
		Page:         paging.Page,
		PerPage:      paging.PerPage,
	}

	if err := h.validator.Validate(input); err != nil {
		h.handleValidationError(w, err)
		return
	}

	result, err := h.service.ListBranches(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]BranchResponse, len(result.Data))
	for i, b := range result.Data {
		data[i] = toBranchResponse(b)
	}
	h.addComparable(r, repositoryID, data)

	response := ListResponse[BranchResponse]{
		Data:       data,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
		Links:      NewPaginationLinks(r, result.Page, result.PerPage, result.TotalPages),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// Create handles POST /api/v1/repositories/{repository_id}/branches
// @Summary      Create branch
// @Description  Creates a new branch for a repository
// @Tags         Branches
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string               true  "Repository ID"
// @Param        request       body      CreateBranchRequest  true  "Branch data"
// @Success      201  {object}  BranchResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Failure      409  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches [post]
func (h *BranchHandler) Create(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	if repositoryID == "" {
		apierror.BadRequest("Repository ID is required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	var req CreateBranchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := asset.CreateBranchInput{
		RepositoryID:  repositoryID,
		Name:          req.Name,
		BranchType:    req.BranchType,
		IsDefault:     req.IsDefault,
		IsProtected:   req.IsProtected,
		LastCommitSHA: req.LastCommitSHA,
	}

	b, err := h.service.CreateBranch(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(toBranchResponse(b))
}

// Get handles GET /api/v1/repositories/{repository_id}/branches/{id}
// @Summary      Get branch
// @Description  Retrieves a branch by ID
// @Tags         Branches
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string  true  "Repository ID"
// @Param        id            path      string  true  "Branch ID"
// @Success      200  {object}  BranchResponse
// @Failure      400  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches/{id} [get]
func (h *BranchHandler) Get(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	branchID := r.PathValue("branchId")
	if repositoryID == "" || branchID == "" {
		apierror.BadRequest("Repository ID and Branch ID are required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	b, err := h.service.GetBranch(r.Context(), branchID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// IDOR prevention
	if b.RepositoryID().String() != repositoryID {
		apierror.NotFound("Branch").WriteJSON(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toBranchResponse(b))
}

// Update handles PUT /api/v1/repositories/{repository_id}/branches/{id}
// @Summary      Update branch
// @Description  Updates a branch
// @Tags         Branches
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string               true  "Repository ID"
// @Param        id            path      string               true  "Branch ID"
// @Param        request       body      UpdateBranchRequest  true  "Branch data"
// @Success      200  {object}  BranchResponse
// @Failure      400  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches/{id} [put]
func (h *BranchHandler) Update(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	branchID := r.PathValue("branchId")
	if repositoryID == "" || branchID == "" {
		apierror.BadRequest("Repository ID and Branch ID are required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	var req UpdateBranchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := asset.UpdateBranchInput{
		IsProtected:            req.IsProtected,
		LastCommitSHA:          req.LastCommitSHA,
		LastCommitMessage:      req.LastCommitMessage,
		LastCommitAuthor:       req.LastCommitAuthor,
		LastCommitAuthorAvatar: req.LastCommitAuthorAvatar,
		ScanOnPush:             req.ScanOnPush,
		ScanOnPR:               req.ScanOnPR,
		KeepWhenInactive:       req.KeepWhenInactive,
		RetentionDays:          req.RetentionDays,
	}

	b, err := h.service.UpdateBranch(r.Context(), branchID, repositoryID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toBranchResponse(b))
}

// Delete handles DELETE /api/v1/repositories/{repository_id}/branches/{id}
// @Summary      Delete branch
// @Description  Deletes a branch
// @Tags         Branches
// @Security     BearerAuth
// @Param        repository_id path      string  true  "Repository ID"
// @Param        id            path      string  true  "Branch ID"
// @Success      204  "No Content"
// @Failure      400  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches/{id} [delete]
func (h *BranchHandler) Delete(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	branchID := r.PathValue("branchId")
	if repositoryID == "" || branchID == "" {
		apierror.BadRequest("Repository ID and Branch ID are required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	if err := h.service.DeleteBranch(r.Context(), branchID, repositoryID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// SetDefault handles PUT /api/v1/repositories/{repository_id}/branches/{id}/default
// @Summary      Set default branch
// @Description  Sets a branch as the default for a repository
// @Tags         Branches
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string  true  "Repository ID"
// @Param        id            path      string  true  "Branch ID"
// @Success      200  {object}  BranchResponse
// @Failure      400  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches/{id}/default [put]
func (h *BranchHandler) SetDefault(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	branchID := r.PathValue("branchId")
	if repositoryID == "" || branchID == "" {
		apierror.BadRequest("Repository ID and Branch ID are required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	b, err := h.service.SetDefaultBranch(r.Context(), branchID, repositoryID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toBranchResponse(b))
}

// GetDefault handles GET /api/v1/repositories/{repository_id}/branches/default
// @Summary      Get default branch
// @Description  Gets the default branch for a repository
// @Tags         Branches
// @Produce      json
// @Security     BearerAuth
// @Param        repository_id path      string  true  "Repository ID"
// @Success      200  {object}  BranchResponse
// @Failure      400  {object}  map[string]string
// @Failure      404  {object}  map[string]string
// @Router       /repositories/{repository_id}/branches/default [get]
func (h *BranchHandler) GetDefault(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	if repositoryID == "" {
		apierror.BadRequest("Repository ID is required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	b, err := h.service.GetDefaultBranch(r.Context(), repositoryID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toBranchResponse(b))
}

// Compare handles GET /api/v1/repositories/{repositoryId}/branches/compare
// Compares findings between two branches (base vs compare).
// Returns new findings (in compare but not in base), resolved (in base but not in compare), and common.
func (h *BranchHandler) Compare(w http.ResponseWriter, r *http.Request) {
	repositoryID := r.PathValue("repositoryId")
	if repositoryID == "" {
		apierror.BadRequest("Repository ID is required").WriteJSON(w)
		return
	}
	if !h.ensureRepoOwnedByTenant(w, r, repositoryID) {
		return
	}

	baseBranch := r.URL.Query().Get("base")
	compareBranch := r.URL.Query().Get("compare")
	if baseBranch == "" || compareBranch == "" {
		apierror.BadRequest("base and compare query parameters are required").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	result, err := h.service.CompareBranches(r.Context(), tenantID, repositoryID, baseBranch, compareBranch)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(result)
}

// Ensure middleware import is used
var _ = middleware.MustGetTenantID
