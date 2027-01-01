package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	relationshipdom "github.com/openctemio/openctem/server/pkg/domain/relationship"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// RelationshipSuggestionService handles relationship suggestion business logic.
type RelationshipSuggestionService struct {
	suggestionRepo relationshipdom.SuggestionRepository
	assetRepo      assetdom.Repository
	relRepo        assetdom.RelationshipRepository
	logger         *logger.Logger

	// Layer 2 data scope (nil = unrestricted). A suggestion names both of
	// its assets, so a scoped member sees and acts only on suggestions whose
	// source and target are both in scope.
	dataScope *datascope.Enforcer
}

// SetDataScope wires the Layer 2 data-scope enforcer.
func (s *RelationshipSuggestionService) SetDataScope(e *datascope.Enforcer) {
	s.dataScope = e
}

// getInScope fetches a suggestion and hides it (ErrNotFound) when
// either asset is outside the caller's data scope.
func (s *RelationshipSuggestionService) getInScope(ctx context.Context, tenantID, id shared.ID) (*relationshipdom.Suggestion, error) {
	suggestion, err := s.suggestionRepo.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if s.dataScope.AssertAsset(ctx, tenantID, suggestion.SourceAssetID()) != nil ||
		s.dataScope.AssertAsset(ctx, tenantID, suggestion.TargetAssetID()) != nil {
		return nil, fmt.Errorf("%w: suggestion not found", shared.ErrNotFound)
	}
	return suggestion, nil
}

// NewRelationshipSuggestionService creates a new RelationshipSuggestionService.
func NewRelationshipSuggestionService(
	suggestionRepo relationshipdom.SuggestionRepository,
	assetRepo assetdom.Repository,
	relRepo assetdom.RelationshipRepository,
	log *logger.Logger,
) *RelationshipSuggestionService {
	return &RelationshipSuggestionService{
		suggestionRepo: suggestionRepo,
		assetRepo:      assetRepo,
		relRepo:        relRepo,
		logger:         log.With("service", "relationship_suggestion"),
	}
}

// GenerateSuggestions analyzes assets and generates relationship suggestions.
// It creates suggestions for:
//   - Domain contains subdomain: contains relationship (parent → child)
//   - Domain/subdomain with resolved_ip -> IP address asset: resolves_to relationship
func (s *RelationshipSuggestionService) GenerateSuggestions(ctx context.Context, tenantID string) (int, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	// Generating reads every asset of the organization and replaces its
	// pending suggestions, so it is not something a scoped member may do.
	scope, err := s.dataScope.Resolve(ctx, parsedTenantID)
	if err != nil {
		return 0, fmt.Errorf("resolve data scope: %w", err)
	}
	if scope != nil {
		return 0, fmt.Errorf("%w: generating suggestions covers every asset of the organization", shared.ErrForbidden)
	}

	s.logger.Info("generating relationship suggestions", "tenant_id", tenantID)

	// Fetch all assets by type using pagination loop to handle large datasets.
	domains, err := s.fetchAllAssets(ctx, tenantID, assetdom.AssetTypeDomain)
	if err != nil {
		return 0, fmt.Errorf("failed to list domains: %w", err)
	}

	subdomains, err := s.fetchAllAssets(ctx, tenantID, assetdom.AssetTypeSubdomain)
	if err != nil {
		return 0, fmt.Errorf("failed to list subdomains: %w", err)
	}

	ips, err := s.fetchAllAssets(ctx, tenantID, assetdom.AssetTypeIPAddress)
	if err != nil {
		return 0, fmt.Errorf("failed to list IP addresses: %w", err)
	}

	// Build lookup maps
	domainMap := make(map[string]*assetdom.Asset, len(domains))
	for _, d := range domains {
		domainMap[d.Name()] = d
	}

	ipMap := make(map[string]*assetdom.Asset, len(ips))
	for _, ip := range ips {
		ipMap[ip.Name()] = ip
	}

	suggestions := make([]*relationshipdom.Suggestion, 0)

	// Generate domain contains subdomain suggestions (parent → child)
	for _, sub := range subdomains {
		parentDomain := findParentDomain(sub.Name(), domainMap)
		if parentDomain != nil {
			suggestion, suggErr := relationshipdom.NewSuggestion(
				parsedTenantID,
				parentDomain.ID(),
				sub.ID(),
				string(assetdom.RelTypeContains),
				fmt.Sprintf("Domain %s contains subdomain %s", parentDomain.Name(), sub.Name()),
				0.95,
			)
			if suggErr != nil {
				s.logger.Warn("failed to create member_of suggestion", "error", suggErr)
				continue
			}
			suggestions = append(suggestions, suggestion)
		}
	}

	// Generate resolves_to suggestions for domains/subdomains with resolved_ip
	allDNSAssets := make([]*assetdom.Asset, 0, len(domains)+len(subdomains))
	allDNSAssets = append(allDNSAssets, domains...)
	allDNSAssets = append(allDNSAssets, subdomains...)

	for _, dnsAsset := range allDNSAssets {
		resolvedIP := getResolvedIP(dnsAsset)
		if resolvedIP == "" {
			continue
		}

		ipAsset, found := ipMap[resolvedIP]
		if !found {
			continue
		}

		suggestion, suggErr := relationshipdom.NewSuggestion(
			parsedTenantID,
			dnsAsset.ID(),
			ipAsset.ID(),
			string(assetdom.RelTypeResolvesTo),
			fmt.Sprintf("%s resolves to IP %s", dnsAsset.Name(), resolvedIP),
			0.90,
		)
		if suggErr != nil {
			s.logger.Warn("failed to create resolves_to suggestion", "error", suggErr)
			continue
		}
		suggestions = append(suggestions, suggestion)
	}

	// Runs with no suggestions too: it removes the ones that no longer hold.
	created, err := s.suggestionRepo.ReplaceGenerated(ctx, parsedTenantID, generatedTypes(), suggestions)
	if err != nil {
		return 0, fmt.Errorf("failed to create suggestions: %w", err)
	}

	s.logger.Info("suggestions generated", "tenant_id", tenantID, "total", len(suggestions), "created", created)
	return created, nil
}

// generatedTypes are the relationship types GenerateSuggestions makes; it
// replaces no pending suggestion of any other type.
func generatedTypes() []string {
	return []string{string(assetdom.RelTypeContains), string(assetdom.RelTypeResolvesTo)}
}

// ListPending returns pending suggestions for a tenant, optionally filtered by search.
func (s *RelationshipSuggestionService) ListPending(ctx context.Context, tenantID string, search string, page pagination.Pagination) (pagination.Result[*relationshipdom.Suggestion], error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return pagination.Result[*relationshipdom.Suggestion]{}, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	scope, err := s.dataScope.Resolve(ctx, parsedTenantID)
	if err != nil {
		return pagination.Result[*relationshipdom.Suggestion]{}, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.suggestionRepo.ListPending(ctx, parsedTenantID, search, page, scope)
}

// ApproveBatch approves multiple suggestions by IDs.
// Returns (approved count, error). Returns error only if ALL items failed.
func (s *RelationshipSuggestionService) ApproveBatch(ctx context.Context, tenantID string, ids []string, reviewerID string) (int, error) {
	const maxBatchSize = 1000
	if len(ids) > maxBatchSize {
		return 0, fmt.Errorf("%w: batch size exceeds maximum of %d", shared.ErrValidation, maxBatchSize)
	}

	approved := 0
	for _, id := range ids {
		if err := s.Approve(ctx, tenantID, id, reviewerID); err != nil {
			s.logger.Warn("failed to approve suggestion in batch", "id", id, "error", err)
			continue
		}
		approved++
	}

	if approved == 0 && len(ids) > 0 {
		return 0, fmt.Errorf("failed to approve any of the %d suggestions", len(ids))
	}

	return approved, nil
}

// Approve approves a suggestion and creates the real relationship.
func (s *RelationshipSuggestionService) Approve(ctx context.Context, tenantID, suggestionID, reviewerID string) error {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	parsedSuggestionID, err := shared.IDFromString(suggestionID)
	if err != nil {
		return fmt.Errorf("%w: invalid suggestion ID", shared.ErrValidation)
	}
	parsedReviewerID, err := shared.IDFromString(reviewerID)
	if err != nil {
		return fmt.Errorf("%w: invalid reviewer ID", shared.ErrValidation)
	}

	suggestion, err := s.getInScope(ctx, parsedTenantID, parsedSuggestionID)
	if err != nil {
		return err
	}
	if suggestion.Status() != relationshipdom.SuggestionPending {
		return relationshipdom.ErrSuggestionNotPending
	}
	return s.approve(ctx, suggestion, parsedReviewerID, nil)
}

// approve checks the pair of asset types and then, in one transaction,
// creates the relationship and marks the suggestion approved. assets caches
// the loaded assets across a bulk approval (nil = no cache).
func (s *RelationshipSuggestionService) approve(ctx context.Context, suggestion *relationshipdom.Suggestion,
	reviewerID shared.ID, assets map[shared.ID]*assetdom.Asset) error {
	relType, err := assetdom.ParseRelationshipType(suggestion.RelationshipType())
	if err != nil {
		return fmt.Errorf("%w: invalid relationship type in suggestion", shared.ErrValidation)
	}
	if err := s.checkPair(ctx, suggestion, relType, assets); err != nil {
		return err
	}

	rel, err := assetdom.NewRelationship(
		suggestion.TenantID(),
		suggestion.SourceAssetID(),
		suggestion.TargetAssetID(),
		relType,
	)
	if err != nil {
		return fmt.Errorf("failed to create relationship from suggestion: %w", err)
	}
	rel.SetDescription(suggestion.Reason())
	// An approved suggestion is an INFERRED edge a human confirmed, not one
	// drawn by hand. NewRelationship defaults to manual/medium, which would
	// launder the inference away.
	_ = rel.SetDiscoveryMethod(assetdom.DiscoveryInferred)
	_ = rel.SetConfidence(confidenceFromScore(suggestion.Confidence()))

	suggestion.Approve(reviewerID)
	return s.suggestionRepo.ApproveWithRelationship(ctx, suggestion, rel)
}

// checkPair applies the rule of a relationship made by hand to a suggestion's
// two assets. Callers have already checked the data scope.
func (s *RelationshipSuggestionService) checkPair(ctx context.Context, suggestion *relationshipdom.Suggestion,
	relType assetdom.RelationshipType, cache map[shared.ID]*assetdom.Asset) error {
	load := func(id shared.ID) (*assetdom.Asset, error) {
		if a, ok := cache[id]; ok {
			return a, nil
		}
		a, err := s.assetRepo.GetByID(ctx, suggestion.TenantID(), id)
		if err != nil {
			return nil, fmt.Errorf("failed to load asset: %w", err)
		}
		if cache != nil {
			cache[id] = a
		}
		return a, nil
	}
	source, err := load(suggestion.SourceAssetID())
	if err != nil {
		return err
	}
	target, err := load(suggestion.TargetAssetID())
	if err != nil {
		return err
	}
	return checkRelationshipAllowed(relType, source, target)
}

// maxFailedNamed bounds the failed suggestions a bulk approval names.
const maxFailedNamed = 100

// FailedApproval is a suggestion a bulk approval could not apply. It is still
// pending.
type FailedApproval struct {
	ID               string
	SourceAssetName  string
	TargetAssetName  string
	RelationshipType string
	Error            string
}

// ApproveAllResult counts what a bulk approval did. Failed names at most
// maxFailedNamed of the FailedCount suggestions.
type ApproveAllResult struct {
	Approved    int
	FailedCount int
	Failed      []FailedApproval
}

// ApproveAll approves every pending suggestion the caller can see, each in its
// own transaction.
func (s *RelationshipSuggestionService) ApproveAll(ctx context.Context, tenantID, reviewerID string) (ApproveAllResult, error) {
	var result ApproveAllResult
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return result, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	parsedReviewerID, err := shared.IDFromString(reviewerID)
	if err != nil {
		return result, fmt.Errorf("%w: invalid reviewer ID", shared.ErrValidation)
	}

	scope, err := s.dataScope.Resolve(ctx, parsedTenantID)
	if err != nil {
		return result, fmt.Errorf("resolve data scope: %w", err)
	}
	pending, err := s.suggestionRepo.AllPending(ctx, parsedTenantID, scope)
	if err != nil {
		return result, fmt.Errorf("failed to list pending suggestions: %w", err)
	}

	assets := make(map[shared.ID]*assetdom.Asset)
	for _, suggestion := range pending {
		err := s.approve(ctx, suggestion, parsedReviewerID, assets)
		switch {
		case err == nil:
			result.Approved++
		case errors.Is(err, relationshipdom.ErrSuggestionNotPending):
			// Decided by someone else in the meantime.
		default:
			s.logger.Warn("failed to approve suggestion", "suggestion_id", suggestion.ID().String(), "error", logger.SanitizeError(err))
			result.FailedCount++
			if len(result.Failed) < maxFailedNamed {
				result.Failed = append(result.Failed, FailedApproval{
					ID:               suggestion.ID().String(),
					SourceAssetName:  suggestion.SourceAssetName(),
					TargetAssetName:  suggestion.TargetAssetName(),
					RelationshipType: suggestion.RelationshipType(),
					Error:            approvalFailure(err),
				})
			}
		}
	}

	s.logger.Info("bulk approved suggestions", "tenant_id", tenantID, "approved", result.Approved, "failed", result.FailedCount)
	return result, nil
}

// approvalFailure is the reason a user is shown: a refused pair says why, any
// other failure stays in the log.
func approvalFailure(err error) string {
	if errors.Is(err, shared.ErrValidation) {
		return "this relationship type is not allowed between these two assets"
	}
	return "the relationship could not be created"
}

// UpdateRelationshipType changes the relationship type of a pending suggestion
// and returns the type it had.
func (s *RelationshipSuggestionService) UpdateRelationshipType(ctx context.Context, tenantID, suggestionID, relType, reviewerID string) (string, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return "", fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	parsedSuggestionID, err := shared.IDFromString(suggestionID)
	if err != nil {
		return "", fmt.Errorf("%w: invalid suggestion ID", shared.ErrValidation)
	}
	parsedReviewerID, err := shared.IDFromString(reviewerID)
	if err != nil {
		return "", fmt.Errorf("%w: invalid reviewer ID", shared.ErrValidation)
	}
	if relType == "" {
		return "", fmt.Errorf("%w: relationship type is required", shared.ErrValidation)
	}
	parsedType, err := assetdom.ParseRelationshipType(relType)
	if err != nil {
		return "", fmt.Errorf("%w: invalid relationship type: %s", shared.ErrValidation, relType)
	}
	suggestion, err := s.getInScope(ctx, parsedTenantID, parsedSuggestionID)
	if err != nil {
		return "", err
	}
	if suggestion.Status() != relationshipdom.SuggestionPending {
		return "", relationshipdom.ErrSuggestionNotPending
	}
	if err := s.checkPair(ctx, suggestion, parsedType, nil); err != nil {
		return "", err
	}

	err = s.suggestionRepo.UpdateRelationshipType(ctx, parsedTenantID, parsedSuggestionID, string(parsedType), parsedReviewerID)
	if err != nil {
		return "", err
	}
	return suggestion.RelationshipType(), nil
}

// Dismiss marks a suggestion as dismissed.
func (s *RelationshipSuggestionService) Dismiss(ctx context.Context, tenantID, suggestionID, reviewerID string) error {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}
	parsedSuggestionID, err := shared.IDFromString(suggestionID)
	if err != nil {
		return fmt.Errorf("%w: invalid suggestion ID", shared.ErrValidation)
	}
	parsedReviewerID, err := shared.IDFromString(reviewerID)
	if err != nil {
		return fmt.Errorf("%w: invalid reviewer ID", shared.ErrValidation)
	}

	suggestion, err := s.getInScope(ctx, parsedTenantID, parsedSuggestionID)
	if err != nil {
		return err
	}

	if suggestion.Status() != relationshipdom.SuggestionPending {
		return relationshipdom.ErrSuggestionNotPending
	}

	suggestion.Dismiss(parsedReviewerID)
	return s.suggestionRepo.UpdateStatus(ctx, suggestion)
}

// CountPending returns the number of pending suggestions for a tenant.
func (s *RelationshipSuggestionService) CountPending(ctx context.Context, tenantID string) (int64, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid tenant ID", shared.ErrValidation)
	}

	scope, err := s.dataScope.Resolve(ctx, parsedTenantID)
	if err != nil {
		return 0, fmt.Errorf("resolve data scope: %w", err)
	}
	return s.suggestionRepo.CountPending(ctx, parsedTenantID, scope)
}

// =============================================================================
// Helpers
// =============================================================================

// findParentDomain extracts the parent domain from a subdomain name and looks it up.
// Example: "api.example.com" -> look for "example.com" in the map.
func findParentDomain(subdomainName string, domainMap map[string]*assetdom.Asset) *assetdom.Asset {
	parts := strings.SplitN(subdomainName, ".", 2)
	if len(parts) < 2 {
		return nil
	}
	parentName := parts[1]

	// Direct lookup
	if parent, ok := domainMap[parentName]; ok {
		return parent
	}

	// Try further up the hierarchy (e.g., "a.b.example.com" -> "b.example.com" -> "example.com")
	for {
		parts = strings.SplitN(parentName, ".", 2)
		if len(parts) < 2 {
			break
		}
		parentName = parts[1]
		if parent, ok := domainMap[parentName]; ok {
			return parent
		}
	}

	return nil
}

// getResolvedIP returns the first address a domain resolves to
// (ip_addresses and its synonyms), or "".
func getResolvedIP(a *assetdom.Asset) string {
	if ips := assetdom.IPAddresses(a.Properties()); len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// fetchAllAssets retrieves all assets of a given type for a tenant, paginating through all pages.
// This prevents the LIMIT 100 cap from silently truncating large datasets.
func (s *RelationshipSuggestionService) fetchAllAssets(ctx context.Context, tenantID string, assetType assetdom.AssetType) ([]*assetdom.Asset, error) {
	filter := assetdom.Filter{
		TenantID: &tenantID,
		Types:    []assetdom.AssetType{assetType},
	}
	return assetdom.ListAll(ctx, s.assetRepo, filter, 1000)
}

// confidenceFromScore maps a suggestion's numeric confidence (0..1) to the
// relationship confidence enum. Live suggestions sit at 0.90-0.95; the
// thresholds keep those "high" rather than laundering them to the medium
// default.
func confidenceFromScore(score float64) assetdom.RelationshipConfidence {
	switch {
	case score >= 0.8:
		return assetdom.ConfidenceHigh
	case score >= 0.5:
		return assetdom.ConfidenceMedium
	default:
		return assetdom.ConfidenceLow
	}
}
