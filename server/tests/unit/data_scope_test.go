package unit

import (
	"context"
	"errors"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// =============================================================================
// Mock AccessControl Repository
// =============================================================================

// mockAccessControlRepo implements accesscontrol.Repository for testing data scope.
type mockAccessControlRepo struct {
	// CanAccessAsset behavior
	canAccessResult bool
	canAccessErr    error
	canAccessCalls  int

	// Track call parameters
	lastUserID  shared.ID
	lastAssetID shared.ID
}

func (m *mockAccessControlRepo) CanAccessAsset(_ context.Context, userID, assetID shared.ID) (bool, error) {
	m.canAccessCalls++
	m.lastUserID = userID
	m.lastAssetID = assetID
	return m.canAccessResult, m.canAccessErr
}

// Stub remaining interface methods (not used in data scope tests)
func (m *mockAccessControlRepo) CreateAssetOwner(_ context.Context, _ *accesscontrol.AssetOwner) error {
	return nil
}

func (m *mockAccessControlRepo) IsGroupInTenant(_ context.Context, _, _ shared.ID) (bool, error) {
	return true, nil
}

func (m *mockAccessControlRepo) IsUserInTenant(_ context.Context, _, _ shared.ID) (bool, error) {
	return true, nil
}
func (m *mockAccessControlRepo) GetAssetOwner(_ context.Context, _, _ shared.ID) (*accesscontrol.AssetOwner, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) UpdateAssetOwner(_ context.Context, _ *accesscontrol.AssetOwner) error {
	return nil
}
func (m *mockAccessControlRepo) DeleteAssetOwner(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) ListAssetOwners(_ context.Context, _ shared.ID) ([]*accesscontrol.AssetOwner, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListAssetsByGroup(_ context.Context, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListGroupsByAsset(_ context.Context, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CountAssetOwners(_ context.Context, _ shared.ID) (int64, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) CountAssetsByGroups(_ context.Context, _ []shared.ID, _ *shared.DataScope) (map[shared.ID]int, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListAssetOwnersByGroupWithDetails(_ context.Context, _ shared.ID, _ *shared.DataScope, _, _ int) ([]*accesscontrol.AssetOwnerWithAsset, int64, error) {
	return nil, 0, nil
}
func (m *mockAccessControlRepo) HasPrimaryOwner(_ context.Context, _ shared.ID) (bool, error) {
	return false, nil
}
func (m *mockAccessControlRepo) ListAccessibleAssets(_ context.Context, _, _ shared.ID, _, _ int) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) GetUserAssetAccess(_ context.Context, _, _ shared.ID) (*accesscontrol.UserAssetAccess, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CreateAssignmentRule(_ context.Context, _ *accesscontrol.AssignmentRule) error {
	return nil
}
func (m *mockAccessControlRepo) GetAssignmentRule(_ context.Context, _, _ shared.ID) (*accesscontrol.AssignmentRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) UpdateAssignmentRule(_ context.Context, _ shared.ID, _ *accesscontrol.AssignmentRule) error {
	return nil
}
func (m *mockAccessControlRepo) DeleteAssignmentRule(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) ListAssignmentRules(_ context.Context, _ shared.ID, _ accesscontrol.AssignmentRuleFilter) ([]*accesscontrol.AssignmentRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CountAssignmentRules(_ context.Context, _ shared.ID, _ accesscontrol.AssignmentRuleFilter) (int64, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) ListActiveRulesByPriority(_ context.Context, _ shared.ID) ([]*accesscontrol.AssignmentRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) BulkCreateAssetOwners(_ context.Context, _ []*accesscontrol.AssetOwner) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) RefreshUserAccessibleAssetsForTenant(_ context.Context, _ shared.ID) error {
	return nil
}

func (m *mockAccessControlRepo) ListAssetIDsByScopeRule(_ context.Context, _, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}

func (m *mockAccessControlRepo) RefreshUserAccessibleAssets(_ context.Context) error {
	return nil
}
func (m *mockAccessControlRepo) RefreshAccessForAssetAssign(_ context.Context, _, _ shared.ID, _ string) error {
	return nil
}
func (m *mockAccessControlRepo) RefreshAccessForAssetUnassign(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) RefreshAccessForMemberAdd(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) RefreshAccessForMemberRemove(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) CreateScopeRule(_ context.Context, _ *accesscontrol.ScopeRule) error {
	return nil
}
func (m *mockAccessControlRepo) GetScopeRule(_ context.Context, _, _ shared.ID) (*accesscontrol.ScopeRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) UpdateScopeRule(_ context.Context, _ shared.ID, _ *accesscontrol.ScopeRule) error {
	return nil
}
func (m *mockAccessControlRepo) DeleteScopeRule(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) ListScopeRules(_ context.Context, _, _ shared.ID, _ accesscontrol.ScopeRuleFilter) ([]*accesscontrol.ScopeRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CountScopeRules(_ context.Context, _, _ shared.ID, _ accesscontrol.ScopeRuleFilter) (int64, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) ListActiveScopeRulesByTenant(_ context.Context, _ shared.ID) ([]*accesscontrol.ScopeRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListActiveScopeRulesByGroup(_ context.Context, _, _ shared.ID) ([]*accesscontrol.ScopeRule, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CreateAssetOwnerWithSource(_ context.Context, _ *accesscontrol.AssetOwner, _ string, _ *shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) BulkCreateAssetOwnersWithSource(_ context.Context, _ []*accesscontrol.AssetOwner, _ string, _ *shared.ID) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) DeleteAutoAssignedByRule(_ context.Context, _, _ shared.ID) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) DeleteAutoAssignedForAsset(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) BulkDeleteAutoAssignedForAssets(_ context.Context, _ []shared.ID, _ shared.ID) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) ListAutoAssignedAssets(_ context.Context, _, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListAutoAssignedGroupsForAsset(_ context.Context, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) DeleteScopeRuleWithCleanup(_ context.Context, _, _ shared.ID) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) FindAssetsByTagMatch(_ context.Context, _ shared.ID, _ []string, _ accesscontrol.MatchLogic) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) FindAssetsByAssetGroupMatch(_ context.Context, _ shared.ID, _ []shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) BulkCreateFindingGroupAssignments(_ context.Context, _ []*accesscontrol.FindingGroupAssignment) (int, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) ListFindingGroupAssignments(_ context.Context, _, _ shared.ID) ([]*accesscontrol.FindingGroupAssignment, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) CountFindingsByGroupFromRules(_ context.Context, _, _ shared.ID) (int64, error) {
	return 0, nil
}
func (m *mockAccessControlRepo) GetAssetOwnerByID(_ context.Context, _ shared.ID) (*accesscontrol.AssetOwner, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) GetAssetOwnerByUser(_ context.Context, _, _ shared.ID) (*accesscontrol.AssetOwner, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) DeleteAssetOwnerByID(_ context.Context, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) DeleteAssetOwnerByUser(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) ListAssetOwnersWithNames(_ context.Context, _, _ shared.ID) ([]*accesscontrol.AssetOwnerWithNames, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) GetPrimaryOwnerBrief(_ context.Context, _, _ shared.ID) (*accesscontrol.OwnerBrief, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) RefreshAccessForDirectOwnerAdd(_ context.Context, _, _ shared.ID, _ string) error {
	return nil
}
func (m *mockAccessControlRepo) RefreshAccessForDirectOwnerRemove(_ context.Context, _, _ shared.ID) error {
	return nil
}
func (m *mockAccessControlRepo) GetPrimaryOwnersByAssetIDs(_ context.Context, _ shared.ID, _ []shared.ID) (map[string]*accesscontrol.OwnerBrief, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListTenantsWithActiveScopeRules(_ context.Context) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListGroupsWithActiveScopeRules(_ context.Context, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}
func (m *mockAccessControlRepo) ListGroupsWithAssetGroupMatchRule(_ context.Context, _, _ shared.ID) ([]shared.ID, error) {
	return nil, nil
}

// =============================================================================
// Mock Finding Repository (for VulnerabilityService data scope tests)
// =============================================================================

// mockFindingRepoForScope implements vulnerability.FindingRepository for scope tests.
type mockFindingRepoForScope struct {
	stubFindingRepo // embed the full stub

	// Override GetByID
	findingByID    *vulnerability.Finding
	findingByIDErr error

	// Override GetStats
	statsResult *vulnerability.FindingStats
	statsErr    error

	// Track calls
	getStatsCalls         int
	getStatsDataScopeUser *shared.ID
}

func (m *mockFindingRepoForScope) GetByID(_ context.Context, _, _ shared.ID) (*vulnerability.Finding, error) {
	return m.findingByID, m.findingByIDErr
}

func (m *mockFindingRepoForScope) GetStats(_ context.Context, _ shared.ID, dataScopeUserID *shared.ID, _ vulnerability.FindingStatsFilter) (*vulnerability.FindingStats, error) {
	m.getStatsCalls++
	m.getStatsDataScopeUser = dataScopeUserID
	return m.statsResult, m.statsErr
}

// =============================================================================
// Helper: create test asset via service
// =============================================================================

func createTestAsset(t *testing.T, svc *assetapp.AssetService, tenantID string) (string, string) {
	t.Helper()
	input := assetapp.CreateAssetInput{
		TenantID:    tenantID,
		Name:        "Test Asset " + shared.NewID().String()[28:],
		Type:        "host",
		Criticality: "high",
	}
	a, err := svc.CreateAsset(context.Background(), input)
	if err != nil {
		t.Fatalf("failed to create test asset: %v", err)
	}
	return a.ID().String(), tenantID
}

// =============================================================================
// AssetService.GetAssetInCallerScope Tests (the one by-id asset reader)
// =============================================================================

// hidingRows is scopeRowsFromMock with private program assets: hidden are
// the assets of a private program the caller is not a member of.
type hidingRows struct {
	scopeRowsFromMock
	hidden map[shared.ID]bool
}

func (h hidingRows) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return len(h.hidden) > 0, nil
}

func (h hidingRows) AssetIDsVisible(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	var out []shared.ID
	for _, id := range ids {
		if !h.hidden[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

func scopedAssetService(t *testing.T, repo datascope.Repository, caller datascope.Caller) (*assetapp.AssetService, string, string) {
	t.Helper()
	svc, _ := newTestService()
	tenantID := shared.NewID().String()
	assetID, _ := createTestAsset(t, svc, tenantID)
	svc.SetDataScope(datascope.New(repo, func(context.Context) datascope.Caller { return caller }, logger.NewNop()))
	return svc, tenantID, assetID
}

func TestGetAssetInCallerScope_AdminSeesOrdinaryAsset(t *testing.T) {
	acRepo := &mockAccessControlRepo{}
	svc, tenantID, assetID := scopedAssetService(t, scopeRowsFromMock{acRepo},
		datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true})
	a, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID)
	if err != nil || a == nil {
		t.Fatalf("admin should read the asset: %v", err)
	}
	if acRepo.canAccessCalls != 0 {
		t.Errorf("admin read scope rows %d times", acRepo.canAccessCalls)
	}
}

// An administrator is not a member of every private program: its assets
// answer 404 to them like any asset outside a scope (RFC-065 §15.3).
func TestGetAssetInCallerScope_AdminPrivateProgramAsset_NotFound(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()
	assetID, _ := createTestAsset(t, svc, tenantID)
	aid, _ := shared.IDFromString(assetID)
	svc.SetDataScope(datascope.New(hidingRows{scopeRowsFromMock{&mockAccessControlRepo{}}, map[shared.ID]bool{aid: true}},
		func(context.Context) datascope.Caller {
			return datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true}
		}, logger.NewNop()))
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("admin read a hidden program asset: err = %v, want ErrNotFound", err)
	}
}

// The organization owner sees private program assets.
func TestGetAssetInCallerScope_OwnerSeesPrivateProgramAsset(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()
	assetID, _ := createTestAsset(t, svc, tenantID)
	aid, _ := shared.IDFromString(assetID)
	svc.SetDataScope(datascope.New(hidingRows{scopeRowsFromMock{&mockAccessControlRepo{}}, map[shared.ID]bool{aid: true}},
		func(context.Context) datascope.Caller {
			return datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true, IsOwner: true}
		}, logger.NewNop()))
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); err != nil {
		t.Fatalf("owner: %v", err)
	}
}

// A member with no scope row sees nothing (owner decision D2, research doc
// 15 L-04): there is no "see everything" mode, whatever the organization.
func TestGetAssetInCallerScope_Member_NoScopeRow_NotFound(t *testing.T) {
	acRepo := &mockAccessControlRepo{canAccessResult: false}
	svc, tenantID, assetID := scopedAssetService(t, scopeRowsFromMock{acRepo}, datascope.Caller{UserID: shared.NewID().String()})
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("member without scope row: err = %v, want ErrNotFound (404, never 403)", err)
	}
	if acRepo.canAccessCalls != 1 {
		t.Errorf("expected 1 scope check, got %d", acRepo.canAccessCalls)
	}
}

func TestGetAssetInCallerScope_Member_InScope(t *testing.T) {
	acRepo := &mockAccessControlRepo{canAccessResult: true}
	svc, tenantID, assetID := scopedAssetService(t, scopeRowsFromMock{acRepo}, datascope.Caller{UserID: shared.NewID().String()})
	a, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID)
	if err != nil || a == nil {
		t.Fatalf("member in scope: %v", err)
	}
}

func TestGetAssetInCallerScope_Member_CheckError_FailClosed(t *testing.T) {
	acRepo := &mockAccessControlRepo{canAccessErr: errors.New("db connection failed")}
	svc, tenantID, assetID := scopedAssetService(t, scopeRowsFromMock{acRepo}, datascope.Caller{UserID: shared.NewID().String()})
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("check error: err = %v, want ErrNotFound", err)
	}
}

func TestGetAssetInCallerScope_InvalidUserID_FailClosed(t *testing.T) {
	acRepo := &mockAccessControlRepo{canAccessResult: true}
	svc, tenantID, assetID := scopedAssetService(t, scopeRowsFromMock{acRepo}, datascope.Caller{UserID: "not-a-uuid"})
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("invalid user: err = %v, want ErrNotFound", err)
	}
}

// A service without an enforcer refuses instead of reading unscoped.
func TestGetAssetInCallerScope_NoEnforcer_FailClosed(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()
	assetID, _ := createTestAsset(t, svc, tenantID)
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, assetID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("unwired enforcer: err = %v, want ErrNotFound", err)
	}
}

func TestGetAssetInCallerScope_AssetNotFound(t *testing.T) {
	acRepo := &mockAccessControlRepo{canAccessResult: true}
	svc, tenantID, _ := scopedAssetService(t, scopeRowsFromMock{acRepo}, datascope.Caller{UserID: shared.NewID().String()})
	if _, err := svc.GetAssetInCallerScope(context.Background(), tenantID, shared.NewID().String()); err == nil {
		t.Fatal("expected error for non-existent asset")
	}
	if acRepo.canAccessCalls != 0 {
		t.Errorf("expected 0 scope calls for a missing asset, got %d", acRepo.canAccessCalls)
	}
}

// =============================================================================
// AssetService.ListAssets Data Scope Tests
// =============================================================================

func TestListAssets_Admin_NoDataScopeFilter(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()

	// Create some test assets with unique names
	for _, name := range []string{"Server-Alpha", "Server-Beta", "Server-Gamma"} {
		input := assetapp.CreateAssetInput{
			TenantID:    tenantID,
			Name:        name,
			Type:        "host",
			Criticality: "high",
		}
		_, err := svc.CreateAsset(context.Background(), input)
		if err != nil {
			t.Fatalf("failed to create asset %s: %v", name, err)
		}
	}

	input := assetapp.ListAssetsInput{
		TenantID:     tenantID,
		Page:         1,
		PerPage:      10,
		IsAdmin:      true,
		ActingUserID: shared.NewID().String(),
	}

	result, err := svc.ListAssets(context.Background(), input)
	if err != nil {
		t.Fatalf("admin list should work, got error: %v", err)
	}
	if len(result.Data) != 3 {
		t.Errorf("admin should see all 3 assets, got %d", len(result.Data))
	}
}

func TestListAssets_NonAdmin_WithUserID(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()
	userID := shared.NewID()

	createTestAsset(t, svc, tenantID)

	// The DataScopeUserID is set on the filter and passed to the repository.
	// Since MockAssetRepository doesn't filter by DataScopeUserID, we can only
	// verify the service doesn't error out. Real filtering is tested at the repo level.
	input := assetapp.ListAssetsInput{
		TenantID:     tenantID,
		Page:         1,
		PerPage:      10,
		IsAdmin:      false,
		ActingUserID: userID.String(),
	}

	_, err := svc.ListAssets(context.Background(), input)
	if err != nil {
		t.Fatalf("non-admin list should work, got error: %v", err)
	}
}

func TestListAssets_NonAdmin_EmptyUserID(t *testing.T) {
	svc, _ := newTestService()
	tenantID := shared.NewID().String()

	createTestAsset(t, svc, tenantID)

	input := assetapp.ListAssetsInput{
		TenantID:     tenantID,
		Page:         1,
		PerPage:      10,
		IsAdmin:      false,
		ActingUserID: "", // no person: the repository is asked for nobody's assets
	}

	_, err := svc.ListAssets(context.Background(), input)
	if err != nil {
		t.Fatalf("empty user ID list should work, got error: %v", err)
	}
}

// =============================================================================
// VulnerabilityService.GetFindingWithScope Tests
// =============================================================================

func newTestVulnService(findingRepo vulnerability.FindingRepository) *findingapp.VulnerabilityService {
	log := logger.NewNop()
	svc := findingapp.NewVulnerabilityService(nil, findingRepo, log)
	return svc
}

func TestGetFindingWithScope_AdminBypass(t *testing.T) {
	tenantID := shared.NewID()
	assetID := shared.NewID()
	findingID := shared.NewID()

	finding, err := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceSAST, "test-tool", vulnerability.SeverityHigh, "Test finding")
	if err != nil {
		t.Fatalf("failed to create finding: %v", err)
	}

	findingRepo := &mockFindingRepoForScope{findingByID: finding}
	svc := newTestVulnService(findingRepo)

	acRepo := &mockAccessControlRepo{}
	svc.SetAccessControlRepository(acRepo)

	// Admin bypasses scope check - note: findingID won't match but the mock returns any finding
	f, err := svc.GetFindingWithScope(context.Background(), tenantID.String(), findingID.String(), shared.NewID().String(), true)
	if err != nil {
		t.Fatalf("admin should access finding, got error: %v", err)
	}
	if f == nil {
		t.Fatal("expected finding, got nil")
	}

	if acRepo.canAccessCalls != 0 {
		t.Errorf("expected 0 scope calls for admin, got %d", acRepo.canAccessCalls)
	}
}

// No scope row means no finding (owner decision D2): 404, never 403.
func TestGetFindingWithScope_NonAdmin_NoScopeRow_NotFound(t *testing.T) {
	tenantID := shared.NewID()
	assetID := shared.NewID()
	findingID := shared.NewID()

	finding, _ := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceSAST, "test-tool", vulnerability.SeverityHigh, "Test finding")

	findingRepo := &mockFindingRepoForScope{findingByID: finding}
	svc := newTestVulnService(findingRepo)

	acRepo := &mockAccessControlRepo{canAccessResult: false} // no scope row at all
	svc.SetAccessControlRepository(acRepo)
	svc.SetDataScope(datascope.New(scopeRowsFromMock{acRepo}, nil, logger.NewNop()))

	_, err := svc.GetFindingWithScope(context.Background(), tenantID.String(), findingID.String(), shared.NewID().String(), false)
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("member without scope row: err = %v, want ErrNotFound", err)
	}
	if acRepo.canAccessCalls != 1 {
		t.Errorf("expected 1 CanAccessAsset call, got %d", acRepo.canAccessCalls)
	}
}

func TestGetFindingWithScope_NonAdmin_HasScope_CanAccess(t *testing.T) {
	tenantID := shared.NewID()
	assetID := shared.NewID()
	findingID := shared.NewID()

	finding, _ := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceSAST, "test-tool", vulnerability.SeverityHigh, "Test finding")

	findingRepo := &mockFindingRepoForScope{findingByID: finding}
	svc := newTestVulnService(findingRepo)

	acRepo := &mockAccessControlRepo{
		canAccessResult: true, // user can access this asset
	}
	svc.SetAccessControlRepository(acRepo)
	svc.SetDataScope(datascope.New(scopeRowsFromMock{acRepo}, nil, logger.NewNop()))

	f, err := svc.GetFindingWithScope(context.Background(), tenantID.String(), findingID.String(), shared.NewID().String(), false)
	if err != nil {
		t.Fatalf("non-admin with access should see finding, got error: %v", err)
	}
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
}

func TestGetFindingWithScope_NonAdmin_HasScope_Denied(t *testing.T) {
	tenantID := shared.NewID()
	assetID := shared.NewID()
	findingID := shared.NewID()

	finding, _ := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceSAST, "test-tool", vulnerability.SeverityHigh, "Test finding")

	findingRepo := &mockFindingRepoForScope{findingByID: finding}
	svc := newTestVulnService(findingRepo)

	acRepo := &mockAccessControlRepo{
		canAccessResult: false, // access denied
	}
	svc.SetAccessControlRepository(acRepo)
	svc.SetDataScope(datascope.New(scopeRowsFromMock{acRepo}, nil, logger.NewNop()))

	_, err := svc.GetFindingWithScope(context.Background(), tenantID.String(), findingID.String(), shared.NewID().String(), false)
	if err == nil {
		t.Fatal("expected error for denied access")
	}
	if !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestGetFindingWithScope_NonAdmin_AccessCheckError_FailClosed(t *testing.T) {
	tenantID := shared.NewID()
	assetID := shared.NewID()
	findingID := shared.NewID()

	finding, _ := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceSAST, "test-tool", vulnerability.SeverityHigh, "Test finding")

	findingRepo := &mockFindingRepoForScope{findingByID: finding}
	svc := newTestVulnService(findingRepo)

	acRepo := &mockAccessControlRepo{
		canAccessErr: errors.New("db error"),
	}
	svc.SetAccessControlRepository(acRepo)
	svc.SetDataScope(datascope.New(scopeRowsFromMock{acRepo}, nil, logger.NewNop()))

	_, err := svc.GetFindingWithScope(context.Background(), tenantID.String(), findingID.String(), shared.NewID().String(), false)
	if err == nil {
		t.Fatal("expected error on access check failure (fail-closed)")
	}
	if !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("expected ErrNotFound on access error, got %v", err)
	}
}

// =============================================================================
// VulnerabilityService.GetFindingStatsWithScope Tests
// =============================================================================

func TestGetFindingStatsWithScope_Admin_NoDataScope(t *testing.T) {
	stats := vulnerability.NewFindingStats()
	stats.Total = 42

	findingRepo := &mockFindingRepoForScope{statsResult: stats}
	svc := newTestVulnService(findingRepo)

	result, err := svc.GetFindingStatsWithScope(context.Background(), findingapp.GetFindingStatsInput{
		TenantID:     shared.NewID().String(),
		ActingUserID: shared.NewID().String(),
		IsAdmin:      true,
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if result.Total != 42 {
		t.Errorf("expected total 42, got %d", result.Total)
	}

	// dataScopeUserID should be nil for admin
	if findingRepo.getStatsDataScopeUser != nil {
		t.Error("expected nil dataScopeUserID for admin")
	}
}

func TestGetFindingStatsWithScope_NonAdmin_WithUserID(t *testing.T) {
	stats := vulnerability.NewFindingStats()
	stats.Total = 10

	findingRepo := &mockFindingRepoForScope{statsResult: stats}
	svc := newTestVulnService(findingRepo)
	userID := shared.NewID()

	result, err := svc.GetFindingStatsWithScope(context.Background(), findingapp.GetFindingStatsInput{
		TenantID:     shared.NewID().String(),
		ActingUserID: userID.String(),
		IsAdmin:      false,
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if result.Total != 10 {
		t.Errorf("expected total 10, got %d", result.Total)
	}

	// dataScopeUserID should be set for non-admin
	if findingRepo.getStatsDataScopeUser == nil {
		t.Fatal("expected dataScopeUserID to be set for non-admin")
	}
	if *findingRepo.getStatsDataScopeUser != userID {
		t.Errorf("expected dataScopeUserID %s, got %s", userID, *findingRepo.getStatsDataScopeUser)
	}
}

func TestGetFindingStatsWithScope_NonAdmin_EmptyUserID(t *testing.T) {
	stats := vulnerability.NewFindingStats()
	findingRepo := &mockFindingRepoForScope{statsResult: stats}
	svc := newTestVulnService(findingRepo)

	_, err := svc.GetFindingStatsWithScope(context.Background(), findingapp.GetFindingStatsInput{
		TenantID:     shared.NewID().String(),
		ActingUserID: "", // empty
		IsAdmin:      false,
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	// dataScopeUserID should be nil (empty user ID)
	if findingRepo.getStatsDataScopeUser != nil {
		t.Error("expected nil dataScopeUserID for empty user ID")
	}
}

// A member's stats are always counted under their scope (a member with no
// scope row counts nothing in SQL), and an acting user that does not parse
// is refused instead of falling through to the tenant-wide counts.
func TestGetFindingStatsWithScope_Member_AlwaysScoped(t *testing.T) {
	stats := vulnerability.NewFindingStats()
	stats.Total = 42
	findingRepo := &mockFindingRepoForScope{statsResult: stats}
	svc := newTestVulnService(findingRepo)
	user := shared.NewID()

	if _, err := svc.GetFindingStatsWithScope(context.Background(), findingapp.GetFindingStatsInput{
		TenantID:     shared.NewID().String(),
		ActingUserID: user.String(),
	}); err != nil {
		t.Fatal(err)
	}
	if findingRepo.getStatsDataScopeUser == nil || *findingRepo.getStatsDataScopeUser != user {
		t.Fatalf("member stats ran unscoped: dataScopeUserID = %v, want %s", findingRepo.getStatsDataScopeUser, user)
	}

	findingRepo.getStatsDataScopeUser = nil
	result, err := svc.GetFindingStatsWithScope(context.Background(), findingapp.GetFindingStatsInput{
		TenantID:     shared.NewID().String(),
		ActingUserID: "not-a-uuid",
	})
	if err == nil {
		t.Fatalf("unparseable acting user: expected an error, got stats total %d", result.Total)
	}
}

func TestGetFindingStats_BackwardCompat(t *testing.T) {
	stats := vulnerability.NewFindingStats()
	stats.Total = 99

	findingRepo := &mockFindingRepoForScope{statsResult: stats}
	svc := newTestVulnService(findingRepo)

	// GetFindingStats (old API) should delegate with isAdmin=true
	result, err := svc.GetFindingStats(context.Background(), shared.NewID().String())
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if result.Total != 99 {
		t.Errorf("expected total 99, got %d", result.Total)
	}

	// Should pass nil dataScopeUserID (admin mode)
	if findingRepo.getStatsDataScopeUser != nil {
		t.Error("expected nil dataScopeUserID for backward compat GetFindingStats")
	}
}

// =============================================================================
// Filter Builder Tests
// =============================================================================

func TestAssetFilter_WithDataScopeUserID(t *testing.T) {
	userID := shared.NewID()
	f := asset.NewFilter().WithDataScopeUserID(userID)

	if f.DataScopeUserID == nil {
		t.Fatal("expected DataScopeUserID to be set")
	}
	if *f.DataScopeUserID != userID {
		t.Errorf("expected %s, got %s", userID, *f.DataScopeUserID)
	}
}

func TestAssetFilter_IsEmpty_WithDataScope(t *testing.T) {
	f := asset.NewFilter()
	if !f.IsEmpty() {
		t.Error("new filter should be empty")
	}

	userID := shared.NewID()
	f = f.WithDataScopeUserID(userID)
	if f.IsEmpty() {
		t.Error("filter with DataScopeUserID should not be empty")
	}
}

func TestFindingFilter_WithDataScopeUserID(t *testing.T) {
	userID := shared.NewID()
	tenantID := shared.NewID()
	f := vulnerability.NewFindingFilter().WithTenantID(tenantID).WithDataScopeUserID(userID)

	if f.DataScopeUserID == nil {
		t.Fatal("expected DataScopeUserID to be set")
	}
	if *f.DataScopeUserID != userID {
		t.Errorf("expected %s, got %s", userID, *f.DataScopeUserID)
	}
}

func (m *mockAccessControlRepo) BatchListFindingGroupIDs(_ context.Context, _ shared.ID, _ []shared.ID) (map[shared.ID][]shared.ID, error) {
	return make(map[shared.ID][]shared.ID), nil
}

func (m *mockFindingRepoForScope) ListFindingGroups(_ context.Context, _ shared.ID, _ string, _ vulnerability.FindingFilter, _ pagination.Pagination) (pagination.Result[*vulnerability.FindingGroup], error) {
	return pagination.Result[*vulnerability.FindingGroup]{}, nil
}

func (m *mockFindingRepoForScope) BulkUpdateStatusByFilter(_ context.Context, _ shared.ID, _ vulnerability.FindingFilter, _ vulnerability.FindingStatus, _ string, _ *shared.ID, _ vulnerability.Closure) (int64, error) {
	return 0, nil
}

func (m *mockFindingRepoForScope) FindRelatedCVEs(_ context.Context, _ shared.ID, _ string, _ vulnerability.FindingFilter) ([]vulnerability.RelatedCVE, error) {
	return nil, nil
}

func (m *mockFindingRepoForScope) ListByStatusAndAssets(_ context.Context, _ shared.ID, _ vulnerability.FindingStatus, _ []shared.ID) ([]*vulnerability.Finding, error) {
	return nil, nil
}

func (m *mockFindingRepoForScope) GetByWorkItemURI(_ context.Context, _ shared.ID, _ string) (*vulnerability.Finding, error) {
	return nil, nil
}

func (m *mockFindingRepoForScope) UpdateWorkItemURIs(_ context.Context, _, _ shared.ID, _ []string) error {
	return nil
}

func (m *mockFindingRepoForScope) ListAffectedAssetsByVulnerabilityID(_ context.Context, _, _ shared.ID, _ bool, _ pagination.Pagination, _ *shared.DataScope) (pagination.Result[vulnerability.VulnerabilityAffectedAsset], error) {
	return pagination.Result[vulnerability.VulnerabilityAffectedAsset]{}, nil
}

func (m *mockFindingRepoForScope) FingerprintsOpenOnBranch(_ context.Context, _, _ shared.ID, _ []string) ([]string, error) {
	return nil, nil
}

func (m *mockAccessControlRepo) GetPrimaryUserOwnersByAssetIDs(_ context.Context, _ shared.ID, _ []shared.ID) (map[shared.ID]shared.ID, error) {
	return map[shared.ID]shared.ID{}, nil
}

func (m *mockAccessControlRepo) GetAssigneeChainsByAssetIDs(_ context.Context, _ shared.ID, _ []shared.ID) (map[shared.ID]accesscontrol.AssigneeChain, error) {
	return map[shared.ID]accesscontrol.AssigneeChain{}, nil
}

func (m *mockAccessControlRepo) FilterAssetsOwnedByUser(_ context.Context, _, _ shared.ID, _ []shared.ID) (map[shared.ID]bool, error) {
	return map[shared.ID]bool{}, nil
}

func (m *mockAccessControlRepo) SyncOwnerRefOwner(_ context.Context, _, _ shared.ID, _ *shared.ID) error {
	return nil
}

func (m *mockAccessControlRepo) GetAssetOwnerSource(_ context.Context, _ shared.ID) (string, error) {
	return accesscontrol.AssignmentSourceManual, nil
}

func (m *mockAccessControlRepo) ListAssetAccessGrants(_ context.Context, _, _ shared.ID) ([]*accesscontrol.AssetAccessGrant, error) {
	return nil, nil
}

func (m *mockAccessControlRepo) CreateAssetAccessGrant(_ context.Context, _, _, _ shared.ID, _ *shared.ID) (*accesscontrol.AssetAccessGrant, error) {
	return nil, nil
}

func (m *mockAccessControlRepo) CreateCreatorAccessGrant(_ context.Context, _, _, _ shared.ID) (*accesscontrol.AssetAccessGrant, error) {
	return nil, nil
}

func (m *mockAccessControlRepo) DeleteAssetAccessGrant(_ context.Context, _, _, _ shared.ID) (*accesscontrol.AssetAccessGrant, error) {
	return nil, accesscontrol.ErrAccessGrantNotFound
}
