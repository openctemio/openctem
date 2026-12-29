package finding

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// GetFindingsWithScope is GetFindingWithScope for a set, without the data
// flows: the same person sees the same findings. One they may not see is not
// in the answer, like one that does not exist; when the scope cannot be read
// nothing is answered.
//
// The number of queries does not grow with the findings of the inventory. A
// pentest finding costs one role for each campaign, and one more for each
// finding when the person is the client.
func (s *VulnerabilityService) GetFindingsWithScope(ctx context.Context, tenantID string, ids []shared.ID, actingUserID string, isAdmin bool) (map[shared.ID]*vulnerability.Finding, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	found, err := s.findingRepo.GetByIDs(ctx, tid, ids)
	if err != nil {
		return nil, err
	}
	inScope, err := s.genericFindingFilter(ctx, tid, found, actingUserID, isAdmin)
	if err != nil {
		return nil, err
	}
	roles := map[shared.ID]pentest.CampaignRole{}
	out := make(map[shared.ID]*vulnerability.Finding, len(found))
	for _, f := range found {
		sees := inScope
		if isPentest(f) {
			sees = func(f *vulnerability.Finding) bool {
				return isAdmin || s.campaignMemberSees(ctx, tid, f, actingUserID, roles)
			}
		}
		if sees(f) {
			out[f.ID()] = f
		}
	}
	return out, nil
}

// campaignMemberSees is resolvePentestViewer for a member, with the roles that
// were read before; a campaign where they have none is kept as "".
func (s *VulnerabilityService) campaignMemberSees(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding, userID string, roles map[shared.ID]pentest.CampaignRole) bool {
	campaign := f.PentestCampaignID()
	if campaign == nil {
		return false
	}
	role, known := roles[*campaign]
	if !known {
		role, _ = s.campaignRole(ctx, tenantID, *campaign, userID) // an error is no role
		roles[*campaign] = role
	}
	if role == "" {
		return false
	}
	_, err := s.pentestViewerAs(ctx, tenantID, f, role)
	return err == nil
}

// genericFindingFilter is assertGenericFindingScope for a set.
func (s *VulnerabilityService) genericFindingFilter(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, actingUserID string, isAdmin bool) (func(*vulnerability.Finding) bool, error) {
	if s.dataScope == nil {
		return func(*vulnerability.Finding) bool { return true }, nil
	}
	scope, err := s.dataScope.ResolveActing(ctx, tenantID, actingUserID, isAdmin)
	if err != nil {
		return nil, fmt.Errorf("resolve the data scope: %w", err)
	}
	var assets []shared.ID
	for _, f := range findings {
		if !isPentest(f) {
			assets = append(assets, f.AssetID())
		}
	}
	admits, err := s.dataScope.FindingFilter(ctx, scope, assets)
	if err != nil {
		return nil, err
	}
	return func(f *vulnerability.Finding) bool {
		return admits(f.AssetID(), f.AssignedTo()) || s.viaTaskOwner(ctx, f)
	}, nil
}
