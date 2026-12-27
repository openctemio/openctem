package scope

import (
	"context"
	"errors"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CITrustRetireAccess refuses the caller when the trust, claiming only
// patterns from now on, would take an entry out of scope that they may not
// change (ErrEntryNeedsFullAccess).
func (s *Service) CITrustRetireAccess(ctx context.Context, tenantID, trustID shared.ID, patterns []string) error {
	if s.ciTrustLinks == nil {
		return nil // trusts manage no entries
	}
	links, err := s.ciTrustLinks.ListByTrust(ctx, tenantID, trustID)
	if err != nil {
		return err
	}
	_, drop := ciTrustWanted(patterns).split(links)
	return s.mayRetire(ctx, tenantID, drop)
}

// mayRetire checks the caller's access to the entries that retire when these
// links go: the trusts' own ones that no other trust claims.
func (s *Service) mayRetire(ctx context.Context, tenantID shared.ID, drop []scopedom.CITrustLink) error {
	var entries []entryReach
	for _, l := range drop {
		if l.TargetID == nil {
			continue
		}
		t, err := s.targetRepo.GetByID(ctx, tenantID, *l.TargetID)
		if errors.Is(err, shared.ErrNotFound) || errors.Is(err, scopedom.ErrTargetNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if t.Origin() != scopedom.OriginCITrust {
			continue
		}
		n, err := s.ciTrustLinks.CountForTarget(ctx, tenantID, t.ID())
		if err != nil {
			return err
		}
		if n <= 1 {
			entries = append(entries, targetReach(t))
		}
	}
	if len(entries) == 0 {
		return nil
	}
	access, err := s.changeAccess(ctx, tenantID, entries)
	if err != nil {
		return err
	}
	for _, a := range access {
		if a == ChangeNone {
			return ErrEntryNeedsFullAccess
		}
	}
	return nil
}
