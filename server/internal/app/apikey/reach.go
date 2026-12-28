package apikey

import (
	"context"
	"fmt"
	"time"

	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ReachCounter counts, per user, the assets of the tenant a key of that user
// reads. A key reads the assets of its owner's teams, direct grants and
// ownership only, never an administrator's full view
// (docs/architecture/api-keys.md, "What the key sees").
type ReachCounter interface {
	CountKeyAssets(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]int, error)
}

// SetReachCounter wires the counts shown beside a key.
func (s *Service) SetReachCounter(r ReachCounter) { s.reach = r }

// Reach is the number of assets a key of userID would read; ok is false when
// it is not known.
func (s *Service) Reach(ctx context.Context, tenantID, userID shared.ID) (n int, ok bool, err error) {
	if s.reach == nil {
		return 0, false, nil
	}
	counts, err := s.reach.CountKeyAssets(ctx, tenantID, []shared.ID{userID})
	if err != nil {
		return 0, false, fmt.Errorf("count the assets a key reads: %w", err)
	}
	return counts[userID], true, nil
}

// ReachOf returns, per key id, how many assets each active reading key of the
// page reads. A key that only imports, or no longer works, has no entry.
func (s *Service) ReachOf(ctx context.Context, tenantID shared.ID, keys []*apikeydom.APIKey) (map[shared.ID]int, error) {
	if s.reach == nil {
		return map[shared.ID]int{}, nil
	}
	now := time.Now()
	users, seen := make([]shared.ID, 0, len(keys)), map[shared.ID]bool{}
	reading := make([]*apikeydom.APIKey, 0, len(keys))
	for _, k := range keys {
		if k.ImportOnly() || k.EffectiveStatus(now) != apikeydom.StatusActive {
			continue
		}
		reading = append(reading, k)
		if u := k.UserID(); u != nil && !seen[*u] {
			seen[*u] = true
			users = append(users, *u)
		}
	}
	out := make(map[shared.ID]int, len(reading))
	if len(reading) == 0 {
		return out, nil
	}
	counts, err := s.reach.CountKeyAssets(ctx, tenantID, users)
	if err != nil {
		return nil, fmt.Errorf("count the assets keys read: %w", err)
	}
	for _, k := range reading {
		// A key without an owner reads nothing.
		n := 0
		if u := k.UserID(); u != nil {
			n = counts[*u]
		}
		out[k.ID()] = n
	}
	return out, nil
}
