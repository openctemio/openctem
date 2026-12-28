package asset

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// reactivationPause is until when the lifecycle worker leaves an asset alone
// that a person sets active now. An asset nothing reports would otherwise be
// marked stale again by the next daily run, against that person's decision.
// ok is false when the organization does not mark assets stale by itself.
func (s *AssetService) reactivationPause(ctx context.Context, tenantID shared.ID) (until time.Time, ok bool) {
	if s.attrTenants == nil {
		return until, false
	}
	days := tenantdom.DefaultAssetLifecycleSettings().ManualReactivationGraceDays
	t, err := s.attrTenants.GetByID(ctx, tenantID)
	if err != nil || t == nil {
		// The person's decision counts: use the default days.
		s.logger.Warn("asset reactivation: tenant settings unreadable, using the default days", "tenant_id", tenantID.String())
	} else {
		lc := t.TypedSettings().AssetLifecycle
		if !lc.Enabled {
			return until, false
		}
		days = lc.EffectiveManualReactivationGraceDays()
	}
	return time.Now().UTC().AddDate(0, 0, days), true
}
