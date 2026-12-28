package bountyprogram

// A program entry that overlaps the organization's own scope waits for
// approval by somebody with access to all assets when whoever puts it into
// effect has a limited data scope: a program can name anything, the
// organization's own names among it. Own scope is a target in effect or
// waiting, an exclusion, or a verified domain; those are not secret inside
// the organization, so waiting tells nothing about hidden assets. An entry
// that overlaps none of them takes effect on the attestation alone.
// Rules: server/docs/rfcs/RFC-065-bug-bounty-programs.md, "Own scope".

import (
	"context"
	"fmt"
	"slices"

	bp "github.com/openctemio/openctem/server/pkg/domain/bountyprogram"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// AssetAccess answers whether the caller has access to all assets of the
// organization (*scope.Service).
type AssetAccess interface {
	SeesAllAssets(ctx context.Context, tenantID string) (bool, error)
}

// SetAssetAccess wires the access check. Without it every caller counts as
// limited (fail closed).
func (s *Service) SetAssetAccess(a AssetAccess) { s.access = a }

// ownScope is the organization's own scope an entry of the caller must not
// overlap to take effect at once: nil for a caller with access to all assets.
func (s *Service) ownScope(ctx context.Context, tenantID shared.ID) ([]scopedom.Pattern, error) {
	if s.access != nil {
		all, err := s.access.SeesAllAssets(ctx, tenantID.String())
		if err != nil {
			return nil, fmt.Errorf("program entries: access to all assets: %w", err)
		}
		if all {
			return nil, nil
		}
	}
	return s.repo.OwnScope(ctx, tenantID)
}

func overlapsOwn(own []scopedom.Pattern, t scopedom.TargetType, pattern string) bool {
	p := scopedom.Pattern{Type: t, Pattern: pattern}
	return slices.ContainsFunc(own, p.Overlaps)
}

// inEffect are the entries that authorize now, what the job signer hears of.
func inEffect(entries []*scopedom.Target) []*scopedom.Target {
	out := make([]*scopedom.Target, 0, len(entries))
	for _, e := range entries {
		if e.IsActive() {
			out = append(out, e)
		}
	}
	return out
}

// notifyWaiting tells the administrators that n entries of the program wait
// for approval.
func (s *Service) notifyWaiting(ctx context.Context, p *bp.Program, n int) {
	if n == 0 || s.notifier == nil {
		return
	}
	s.notifier.NotifyAdminsMsg(ctx, p.TenantID, "Program scope awaiting approval",
		fmt.Sprintf("Program %s: %s your organization's own scope. Somebody with access to all assets has to approve this.",
			p.Name, notifymsg.Counted(n, "entry overlaps", "entries overlap")),
		notificationdom.Msg("program.entries_wait", "program", p.Name, "count", n))
}
