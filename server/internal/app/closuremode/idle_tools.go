package closuremode

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// idleToolBatch is how many findings one statement looks at.
const idleToolBatch = 200

// IdleToolStore finds the findings only an idle tool still sees and withdraws
// the proposals that no longer hold. The postgres finding repository
// implements it.
type IdleToolStore interface {
	IdleToolFindingsForPlatform(ctx context.Context, before time.Time, after shared.ID, limit int) (found []vulnerability.IdleToolFinding, next shared.ID, err error)
	WithdrawIdleToolProposalsForPlatform(ctx context.Context, before time.Time) (int, error)
}

// ProposeIdleTools puts on Ready to close the findings that every tool still
// running on their asset no longer sees, while the others had no run there
// for vulnerability.IdleToolAge. It closes nothing, in every closing mode;
// with closing off it proposes nothing either. It returns the number of
// proposals recorded or withdrawn.
func (d Decider) ProposeIdleTools(ctx context.Context, store IdleToolStore, now time.Time) (int, error) {
	before := now.Add(-vulnerability.IdleToolAge)
	done, err := store.WithdrawIdleToolProposalsForPlatform(ctx, before)
	if err != nil {
		return done, err
	}
	var after shared.ID
	for {
		found, next, err := store.IdleToolFindingsForPlatform(ctx, before, after, idleToolBatch)
		if err != nil {
			return done, err
		}
		byTenant := map[shared.ID][]vulnerability.IdleToolFinding{}
		for _, f := range found {
			byTenant[f.TenantID] = append(byTenant[f.TenantID], f)
		}
		for tenantID, fs := range byTenant {
			if s := d.settings(ctx, tenantID); s.EffectiveMode() == tenantdom.ClosingModeOff {
				continue
			}
			recs := make([]vulnerability.ClosureProposalRecord, len(fs))
			for i, f := range fs {
				recs[i] = f.Proposal(now)
			}
			d.Record(ctx, tenantID, recs)
			done += len(recs)
		}
		if next.IsZero() {
			return done, nil
		}
		after = next
	}
}
