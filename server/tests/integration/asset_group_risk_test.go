package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A group's risk score is the highest score of its members, and the stored
// figure follows the members without anybody editing the group.

type groupRiskFixture struct {
	riskFixture
	groups *postgres.AssetGroupRepository
}

func newGroupRiskFixture(t *testing.T) groupRiskFixture {
	t.Helper()
	fx := newRiskFixture(t)
	return groupRiskFixture{riskFixture: fx, groups: postgres.NewAssetGroupRepository(&postgres.DB{DB: fx.db})}
}

func (fx groupRiskFixture) newGroup(t *testing.T, tid shared.ID, members ...shared.ID) shared.ID {
	t.Helper()
	g, err := assetgroup.NewAssetGroupWithTenant(tid, "risk "+shared.NewID().String(), assetgroup.EnvironmentProduction, assetgroup.CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.groups.Create(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fx.db.ExecContext(context.Background(), `DELETE FROM asset_groups WHERE id = $1`, g.ID().String())
	})
	if len(members) > 0 {
		if _, err := fx.groups.AddAssets(context.Background(), g.ID(), members); err != nil {
			t.Fatal(err)
		}
	}
	return g.ID()
}

func (fx groupRiskFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := fx.db.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func (fx groupRiskFixture) setRisk(t *testing.T, aid shared.ID, score int) {
	t.Helper()
	fx.exec(t, `UPDATE assets SET risk_score = $2 WHERE id = $1`, aid.String(), score)
}

// stored returns the group's stored score and the row version.
func (fx groupRiskFixture) stored(t *testing.T, gid shared.ID) (score int, version string) {
	t.Helper()
	if err := fx.db.QueryRowContext(context.Background(), `SELECT risk_score, xmin::text FROM asset_groups WHERE id = $1`, gid.String()).Scan(&score, &version); err != nil {
		t.Fatal(err)
	}
	return score, version
}

func (fx groupRiskFixture) refresh(t *testing.T, tid shared.ID, ids ...shared.ID) {
	t.Helper()
	if err := fx.queue.RefreshRollups(context.Background(), tid, ids); err != nil {
		t.Fatal(err)
	}
}

func (fx groupRiskFixture) want(t *testing.T, gid shared.ID, want int, when string) {
	t.Helper()
	if got, _ := fx.stored(t, gid); got != want {
		t.Errorf("%s: group risk score = %d, want %d", when, got, want)
	}
}

func TestAssetGroupRisk_IsTheHighestMemberAndFollowsIt(t *testing.T) {
	fx := newGroupRiskFixture(t)
	ctx := context.Background()
	tid := fx.newTenant(t)
	low := fx.ingestAsset(t, tid, "github.com/acme/group-low")
	high := fx.ingestAsset(t, tid, "github.com/acme/group-high")
	fx.drain(t, low, high)
	fx.setRisk(t, low, 10)
	fx.setRisk(t, high, 90)
	gid := fx.newGroup(t, tid, low, high)
	if err := fx.groups.RecalculateCounts(ctx, tid, gid); err != nil {
		t.Fatal(err)
	}
	fx.want(t, gid, 90, "after adding members")

	fx.setRisk(t, high, 40)
	fx.refresh(t, tid, high)
	fx.want(t, gid, 40, "after the highest member fell")
	fx.setRisk(t, low, 70)
	fx.refresh(t, tid, low)
	fx.want(t, gid, 70, "after another member rose")

	_, before := fx.stored(t, gid)
	fx.refresh(t, tid, low, high)
	if _, after := fx.stored(t, gid); after != before {
		t.Error("a second run over unchanged scores wrote the group row")
	}

	if err := fx.groups.RemoveAssets(ctx, gid, []shared.ID{low}); err != nil {
		t.Fatal(err)
	}
	if err := fx.groups.RecalculateCounts(ctx, tid, gid); err != nil {
		t.Fatal(err)
	}
	fx.want(t, gid, 40, "after removing the highest member")
	if err := fx.groups.RemoveAssets(ctx, gid, []shared.ID{high}); err != nil {
		t.Fatal(err)
	}
	if err := fx.groups.RecalculateCounts(ctx, tid, gid); err != nil {
		t.Fatal(err)
	}
	fx.want(t, gid, 0, "after removing the last member")
}

// A group stored before the change corrects itself through the periodic
// reconcile, and one organization's assets never move another's group.
func TestAssetGroupRisk_ReconcileCorrectsStoredFiguresPerOrganization(t *testing.T) {
	fx := newGroupRiskFixture(t)
	ctx := context.Background()
	mine, other := fx.newTenant(t), fx.newTenant(t)
	a := fx.ingestAsset(t, mine, "github.com/acme/reconcile-a")
	b := fx.ingestAsset(t, mine, "github.com/acme/reconcile-b")
	foreign := fx.ingestAsset(t, other, "github.com/acme/reconcile-foreign")
	fx.drain(t, a, b, foreign)
	gid := fx.newGroup(t, mine, a, b)
	theirs := fx.newGroup(t, other, foreign)
	// A row that crosses organizations must not count.
	fx.exec(t, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, gid.String(), foreign.String())
	fx.setRisk(t, foreign, 99)
	fx.exec(t, `UPDATE asset_groups SET risk_score = 7 WHERE id = ANY(ARRAY[$1, $2]::uuid[])`, gid.String(), theirs.String())

	fx.refresh(t, mine, a, foreign)
	fx.want(t, theirs, 7, "the other organization's group after my refresh")

	if _, err := fx.svc.EnqueueRiskReconcile(ctx, 0); err != nil {
		t.Fatal(err)
	}
	fx.drain(t, a, b, foreign)
	want := max(fx.get(t, mine, a).RiskScore(), fx.get(t, mine, b).RiskScore())
	fx.want(t, gid, want, "after the reconcile")
	// Their own reconcile gives their own member's score.
	fx.want(t, theirs, fx.get(t, other, foreign).RiskScore(), "the other organization after the reconcile")
}
