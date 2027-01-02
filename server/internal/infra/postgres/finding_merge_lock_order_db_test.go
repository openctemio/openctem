package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The merges write several findings one after the other, oldest first. They
// lock all of them before, in the order every other writer uses, and run
// again as a whole when they lose a conflict anyway. The three checks are
// those of the task writes (remediation_task_lock_order_db_test.go).

func (fx *lockOrderFixture) exec(ctx context.Context, t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := fx.seed.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// keepAsset gives the fixture's asset a duplicate of the same type that
// absorbs it.
func (fx *lockOrderFixture) keepAsset(ctx context.Context, t *testing.T, assetType string) shared.ID {
	t.Helper()
	keep := seedAsset(ctx, t, fx.seed, fx.tenant)
	fx.exec(ctx, t, `UPDATE assets SET asset_type = $2, sub_type = NULL WHERE id = ANY($1::uuid[])`,
		pq.Array([]string{keep.String(), fx.asset.String()}), assetType)
	return keep
}

func approveMerge(ctx context.Context, t *testing.T, fx *lockOrderFixture, keep shared.ID) func(context.Context) error {
	t.Helper()
	review := shared.NewID().String()
	fx.exec(ctx, t, `INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name,
			merge_asset_ids, merge_asset_names, status)
		VALUES ($1, $2, 'dup', 'host', $3, 'keep', $4, $5, 'pending')`, review, fx.tenant.String(), keep.String(),
		pq.Array([]string{fx.asset.String()}), pq.Array([]string{"merged"}))
	return func(ctx context.Context) error {
		rep, err := NewAssetDedupRepository(fx.path).ApproveAndMergeReport(ctx, fx.tenant.String(), review, shared.NewID().String(), nil)
		if err == nil && len(rep.MergedAssets) != 1 {
			return fmt.Errorf("the report names %d merged assets, want 1", len(rep.MergedAssets))
		}
		return err
	}
}

func assetMergePaths() []lockOrderPath {
	return []lockOrderPath{
		{"assets, approved by a person", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			return approveMerge(ctx, t, fx, fx.keepAsset(ctx, t, "host"))
		}},
		{"assets, the kept one has the same finding", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			keep := fx.keepAsset(ctx, t, "host")
			// The kept asset's finding holds the key that the merged asset's
			// newest finding gets, and comes first in the lock order.
			base, key := "", "z"
			for i := 0; key >= "7"; i++ {
				base = fmt.Sprintf("base-%d", i)
				key = vulnerability.CompositeFingerprint(keep.String(), base)
			}
			fx.exec(ctx, t, `UPDATE findings SET partial_fingerprints = jsonb_build_object($2::text, $3::text) WHERE id = $1`,
				fx.ids[2].String(), vulnerability.FingerprintBaseKey, base)
			holder := fx.finding(ctx, t, key)
			fx.exec(ctx, t, `UPDATE findings SET asset_id = $2 WHERE id = $1`, holder.String(), keep.String())
			fx.ids = []shared.ID{fx.ids[0], fx.ids[1], holder}
			run := approveMerge(ctx, t, fx, keep)
			return func(ctx context.Context) error {
				if err := run(ctx); err != nil {
					return err
				}
				if n := fx.written(ctx, t)["duplicates"]; n != 1 {
					return fmt.Errorf("%d findings folded, want 1", n)
				}
				return nil
			}
		}},
		{"assets, canonical name", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			keep := fx.keepAsset(ctx, t, "host")
			named := func(id shared.ID) CanonicalAsset {
				return CanonicalAsset{ID: id.String(), Name: "asset-" + id.String(), Type: "host"}
			}
			return func(ctx context.Context) error {
				merged, err := NewAssetCanonicalRepository(fx.path).Merge(ctx, fx.tenant, named(fx.asset), named(keep))
				if err == nil && !merged {
					return fmt.Errorf("nothing was merged")
				}
				return err
			}
		}},
		{"repositories", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
			keep := fx.keepAsset(ctx, t, "repository")
			return func(ctx context.Context) error {
				return NewRepositoryMergeRepository(fx.path).mergeGroup(ctx, fx.tenant,
					RepositoryMergeGroup{KeepAssetID: keep.String(), MergeAssetIDs: []string{fx.asset.String()}})
			}
		}},
	}
}

// versionMatches turns the findings into version matches of one product on
// three services of one host.
func (fx *lockOrderFixture) versionMatches(ctx context.Context, t *testing.T) {
	t.Helper()
	product, version := shared.NewID().String(), shared.NewID().String()
	for i, origin := range []string{"http://%s.example.com", "https://%s.example.com", "http://%s.example.com:8080"} {
		svc := seedAsset(ctx, t, fx.seed, fx.tenant)
		fx.exec(ctx, t, `UPDATE assets SET name = $2, asset_type = 'service', sub_type = 'http' WHERE id = $1`, svc.String(), fmt.Sprintf(origin, fx.app))
		fx.exec(ctx, t, `UPDATE findings SET asset_id = $2, source = 'va', tool_name = 'version-match', last_seen_tool = 'version-match',
				cve_id = 'CVE-2020-0001', network_port = $3, network_transport = 'tcp',
				metadata = jsonb_build_object('version_match', jsonb_build_object('product_id', $4::text, 'version_id', $5::text, 'version', '1.0', 'location', ''))
			WHERE id = $1`, fx.ids[i].String(), svc.String(), []int{80, 443, 8080}[i], product, version)
	}
}

func locationMerge(ctx context.Context, db *DB, tenant shared.ID, run string) error {
	rep, err := NewLocationMergeRepository(db).PlanLocationMerges(ctx, tenant, true, run)
	if err == nil && rep.Merged != 2 {
		return fmt.Errorf("%d findings folded, want 2 (%+v)", rep.Merged, rep.Groups)
	}
	return err
}

func locationMergePath() lockOrderPath {
	return lockOrderPath{"locations", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
		fx.versionMatches(ctx, t)
		return func(ctx context.Context) error {
			return locationMerge(ctx, fx.path, fx.tenant, shared.NewID().String())
		}
	}}
}

func locationMergeRevertPath() lockOrderPath {
	return lockOrderPath{"locations, undone", func(ctx context.Context, t *testing.T, fx *lockOrderFixture) func(context.Context) error {
		fx.versionMatches(ctx, t)
		run := shared.NewID().String()
		if err := locationMerge(ctx, &DB{DB: fx.seed}, fx.tenant, run); err != nil {
			t.Fatal(err)
		}
		// The oldest one was kept and comes first now; the last fold is
		// undone first.
		fx.ids = []shared.ID{fx.ids[2], fx.ids[1], fx.ids[0]}
		return func(ctx context.Context) error {
			rep, err := NewLocationMergeRepository(fx.path).RevertLocationMerges(ctx, fx.tenant, run, true)
			if err == nil && rep.Reverted != 2 {
				return fmt.Errorf("%d merges undone, want 2", rep.Reverted)
			}
			return err
		}
	}}
}

func TestMergeFindingLocks_FollowTheGlobalOrder_DB(t *testing.T) {
	checkLocksInOrder(t, append(assetMergePaths(), locationMergePath(), locationMergeRevertPath()))
}

// Undoing is left out: the priority pass writes open findings only, and the
// folded ones are not.
func TestMergeFindingLocks_NextToThePriorityPass_DB(t *testing.T) {
	checkNextToThePriorityPass(t, append(assetMergePaths(), locationMergePath()))
}

func TestMergeFindingLocks_ConflictRunsTheWriteAgainOnce_DB(t *testing.T) {
	checkConflictRunsAgainOnce(t, append(assetMergePaths(), locationMergePath(), locationMergeRevertPath()))
}

// Creating a task locks its action before the findings, accepting a
// suggestion of the same action does too: an accept that waits for the action
// holds no finding a create could wait for.
func TestAcceptSuggestion_LocksTheActionBeforeTheFindings_DB(t *testing.T) {
	ctx := context.Background()
	fx := newLockOrderFixture(ctx, t)
	action, suggestion := fx.action(ctx, t), shared.NewID()
	fx.exec(ctx, t, `INSERT INTO remediation_suggestions
		(id, tenant_id, kind, algorithm, algorithm_version, action_key, key_kind, title, identity, finding_ids, member_count, confidence)
		VALUES ($1, $2, 'new_group', 'test', 1, $3, 'upgrade', 'fix', 'identity', $4::uuid[], 3, 1)`,
		suggestion.String(), fx.tenant.String(), action.Key, pq.Array(rtIDStrings(fx.ids)))
	creating, err := fx.other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = creating.Rollback() }()
	if _, err := creating.ExecContext(ctx, `SELECT 1 FROM remediation_actions WHERE id = $1 FOR UPDATE`, action.ID.String()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := NewRemediationSuggestionRepository(fx.path).AcceptSuggestion(ctx, remediation.AcceptPlan{
			TenantID: fx.tenant, SuggestionID: suggestion, Version: 1,
			NewAction: &remediation.Action{TenantID: fx.tenant, Key: action.Key, Kind: remediation.KindUpgrade, Title: "fix"},
			Tasks:     []remediation.AcceptPlanTask{{Title: "fix", FindingIDs: fx.ids}},
		})
		done <- err
	}()
	fx.waitBlocked(ctx, t, fx.app)
	free, err := queryLockable(ctx, fx.other.DB, fx.ids)
	if err != nil {
		t.Fatal(err)
	}
	if free != 3 {
		t.Errorf("the accept holds %d finding(s) while it waits for the action", 3-free)
	}
	if err := creating.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("accept: %v", err)
	}
}
