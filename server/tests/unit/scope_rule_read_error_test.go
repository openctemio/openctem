package unit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// A team loses an asset only when every rule that could still give it was
// read (docs/architecture/access-control-rules.md, "Stale assignment cleanup").

var errRead = errors.New("connection reset")

// teamRulesRepo answers per rule tag and remembers what was removed and whose
// access was taken back.
type teamRulesRepo struct {
	*mockACRepoForHooks

	byTag     map[string][]shared.ID
	failTag   string
	onFind    func()
	owned     []shared.ID
	removed   []shared.ID
	deleteErr error
	unassign  []shared.ID // what RefreshAccessForAssetUnassign was called for
	full      int

	assetGroups    []shared.ID
	assetGroupsErr error
}

func (m *teamRulesRepo) FindAssetsByTagMatch(ctx context.Context, _ shared.ID, tags []string, _ accesscontrol.MatchLogic) ([]shared.ID, error) {
	if m.onFind != nil {
		m.onFind()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if tags[0] == m.failTag {
		return nil, errRead
	}
	return m.byTag[tags[0]], nil
}

func (m *teamRulesRepo) ListAssetsByGroup(context.Context, shared.ID) ([]shared.ID, error) {
	return m.owned, nil
}

func (m *teamRulesRepo) ListAutoAssignedAssets(ctx context.Context, _, _ shared.ID) ([]shared.ID, error) {
	return m.owned, ctx.Err()
}

func (m *teamRulesRepo) BulkDeleteAutoAssignedForAssets(_ context.Context, ids []shared.ID, _ shared.ID) (int, error) {
	if m.deleteErr != nil {
		return 0, m.deleteErr
	}
	m.removed = append(m.removed, ids...)
	return len(ids), nil
}

func (m *teamRulesRepo) DeleteAutoAssignedForAsset(_ context.Context, _, groupID shared.ID) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.removed = append(m.removed, groupID)
	return nil
}

func (m *teamRulesRepo) RefreshAccessForAssetUnassign(_ context.Context, _, assetID shared.ID) error {
	m.unassign = append(m.unassign, assetID)
	return nil
}

func (m *teamRulesRepo) RefreshUserAccessibleAssetsForTenant(context.Context, shared.ID) error {
	m.full++
	return nil
}

func (m *teamRulesRepo) ListAssetGroupIDsOfAsset(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return m.assetGroups, m.assetGroupsErr
}

func newTeamRules(tenant, team shared.ID, tags ...string) (*teamRulesRepo, *scope.RuleService) {
	repo := &teamRulesRepo{mockACRepoForHooks: newMockACRepoForHooks(), byTag: map[string][]shared.ID{}}
	for _, tag := range tags {
		repo.listActiveScopeRulesResult = append(repo.listActiveScopeRulesResult,
			makeActiveScopeRule(tenant, team, accesscontrol.ScopeRuleTagMatch, []string{tag}, nil))
	}
	repo.listActiveRulesByTenantResult = repo.listActiveScopeRulesResult
	return repo, scope.NewRuleService(repo, newMockGroupRepoForScope(), logger.NewNop())
}

func ruleFailures(step string) float64 {
	return testutil.ToFloat64(metrics.TeamRuleFailuresTotal.WithLabelValues(step))
}

func TestReconcileGroup_FailedRuleRemovesNothing(t *testing.T) {
	ctx, tenant, team := context.Background(), shared.NewID(), shared.NewID()
	kept, unread, gone, added := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a", "b", "c")
	repo.owned = []shared.ID{kept, unread, gone}
	repo.byTag = map[string][]shared.ID{"a": {kept}, "b": {unread}, "c": {added}}
	repo.failTag = "b"
	before := ruleFailures("rule")

	res, err := svc.ReconcileGroup(ctx, tenant.String(), team.String())
	require.ErrorIs(t, err, scope.ErrRulesUnfinished, "whoever asked hears it")
	require.Empty(t, repo.removed)
	require.Empty(t, repo.unassign)
	require.Equal(t, 0, res.AssetsRemoved)
	require.Equal(t, 1, res.AssetsAdded, "a rule after the failed one still adds")
	require.InDelta(t, before+1, ruleFailures("rule"), 0)
	require.ErrorIs(t, svc.ReconcileGroupByIDs(ctx, tenant, team), errRead, "the periodic pass sees the failure")

	// The next pass reads every rule and removes what none gives any more.
	repo.failTag = ""
	_, err = svc.ReconcileGroup(ctx, tenant.String(), team.String())
	require.NoError(t, err)
	require.Equal(t, []shared.ID{gone}, repo.removed)
	require.Equal(t, []shared.ID{gone}, repo.unassign)
	require.NoError(t, svc.ReconcileGroupByIDs(ctx, tenant, team))
}

func TestReconcileGroup_FailedInsertRemovesNothing(t *testing.T) {
	tenant, team, held := shared.NewID(), shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a")
	repo.owned = []shared.ID{held}
	repo.byTag["a"] = []shared.ID{held, shared.NewID()}
	repo.bulkCreateWithSourceErr = errRead

	_, err := svc.ReconcileGroup(context.Background(), tenant.String(), team.String())
	require.ErrorIs(t, err, scope.ErrRulesUnfinished)
	require.Empty(t, repo.removed)
}

func TestReconcileGroup_RuleThatMatchesNothingStillRemoves(t *testing.T) {
	tenant, team, a, b := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "nobody-has-it")
	repo.owned = []shared.ID{a, b}

	res, err := svc.ReconcileGroup(context.Background(), tenant.String(), team.String())
	require.NoError(t, err)
	require.Equal(t, 2, res.AssetsRemoved)
	require.Equal(t, []shared.ID{a, b}, repo.removed)
	require.Equal(t, []shared.ID{a, b}, repo.unassign)
}

func TestReconcileGroup_NoRuleLeftStillRemoves(t *testing.T) {
	tenant, team, a := shared.NewID(), shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team)
	repo.owned = []shared.ID{a}

	res, err := svc.ReconcileGroup(context.Background(), tenant.String(), team.String())
	require.NoError(t, err)
	require.Equal(t, 1, res.AssetsRemoved)
}

func TestReconcileGroup_CancelledRemovesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tenant, team, held := shared.NewID(), shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a", "b")
	repo.owned = []shared.ID{held}
	repo.byTag["b"] = []shared.ID{held}
	calls := 0
	repo.onFind = func() {
		if calls++; calls == 2 {
			cancel() // the request ends between two rules
		}
	}

	_, err := svc.ReconcileGroup(ctx, tenant.String(), team.String())
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, repo.removed)
	require.Empty(t, repo.unassign)
	require.Zero(t, repo.full)
}

// The refresh after a removal takes the access of the team's members away, so
// it must not run for a removal that did not happen.
func TestReconcileGroup_FailedRemovalKeepsAccess(t *testing.T) {
	tenant, team := shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a")
	repo.owned = []shared.ID{shared.NewID()}
	repo.deleteErr = errRead
	before := ruleFailures("remove")

	res, err := svc.ReconcileGroup(context.Background(), tenant.String(), team.String())
	require.ErrorIs(t, err, scope.ErrRulesUnfinished)
	require.Zero(t, res.AssetsRemoved)
	require.Empty(t, repo.unassign)
	require.InDelta(t, before+1, ruleFailures("remove"), 0)
	require.ErrorIs(t, svc.ReconcileGroupByIDs(context.Background(), tenant, team), errRead)
}

func TestEvaluateAsset_FailedRemovalKeepsAccess(t *testing.T) {
	tenant, team := shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a")
	repo.listAutoGroupsForAssetResult = []shared.ID{team}
	repo.deleteErr = errRead

	require.ErrorIs(t, svc.EvaluateAsset(context.Background(), tenant, shared.NewID(), []string{"other"}, nil), errRead)
	require.Empty(t, repo.unassign)
}

// Changing a tag evaluates the asset without its asset groups: the service
// reads them, and a team fed by an asset group keeps the asset.
func TestEvaluateAsset_TagChangeKeepsTeamsFedByAssetGroups(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	byGroup, byTag, assetGroup, asset := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	setup := func() (*teamRulesRepo, *scope.RuleService) {
		repo, svc := newTeamRules(tenant, byTag, "env:prod")
		repo.listActiveRulesByTenantResult = append(slices.Clone(repo.listActiveRulesByTenantResult),
			makeActiveScopeRule(tenant, byGroup, accesscontrol.ScopeRuleAssetGroupMatch, nil, []shared.ID{assetGroup}))
		repo.listAutoGroupsForAssetResult = []shared.ID{byGroup, byTag}
		return repo, svc
	}

	t.Run("member of the asset group", func(t *testing.T) {
		repo, svc := setup()
		svc.SetAssetGroupReader(repo)
		repo.assetGroups = []shared.ID{assetGroup}
		require.NoError(t, svc.EvaluateAsset(ctx, tenant, asset, []string{"env:dev"}, nil))
		require.Equal(t, []shared.ID{byTag}, repo.removed, "only the team whose tag is gone")
	})
	t.Run("left the asset group", func(t *testing.T) {
		repo, svc := setup()
		svc.SetAssetGroupReader(repo)
		require.NoError(t, svc.EvaluateAsset(ctx, tenant, asset, []string{"env:dev"}, nil))
		require.ElementsMatch(t, []shared.ID{byGroup, byTag}, repo.removed)
	})
	t.Run("asset groups not read", func(t *testing.T) {
		repo, svc := setup()
		svc.SetAssetGroupReader(repo)
		repo.assetGroupsErr = errRead
		before := ruleFailures("asset_groups")
		require.ErrorIs(t, svc.EvaluateAsset(ctx, tenant, asset, []string{"env:dev"}, nil), errRead)
		require.Equal(t, []shared.ID{byTag}, repo.removed, "a team without asset group rules is not held back")
		require.InDelta(t, before+1, ruleFailures("asset_groups"), 0)
	})
	t.Run("no reader", func(t *testing.T) {
		repo, svc := setup()
		require.Error(t, svc.EvaluateAsset(ctx, tenant, asset, []string{"env:dev"}, nil))
		require.Equal(t, []shared.ID{byTag}, repo.removed)
	})
}

// Who narrows a rule means to take assets away from the team: a pass that did not
// finish must not look like success.
func TestUpdateRule_UnfinishedIsReported(t *testing.T) {
	for name, breakIt := range map[string]func(*teamRulesRepo){
		"another rule not read": func(r *teamRulesRepo) { r.failTag = "b" },
		"removal failed":        func(r *teamRulesRepo) { r.deleteErr = errRead },
		"rules not listed":      func(r *teamRulesRepo) { r.listActiveScopeRulesErr = errRead },
	} {
		t.Run(name, func(t *testing.T) {
			tenant, team := shared.NewID(), shared.NewID()
			repo, svc := newTeamRules(tenant, team, "a", "b")
			rule := repo.listActiveScopeRulesResult[0]
			repo.scopeRules[rule.ID()] = rule
			repo.owned = []shared.ID{shared.NewID()}
			update := func() (*accesscontrol.ScopeRule, error) {
				return svc.UpdateRule(context.Background(), tenant.String(), rule.ID().String(), scope.UpdateRuleInput{MatchTags: []string{"c"}})
			}
			got, err := update()
			require.NoError(t, err)
			require.NotNil(t, got)

			repo.owned = []shared.ID{shared.NewID()}
			breakIt(repo)
			got, err = update()
			require.ErrorIs(t, err, scope.ErrRulesUnfinished)
			require.ErrorIs(t, err, errRead)
			require.NotNil(t, got, "the rule was saved, and is audited")
		})
	}
}

// The person who saves a rule or runs the rules gets an error, not a success.
func TestScopeRuleHandler_UnfinishedIsNoSuccess(t *testing.T) {
	tenant, team := shared.NewID(), shared.NewID()
	repo, svc := newTeamRules(tenant, team, "a", "b")
	rule := repo.listActiveScopeRulesResult[0]
	repo.scopeRules[rule.ID()] = rule
	h := handler.NewScopeRuleHandler(svc, validator.New(), logger.NewNop())
	router := chi.NewRouter()
	router.Put("/groups/{groupId}/scope-rules/{ruleId}", h.UpdateScopeRule)
	router.Post("/groups/{groupId}/scope-rules/reconcile", h.ReconcileGroup)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, "/groups/"+team.String()+"/scope-rules/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), middleware.TenantIDKey, tenant.String())))
		return w
	}
	require.Equal(t, http.StatusOK, call(http.MethodPost, "reconcile", "").Code)

	repo.failTag = "b"
	for _, w := range []*httptest.ResponseRecorder{
		call(http.MethodPut, rule.ID().String(), `{"match_tags":["c"]}`),
		call(http.MethodPost, "reconcile", ""),
	} {
		require.Equal(t, http.StatusServiceUnavailable, w.Code)
		require.Contains(t, w.Body.String(), "TEAM_RULES_UNFINISHED")
		require.NotContains(t, w.Body.String(), errRead.Error())
	}
}
