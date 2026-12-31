package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/assignment"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type oneRule struct {
	accesscontrol.Repository
	rule *accesscontrol.AssignmentRule
}

func (r oneRule) GetAssignmentRule(context.Context, shared.ID, shared.ID) (*accesscontrol.AssignmentRule, error) {
	return r.rule, nil
}

// 36 matching findings older than 600 others are found, with the facts of
// their asset; another organization's are neither counted nor looked at.
func TestRuleTest_FindsMatchesBehindTheNewest_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()
	db := &DB{DB: f.db}
	mustExec(t, f.db, `UPDATE assets SET tags = '{payments}' WHERE id = $1`, f.assetIn.String())
	add := func(tenant, asset shared.ID, severity string, n int, age string) {
		mustExec(t, f.db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, created_at)
			SELECT $1, $2, 'sca', 'tool', 'm', $3, gen_random_uuid()::text, 'new', now() - $5::interval FROM generate_series(1, $4)`,
			tenant.String(), asset.String(), severity, n, age)
	}
	add(f.tenant, f.assetIn, "medium", 36, "30 days")
	add(f.tenant, f.assetIn, "low", 600, "1 day")
	add(f.tenant, f.assetOut, "medium", 7, "30 days")
	foreign := seedAsset(ctx, t, f.db, f.other)
	mustExec(t, f.db, `UPDATE assets SET tags = '{payments}' WHERE id = $1`, foreign.String())
	add(f.other, foreign, "medium", 9, "1 day")

	rule := accesscontrol.ReconstituteAssignmentRule(shared.NewID(), f.tenant, "Payments", "", 1, true,
		accesscontrol.AssignmentConditions{FindingSeverity: []string{"medium"}, AssetTags: []string{"payments"}},
		shared.NewID(), accesscontrol.AssignmentOptions{}, time.Now(), time.Now(), nil)
	svc := assignment.NewRuleService(oneRule{rule: rule}, nil, logger.NewNop())
	svc.SetFindingRepository(NewFindingRepository(db))
	svc.SetDataScope(datascope.New(NewDataScopeRepository(db), func(context.Context) datascope.Caller { return datascope.Caller{} }, logger.NewNop()))
	res, err := svc.TestRule(ctx, f.tenant.String(), rule.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	const all = 5 + 36 + 600 + 7
	if res.MatchingFindings != 36 || res.Examined != all || res.Total != all || !res.Complete {
		t.Fatalf("answered %+v, want 36 of %d", res, all)
	}
}

// The ids are those the caller's filter allows, the newest first, and ids of
// another organization give no facts.
func TestRuleTestReads_DB(t *testing.T) {
	f := newVisFixture(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: f.db})
	for i, id := range []shared.ID{f.fIn, f.fOut, f.fAssigned, f.fPen, f.fDraft} {
		mustExec(t, f.db, `UPDATE findings SET created_at = now() - make_interval(hours => $2) WHERE id = $1`, id.String(), i)
	}
	base := vulnerability.NewFindingFilter().WithTenantID(f.tenant)
	read := func(filter vulnerability.FindingFilter, limit int) []shared.ID {
		t.Helper()
		ids, err := repo.NewestIDs(ctx, filter, limit)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if got := read(base, 3); !slices.Equal(got, []shared.ID{f.fIn, f.fOut, f.fAssigned}) {
		t.Errorf("the three newest are %v", got)
	}
	limited := base.WithDataScope(&shared.DataScope{TenantID: f.tenant, UserID: f.restricted}).WithPentestMemberOrNonPentest(f.restricted)
	if got := read(limited, 100); slices.Contains(got, f.fOut) || slices.Contains(got, f.fPen) || slices.Contains(got, f.fDraft) || !slices.Contains(got, f.fIn) {
		t.Errorf("a limited person's test looks at %v", got)
	}
	if _, err := repo.NewestIDs(ctx, vulnerability.NewFindingFilter(), 1); err == nil {
		t.Error("read without an organization")
	}
	facts, err := repo.RuleFacts(ctx, f.other, []shared.ID{f.fIn, f.fOut})
	if err != nil || len(facts) != 0 {
		t.Errorf("another organization reads %v (%v)", facts, err)
	}
	facts, err = repo.RuleFacts(ctx, f.tenant, []shared.ID{f.fOut, shared.NewID(), f.fIn})
	if err != nil || len(facts) != 2 || facts[0].ID != f.fOut || facts[1].ID != f.fIn || facts[0].Severity != "critical" || facts[0].AssetType == "" {
		t.Errorf("facts %+v (%v)", facts, err)
	}
}
