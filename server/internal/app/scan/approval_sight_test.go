package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// personActScope: full has every asset; everybody else gets stub's refusals.
type personActScope struct {
	*stubActScope
	full shared.ID
}

func (p *personActScope) Restricted(context.Context, shared.ID) (bool, error) { return true, p.err }

func (p *personActScope) RestrictedPerson(_ context.Context, _, person shared.ID) (bool, error) {
	return person != p.full, p.err
}

func (p *personActScope) CheckPerson(ctx context.Context, _ shared.ID, in actscope.Input) (*actscope.Decision, error) {
	return p.Check(ctx, in)
}

func TestPeopleSeeingTargets(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	full, limited, hidden := shared.NewID(), shared.NewID(), shared.NewID()
	act := &personActScope{full: full, stubActScope: &stubActScope{
		targets: map[string]string{"hidden.example.com": actscope.ReasonOutOfDataScope, "typed.example.com": actscope.ReasonNotAnAsset},
		assets:  map[shared.ID]bool{hidden: true}}}
	svc := &Service{actScope: act, logger: logger.NewNop(),
		assetGroupRepo: &stubGroupAssetsRepo{assets: []*assetgroup.GroupAsset{{ID: hidden, Name: "member.example.com", Type: "domain"}}}}
	defs := []scangov.Definition{
		{Targets: []string{"a.example.com"}},
		{Targets: []string{"a.example.com", "hidden.example.com"}},
		{Targets: []string{"typed.example.com"}},
		{AssetGroupIDs: []string{shared.NewID().String()}},
		{Targets: []string{"a.example.com"}, AssetSelection: map[string]any{"v": 99}},
	}
	got, err := svc.PeopleSeeingTargets(ctx, tenant, defs, []string{full.String(), limited.String()})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false, false, false, false} {
		if !got[i][full.String()] {
			t.Errorf("definition %d: full access sees everything", i)
		}
		if got[i][limited.String()] != want {
			t.Errorf("definition %d: limited sees every target = %v, want %v", i, !want, want)
		}
		if sees, err := svc.CallerSeesTargets(ctx, tenant, defs[i]); err != nil || sees != want {
			t.Errorf("definition %d: caller sees = %v (%v), want %v", i, sees, err, want)
		}
	}

	act.err = errors.New("db down")
	if _, err := svc.PeopleSeeingTargets(ctx, tenant, defs, []string{limited.String()}); err == nil {
		t.Error("a failed lookup is an error")
	}
	if sees, err := svc.CallerSeesTargets(ctx, tenant, defs[0]); err == nil || sees {
		t.Error("a failed lookup is an error")
	}
	if _, err := (&Service{}).CallerSeesTargets(ctx, tenant, defs[0]); err == nil {
		t.Error("no act scope is an error")
	}
}
