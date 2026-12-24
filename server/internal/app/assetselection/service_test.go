package assetselection

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// sizedStore matches n assets, out of them out of scope.
type sizedStore struct {
	n, out int
}

func (s sizedStore) SelectionCounts(_ context.Context, _ shared.ID, _ *filterspec.Where, limit, _ int) (Counts, error) {
	return Counts{Matched: min(s.n, limit+1), OutOfScope: s.out}, nil
}

func (s sizedStore) SelectionMembers(_ context.Context, _ *filterspec.Where, limit int) (Members, error) {
	return Members{Assets: make([]*assetgroup.ScanMember, min(s.n, limit)), Archived: 3}, nil
}

func (s sizedStore) SelectionReferencesExist(context.Context, shared.ID, selection.References) (bool, error) {
	return true, nil
}

// fullData is a data scope repository in which everybody sees everything.
type fullData struct{ datascope.Repository }

func (fullData) MayActNow(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

func (fullData) HasFullDataRole(context.Context, shared.ID, shared.ID) (bool, error) {
	return true, nil
}
func (fullData) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (fullData) MayReadAssets(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

// noAccess is fullData for a person who lost their access.
type noAccess struct{ fullData }

func (noAccess) MayReadAssets(context.Context, shared.ID, shared.ID) (bool, error) { return false, nil }

// cannotTell does not know who may read assets.
type cannotTell struct{ datascope.Repository }

var rule = []byte(`{"v":1,"filter":{"field":"tag","op":"in","value":["env:prod"]}}`)

func newSized(s sizedStore) *Service {
	return NewService(s, datascope.New(fullData{}, func(context.Context) datascope.Caller { return datascope.Caller{} }, nil))
}

// Spec R9: the numbers around the two limits.
func TestPreview_Limits(t *testing.T) {
	for name, c := range map[string]struct {
		store        sizedStore
		matched      int
		capped, over bool
	}{
		"none":                       {sizedStore{}, 0, false, false},
		"at the run limit":           {sizedStore{n: MaxTargets}, MaxTargets, false, false},
		"one over it":                {sizedStore{n: MaxTargets + 1}, MaxTargets + 1, false, true},
		"one over, one out of scope": {sizedStore{n: MaxTargets + 1, out: 1}, MaxTargets + 1, false, false},
		"at the match limit":         {sizedStore{n: MaxMatches, out: MaxTargets}, MaxMatches, false, false},
		"one over the match limit":   {sizedStore{n: MaxMatches + 1, out: MaxMatches}, MaxMatches, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := newSized(c.store).Preview(context.Background(),
				datascope.ListCaller{TenantID: shared.NewID().String(), UserID: shared.NewID().String()}, rule, selection.PurposeScan)
			if err != nil {
				t.Fatal(err)
			}
			if p.Matched != c.matched || p.MatchedCapped != c.capped || p.OverLimit != c.over || p.Limit != MaxTargets || p.Sample == nil {
				t.Fatalf("%+v", p)
			}
		})
	}
}

// Spec R9: all of the matches or none, never a part.
func TestResolveAs_AllOrNone(t *testing.T) {
	sel, err := assetlist.ParseSelection(rule, selection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}
	m, err := newSized(sizedStore{n: MaxMatches}).ResolveAs(context.Background(), shared.NewID(), shared.NewID(), sel)
	if err != nil || len(m.Assets) != MaxMatches || m.Archived != 3 {
		t.Fatalf("at the limit: %d, %v", len(m.Assets), err)
	}
	m, err = newSized(sizedStore{n: MaxMatches + 1}).ResolveAs(context.Background(), shared.NewID(), shared.NewID(), sel)
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != CodeTooLarge || len(m.Assets) != 0 {
		t.Fatalf("over the limit: %d, %v", len(m.Assets), err)
	}
}

// Spec R10: a suspended person's lookup refuses, and so does the resolution;
// nobody, and a service without a data scope, never mean "everything".
func TestResolveAs_FailsClosed(t *testing.T) {
	sel, err := assetlist.ParseSelection(rule, selection.PurposeScan)
	if err != nil {
		t.Fatal(err)
	}
	inactive := errors.New("not an active member")
	suspended := datascope.New(fullData{}, func(context.Context) datascope.Caller { return datascope.Caller{IsAdmin: true, IsOwner: true} }, nil)
	suspended.SetAdminLookup(func(context.Context, shared.ID, shared.ID) (bool, error) { return false, inactive })
	for name, c := range map[string]struct {
		scope *datascope.Enforcer
		user  shared.ID
	}{
		"suspended":      {suspended, shared.NewID()},
		"nobody":         {newSized(sizedStore{}).scope, shared.ID{}},
		"no data scope":  {nil, shared.NewID()},
		"no scope store": {datascope.New(nil, nil, nil), shared.NewID()},
		"no access":      {datascope.New(noAccess{}, nil, nil), shared.NewID()},
		"cannot tell":    {datascope.New(cannotTell{}, nil, nil), shared.NewID()},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := NewService(sizedStore{n: 5}, c.scope).ResolveAs(context.Background(), shared.NewID(), c.user, sel)
			if err == nil || len(m.Assets) != 0 {
				t.Fatalf("resolved %d assets, err %v", len(m.Assets), err)
			}
		})
	}
}
