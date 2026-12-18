package rulesuggest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/scanwindow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sla"
)

type fakeFindings struct {
	open, kev int
	types     []Count
	calls     int
}

func (f *fakeFindings) OpenFindingCount(_ context.Context, _ shared.ID, _ *shared.DataScope, _ []string, kevOnly bool) (int, error) {
	f.calls++
	if kevOnly {
		return f.kev, nil
	}
	return f.open, nil
}

func (f *fakeFindings) AssetTypeCounts(context.Context, shared.ID, *shared.DataScope, int) ([]Count, error) {
	f.calls++
	return f.types, nil
}

type fakeWindows struct{ list []*scanwindow.Policy }

func (f *fakeWindows) List(context.Context, shared.ID, scanwindow.Filter) ([]*scanwindow.Policy, error) {
	return f.list, nil
}

type fakeSLAs struct{ list []*sla.Policy }

func (f *fakeSLAs) ListByTenant(context.Context, shared.ID) ([]*sla.Policy, error) {
	return f.list, nil
}

type fakeAssignments struct {
	list []*accesscontrol.AssignmentRule
}

func (f *fakeAssignments) ListAssignmentRules(context.Context, shared.ID, accesscontrol.AssignmentRuleFilter) ([]*accesscontrol.AssignmentRule, error) {
	return f.list, nil
}

func moreService(store *fakeStore, fs *fakeFindings, w *fakeWindows, s *fakeSLAs, a *fakeAssignments) *Service {
	svc := NewService(store, &fakeSettings{}, &fakeGroupRules{})
	svc.SetMoreKinds(fs, w, s, a)
	return svc
}

func TestScanWindow_BlackoutsThatTighten(t *testing.T) {
	tid := shared.NewID()
	store := &fakeStore{tags: []Count{{"prod", 9}}, high: 2}
	res, err := moreService(store, &fakeFindings{}, &fakeWindows{}, &fakeSLAs{}, &fakeAssignments{}).
		Suggest(context.Background(), tid, Request{Kind: KindScanWindow, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Suggestions[0].ID != "data.tag.prod" {
		t.Fatalf("want the prod tag first: %v", ids(res))
	}
	for _, s := range res.Suggestions {
		d := s.Rule.(ScanWindowDraft)
		if !s.Tighten || d.Kind != string(scanwindow.KindBlackout) {
			t.Fatalf("%s: every window suggestion is a blackout marked tighten", s.ID)
		}
		// Each draft is a policy the domain accepts.
		if _, err := scanwindow.NewPolicy(tid, scanwindow.Spec{Name: d.Name, Enabled: true, Kind: scanwindow.Kind(d.Kind),
			MinTier: d.MinTier, Timezone: "UTC", Slots: d.Slots,
			Selector: scanwindow.Selector{Tags: d.Tags, Criticalities: d.Criticalities}}, nil, time.Now()); err != nil {
			t.Fatalf("%s: draft refused by the domain: %v", s.ID, err)
		}
	}

	// An existing intrusive-tier blackout over everything covers only the
	// intrusive template; an active-tier one over everything covers all.
	all := &scanwindow.Policy{Enabled: true, Kind: scanwindow.KindBlackout, MinTier: scanwindow.TierActive}
	res, err = moreService(store, &fakeFindings{}, &fakeWindows{list: []*scanwindow.Policy{all}}, &fakeSLAs{}, &fakeAssignments{}).
		Suggest(context.Background(), tid, Request{Kind: KindScanWindow, WithData: true})
	if err != nil || len(res.Suggestions) != 0 {
		t.Fatalf("a blackout over every target covers every suggestion: %v %v", ids(res), err)
	}
}

func TestSLAPolicy_KEVFirstAndCoveredSkipped(t *testing.T) {
	fs := &fakeFindings{open: 4, kev: 2}
	res, err := moreService(&fakeStore{}, fs, &fakeWindows{}, &fakeSLAs{}, &fakeAssignments{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindSLAPolicy, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Suggestions[0].ID != "data.kev" || res.Suggestions[0].Params[paramCount] != "2" {
		t.Fatalf("want the KEV cap from data first: %v", ids(res))
	}
	if has(res, "template.kev") != nil {
		t.Fatal("the KEV template repeats the data suggestion")
	}
	for _, s := range res.Suggestions {
		if !s.Tighten {
			t.Fatalf("%s: shorter windows tighten", s.ID)
		}
	}

	// No data read without a resolved scope.
	fs2 := &fakeFindings{open: 4, kev: 2}
	res, err = moreService(&fakeStore{}, fs2, &fakeWindows{}, &fakeSLAs{}, &fakeAssignments{}).
		Suggest(context.Background(), shared.NewID(), Request{Kind: KindSLAPolicy})
	if err != nil || fs2.calls != 0 || has(res, "data.kev") != nil {
		t.Fatalf("templates only without a scope: %v calls=%d %v", ids(res), fs2.calls, err)
	}
}

func TestAssignment_FromDataAndExistingRule(t *testing.T) {
	tid := shared.NewID()
	rule, err := accesscontrol.NewAssignmentRule(tid, "urgent",
		accesscontrol.AssignmentConditions{FindingSeverity: []string{"high", "critical"}}, shared.NewID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeFindings{open: 7, types: []Count{{"repository", 30}, {"not_a_type", 3}, {"host", 2}}}
	res, err := moreService(&fakeStore{}, fs, &fakeWindows{}, &fakeSLAs{}, &fakeAssignments{list: []*accesscontrol.AssignmentRule{rule}}).
		Suggest(context.Background(), tid, Request{Kind: KindAssignment, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"data.urgent", "template.urgent", "data.assetType.not_a_type", "template.code"} {
		if has(res, gone) != nil {
			t.Fatalf("%s must not be suggested: %v", gone, ids(res))
		}
	}
	if has(res, "data.assetType.repository") == nil || has(res, "data.assetType.host") == nil {
		t.Fatalf("asset types from data missing: %v", ids(res))
	}
	for _, s := range res.Suggestions {
		if s.Tighten {
			t.Fatalf("%s: routing findings to a team does not tighten", s.ID)
		}
	}
}

func TestMoreKinds_NotWiredIsAnError(t *testing.T) {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	for _, k := range []Kind{KindScanWindow, KindSLAPolicy, KindAssignment} {
		if _, err := svc.Suggest(context.Background(), shared.NewID(), Request{Kind: k}); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: want an error when not wired, got %v", k, err)
		}
	}
}
