package scope

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type otherNames struct {
	list  []scopedom.OtherName
	err   error
	asked [][]string
}

func (o *otherNames) OtherNames(_ context.Context, _ shared.ID, names []string) ([]scopedom.OtherName, error) {
	o.asked = append(o.asked, names)
	return o.list, o.err
}

func otherNameService(t *testing.T, typ scopedom.ExclusionType, pattern string, r *otherNames) (*Service, shared.ID) {
	t.Helper()
	tenant := shared.NewID()
	e, err := scopedom.NewExclusion(tenant, typ, pattern, "test", nil, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Approve("approver"); err != nil {
		t.Fatal(err)
	}
	s := NewService(nil, &activeByTenant{list: map[shared.ID][]*scopedom.Exclusion{tenant: {e}}}, nil, logger.NewNop())
	s.SetOtherNames(r)
	return s, tenant
}

func excludedValues(t *testing.T, s *Service, tenant shared.ID, values ...string) ([]string, error) {
	t.Helper()
	byID, cands := map[shared.ID]string{}, []ExclusionCandidate{}
	for _, v := range values {
		id := shared.NewID()
		byID[id], cands = v, append(cands, ExclusionCandidate{ID: id, Values: []string{v}})
	}
	hit, err := s.ExcludedTargets(context.Background(), tenant.String(), cands)
	var out []string
	for id := range hit {
		out = append(out, byID[id])
	}
	slices.Sort(out)
	return out, err
}

func TestOtherNames_LeaveOutTheAsset(t *testing.T) {
	r := &otherNames{list: []scopedom.OtherName{
		{Asset: "New.example.com", Name: "old.example.com", Kind: scopedom.OtherNameFormer},
		{Asset: "free.example.com", Name: "older.example.com", Kind: scopedom.OtherNameFormer},
	}}
	s, tenant := otherNameService(t, scopedom.ExclusionTypeDomain, "old.example.com", r)
	got, err := excludedValues(t, s, tenant, "new.example.com", "https://new.example.com:8443/a", "NEW.example.com.", "free.example.com", "old.example.com", "203.0.113.5")
	if want := []string{"NEW.example.com.", "https://new.example.com:8443/a", "new.example.com", "old.example.com"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("excluded %v (%v), want %v", got, err, want)
	}
	// One question, without what the exclusion holds itself and without addresses.
	if len(r.asked) != 1 || slices.Contains(r.asked[0], "old.example.com") || slices.Contains(r.asked[0], "203.0.113.5") {
		t.Errorf("asked for %v", r.asked)
	}
	refs, err := s.ExclusionsMatching(context.Background(), tenant.String(), []string{"new.example.com", "free.example.com"})
	if err != nil || len(refs) != 1 || len(refs["new.example.com"]) != 1 {
		t.Fatalf("rules %v (%v)", refs, err)
	}
	if text := refs["new.example.com"][0].ResolvedText(); text != "another name of this asset is excluded" {
		t.Errorf("the reason reads %q", text)
	}
	ref := refs["new.example.com"][0]
	if ref.KnownAs != "old.example.com" || ref.Pattern != "old.example.com" || ref.OtherName != scopedom.OtherNameFormer {
		t.Errorf("the rule %+v", ref)
	}
	if got := ref.WithoutNames(); got.KnownAs+got.Pattern+got.ID+got.ResolvedName != "" || got.OtherName != scopedom.OtherNameFormer {
		t.Errorf("without names: %+v", got)
	}
	// A refusal goes to readers nobody checked.
	refusal, _ := json.Marshal(scopedom.NewRefusal("new.example.com", scopedom.RefusalExcluded, &ref, 0))
	if strings.Contains(string(refusal), "old.example.com") || strings.Contains(string(refusal), ref.ID) {
		t.Errorf("the refusal names the exclusion: %s", refusal)
	}
}

func TestOtherNames_FailedReadIsAnError(t *testing.T) {
	broken := errors.New("no connection")
	s, tenant := otherNameService(t, scopedom.ExclusionTypeDomain, "old.example.com", &otherNames{err: broken})
	if _, err := excludedValues(t, s, tenant, "new.example.com"); !errors.Is(err, broken) {
		t.Fatalf("got %v", err)
	}
}

// Only an exclusion of a name or a repository is compared with other names.
func TestOtherNames_NotReadForOtherKinds(t *testing.T) {
	for typ, pattern := range map[scopedom.ExclusionType]string{
		scopedom.ExclusionTypeURL:       "https://old.example.com/admin",
		scopedom.ExclusionTypeIPAddress: "203.0.113.9",
	} {
		r := &otherNames{list: []scopedom.OtherName{{Asset: "new.example.com", Name: "https://old.example.com/admin", Kind: scopedom.OtherNameFormer}}}
		s, tenant := otherNameService(t, typ, pattern, r)
		if got, err := excludedValues(t, s, tenant, "new.example.com"); err != nil || len(got) != 0 || len(r.asked) != 0 {
			t.Errorf("%s: excluded %v after %d reads (%v)", typ, got, len(r.asked), err)
		}
	}
}

func TestOtherNames_Repository(t *testing.T) {
	r := &otherNames{list: []scopedom.OtherName{{Asset: "github.com/acme/new", Name: "github.com/acme/old", Kind: scopedom.OtherNameFormer}}}
	s, tenant := otherNameService(t, scopedom.ExclusionTypeRepository, "github.com/acme/old", r)
	got, err := excludedValues(t, s, tenant, "github.com/acme/new", "https://GitHub.com/acme/new.git", "github.com/acme/newer")
	if want := []string{"github.com/acme/new", "https://GitHub.com/acme/new.git"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("excluded %v (%v), want %v", got, err, want)
	}
}
