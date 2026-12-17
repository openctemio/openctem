package rulesuggest

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/contentrule"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeContent struct {
	suffixes []Count
	calls    int
}

func (f *fakeContent) InternalDomainSuffixes(context.Context, shared.ID, *shared.DataScope, int) ([]Count, error) {
	f.calls++
	return f.suffixes, nil
}

type fakeContentRules struct{ list []*contentrule.StoredRule }

func (f *fakeContentRules) List(context.Context, shared.ID) ([]*contentrule.StoredRule, error) {
	return f.list, nil
}

func contentService(c *fakeContent, r *fakeContentRules) *Service {
	svc := NewService(&fakeStore{}, &fakeSettings{}, &fakeGroupRules{})
	svc.SetContentKinds(c, r)
	return svc
}

func TestContentRule_InternalHostsFromDataThenTemplate(t *testing.T) {
	c := &fakeContent{suffixes: []Count{{"corp.example.com", 30}, {"dev.example.org", 4}, {"bad suffix", 2}}}
	existing := &fakeContentRules{list: []*contentrule.StoredRule{{Kind: contentrule.KindSecret, Rule: contentrule.Rule{ID: "mine",
		Matchers: []contentrule.Matcher{{Location: contentrule.LocBody, Keywords: []string{".dev.example.org", ".corp"}}}}}}}
	res, err := contentService(c, existing).Suggest(context.Background(), shared.NewID(), Request{Kind: KindContentRule, WithData: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(res), ","); got != "data.internalHost.corp.example.com,template.internalTLDs" {
		t.Fatalf("got %s", got)
	}
	if res.Suggestions[1].Params["names"] != ".internal, .local, .lan, .intranet" {
		t.Fatalf("the template leaves out the keyed .corp: %v", res.Suggestions[1].Params)
	}
	for _, s := range res.Suggestions {
		d := s.Rule.(ContentRuleDraft)
		if !s.Tighten || d.Kind != string(contentrule.KindSecret) || d.Rule.Secret.Category != contentrule.CategoryInternalHost {
			t.Fatalf("%s: %+v", s.ID, d)
		}
		// Every draft is a rule the domain accepts.
		r := d.Rule
		if err := r.Validate(contentrule.KindSecret); err != nil {
			t.Fatalf("%s: refused by the domain: %v", s.ID, err)
		}
	}
}

func TestContentRule_TemplateOnlyWithoutDataAndCoveredAll(t *testing.T) {
	c := &fakeContent{suffixes: []Count{{"corp.example.com", 3}}}
	res, err := contentService(c, &fakeContentRules{}).Suggest(context.Background(), shared.NewID(), Request{Kind: KindContentRule})
	if err != nil || strings.Join(ids(res), ",") != "template.internalTLDs" || c.calls != 0 {
		t.Fatalf("without data: %v %v (reads %d)", ids(res), err, c.calls)
	}
	all := &fakeContentRules{list: []*contentrule.StoredRule{{Kind: contentrule.KindSecret, Rule: contentrule.Rule{ID: "x",
		Matchers: []contentrule.Matcher{{Keywords: []string{".internal", ".corp", ".local", ".lan", ".intranet"}}}}}}}
	res, _ = contentService(c, all).Suggest(context.Background(), shared.NewID(), Request{Kind: KindContentRule})
	if len(res.Suggestions) != 0 {
		t.Fatalf("every internal name keyed: %v", ids(res))
	}
}
