package llm

import (
	"errors"
	"net/http"
	"slices"
	"testing"
)

// Reading only the names of the models: docs/specs/ai-model-field.md.

func modelsOnly(model string) []Spec {
	own := localSpec()
	own.Model, own.ModelsOnly, own.FindFormat = model, true, true
	return []Spec{own,
		{Provider: "openai", Model: model, APIKey: "sk-fake-0123456789", ModelsOnly: true},
		{Provider: "claude", Model: model, APIKey: "sk-fake-0123456789", ModelsOnly: true}}
}

// Scenario 1: no question goes to a model, whatever the list holds.
func TestCheck_ModelsOnlyAsksNoModel(t *testing.T) {
	for _, model := range []string{"", "typed"} {
		for _, spec := range modelsOnly(model) {
			for _, names := range [][]string{{"b", "a", "b", "a\nb"}, {"only"}} {
				want := slices.Compact(slices.Sorted(slices.Values(slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !ValidModel(n) }))))
				got, g, err := check(t, spec, list(names...))
				if err != nil || !slices.Equal(got.Models, want) || !got.ChooseModel || got.Model != "" || got.Window != "" {
					t.Errorf("%s %q: %+v %v", spec.Provider, model, got, err)
				}
				if len(g.got) != 1 || g.got[0].Method != http.MethodGet {
					t.Errorf("%s %q: %d requests", spec.Provider, model, len(g.got))
				}
			}
		}
	}
}

// Scenario 2.
func TestCheck_ModelsOnlyWithoutAList(t *testing.T) {
	for name, says := range map[string]answer{
		"not there":   {status: 404, body: `not found`},
		"not allowed": {status: 403, body: `{}`},
		"a page":      {status: 200, body: `<html>`},
		"redirect":    {status: 302, header: map[string]string{"Location": "https://other.example.com/v1/models"}},
	} {
		for _, spec := range modelsOnly("") {
			got, g, err := check(t, spec, says)
			if err != nil || len(got.Models) != 0 || !got.ChooseModel || got.ListDenied != (says.status == 403) || len(g.got) != 1 {
				t.Errorf("%s, %s: %+v %v, %d requests", name, spec.Provider, got, err, len(g.got))
			}
		}
	}
	azure := modelsOnly("")[0]
	azure.BaseURL = "https://team-1.openai.azure.com/openai/v1"
	if got, g, err := check(t, azure); err != nil || got.Models != nil || len(g.got) != 0 {
		t.Errorf("azure: %+v %v, %d requests", got, err, len(g.got))
	}
}

// Scenario 3: the format is not searched either.
func TestCheck_ModelsOnlyRefused(t *testing.T) {
	for _, spec := range modelsOnly("typed") {
		got, g, err := check(t, spec, answer{status: 401, body: `{"error":"` + secretText + `"}`})
		if !errors.Is(err, ErrAuthFailed) || got.Format != "" || got.ChooseModel || len(g.got) != 1 {
			t.Errorf("%s: %+v %v, %d requests", spec.Provider, got, err, len(g.got))
		}
	}
}
