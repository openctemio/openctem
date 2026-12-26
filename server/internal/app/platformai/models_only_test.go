package platformai

import (
	"errors"
	"strings"
	"testing"

	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
)

// Reading only the names of the models: docs/specs/ai-model-field.md, scenarios 4, 7 and 8.

func TestTest_ModelsOnly(t *testing.T) {
	svc, _, audit, sent, actor := tested(t)
	named := Input{Provider: "claude", APIKey: cst.Strp("sk-typed-9876543210"), ModelsOnly: true}
	odd := named
	odd.Model, odd.AllowedModels = "half a na", []string{"other"}
	for i, in := range []Input{named, odd} {
		if _, err := svc.Test(t.Context(), actor(), &in, "", ""); err != nil || len(*sent) != i+1 {
			t.Fatalf("%d: %v, %d sent", i, err, len(*sent))
		}
		if p := (*sent)[i]; !p.ModelsOnly || p.Model != "" || p.APIKey != "sk-typed-9876543210" {
			t.Errorf("%d: models only %v, model %q", i, p.ModelsOnly, p.Model)
		}
	}
	if row := audit.JSON(t); !strings.Contains(row, `"models_only":true`) || strings.Contains(row, "sk-typed") {
		t.Errorf("audit: %s", row)
	}
	in := gateway()
	if _, err := svc.Test(t.Context(), actor(), &in, "", ""); err != nil || (*sent)[2].ModelsOnly {
		t.Errorf("a test: %v", err)
	}
}

func TestTest_ModelsOnlyNeedsTheKey(t *testing.T) {
	svc, _, _, sent, actor := tested(t)
	moved := gateway()
	moved.BaseURL, moved.APIKey, moved.Headers, moved.ModelsOnly = "https://10.0.0.9/v1", nil, nil, true
	if _, err := svc.Test(t.Context(), actor(), &moved, "", ""); !errors.Is(err, ErrKeyAgain) {
		t.Errorf("another address: %v", err)
	}
	none := Input{Provider: "claude", APIKey: cst.Strp(""), ModelsOnly: true}
	if _, err := svc.Test(t.Context(), actor(), &none, "", ""); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("no key: %v", err)
	}
	if len(*sent) != 0 {
		t.Errorf("%d sent", len(*sent))
	}
}
