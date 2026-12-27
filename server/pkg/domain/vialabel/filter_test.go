package vialabel

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestParseFilter(t *testing.T) {
	id := shared.NewID().String()
	for in, want := range map[string]string{"": "", " ANY ": "any", id: id} {
		if got, err := ParseFilter(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"api_key", "1", "' OR 1=1 --", id + "0"} {
		if _, err := ParseFilter(in); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%q: %v, want a validation error", in, err)
		}
	}
	if _, err := NormalizeFilter(""); err == nil {
		t.Error("a list field takes an empty value")
	}
}
