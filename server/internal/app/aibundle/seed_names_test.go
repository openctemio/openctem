package aibundle

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aiprompt"
	"github.com/openctemio/openctem/server/pkg/aimask"
)

// A known name is masked in the text a model reads, in whatever letters the
// organization writes it: the text was cleaned, so the name must be known in
// that spelling too.
func TestNewMasker_KnowsNamesAsTheCleanerWritesThem(t *testing.T) {
	names := []string{"Восток Монтаж", "Vostok Монтаж", "Ｖｏｓｔｏｋ Works", "Vos\u00adtok Building"}
	m, err := NewMasker(Input{RunKey: make([]byte, aimask.KeySize), Policy: aimask.FullPolicy(), OrgNames: names})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		text := "Login page of " + name + " is open"
		for kind, cleaned := range map[string]string{"text": aiprompt.Clean(text).Text, "code": aiprompt.CleanCode(text).Text} {
			got := m.MaskText(cleaned)
			if !strings.Contains(got, "ORG_") || got == cleaned {
				t.Errorf("%s: %q is not masked: %q", kind, name, got)
			}
		}
	}
}
