package handler

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The console names the filter fields it may send (page-filter-fields.ts): the
// same as the server takes, so the panel says truly what is not used.
func TestPageFilterFields_TheConsoleKnowsThem(t *testing.T) {
	src, err := os.ReadFile("../../../../../web/src/features/assistant/lib/page-filter-fields.ts")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, f := range vulnerability.FindingFields.Fields() {
		if PageFilterField(f) {
			want = append(want, f.Name)
		}
	}
	slices.Sort(want)
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^  '([a-z0-9_]+)',$`).FindAllStringSubmatch(string(src), -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Errorf("page-filter-fields.ts lists\n%q\nthe server takes\n%q", got, want)
	}
}
