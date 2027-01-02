package asset

import (
	"slices"
	"testing"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
)

// A tags cell separates tags with ";" or, without one, with ",".
func TestCSVImportTags(t *testing.T) {
	for _, c := range []struct {
		cell string
		want []string
	}{
		{"a,b", []string{"a", "b"}},
		{"a, b ,", []string{"a", "b"}},
		{"a;b", []string{"a", "b"}},
		// With a ";" in the cell, a comma belongs to its tag.
		{"owner:Doe, Jane;web", []string{"owner:Doe, Jane", "web"}},
		{"one", []string{"one"}},
		{"", nil},
	} {
		a, err := assetdom.NewAsset("tags.example.com", assetdom.AssetTypeDomain, assetdom.CriticalityMedium)
		if err != nil {
			t.Fatal(err)
		}
		if !(&csvImport{}).addTags(2, a, c.cell) {
			t.Fatalf("%q: row refused", c.cell)
		}
		got := slices.Clone(a.Tags())
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%q: tags = %q, want %q", c.cell, got, want)
		}
	}
}
