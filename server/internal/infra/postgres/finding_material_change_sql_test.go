package postgres

import (
	"os"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// The material-change controller reads "internet exposed" through the shared
// definition, so it can never disagree with the asset list, the dashboard or
// the approval policy: an asset exposed only by its public exposure counts,
// one flagged only by is_internet_accessible counts, one with neither does not.
func TestStandingFactsUsesSharedInternetFacing(t *testing.T) {
	shared := asset.InternetFacingSQL("a")
	if !strings.Contains(standingFactsSQL, shared) {
		t.Fatalf("standingFactsSQL must use asset.InternetFacingSQL, got %s", standingFactsSQL)
	}
	// Both rules the shared predicate covers are in the SQL fragment.
	for _, want := range []string{"is_internet_accessible", "exposure = 'public'"} {
		if !strings.Contains(shared, want) {
			t.Fatalf("shared predicate lost %q: %s", want, shared)
		}
	}
	// The Go mirror agrees on the same three cases.
	cases := []struct {
		accessible bool
		exposure   asset.Exposure
		want       bool
	}{
		{true, asset.ExposurePrivate, true},
		{false, asset.ExposurePublic, true},
		{false, asset.ExposurePrivate, false},
	}
	for _, c := range cases {
		if got := asset.InternetFacing(c.accessible, c.exposure); got != c.want {
			t.Errorf("InternetFacing(%v,%v)=%v want %v", c.accessible, c.exposure, got, c.want)
		}
	}
}

// No query in the controller reads the column alone.
func TestMaterialChangeSourceHasNoBareInternetColumn(t *testing.T) {
	src, err := os.ReadFile("finding_material_change.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "a.is_internet_accessible") {
		t.Fatal("finding_material_change.go reads a.is_internet_accessible alone; use asset.InternetFacingSQL")
	}
}
