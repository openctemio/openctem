package mcpoauth

import (
	"slices"
	"testing"
)

func TestOfferedScopesAreReadingAndWork(t *testing.T) {
	want := append(ReadScopes(), ScopeWrite)
	slices.Sort(want)
	if got := OfferedScopes(); !slices.Equal(got, want) {
		t.Fatalf("OfferedScopes() = %v, want %v", got, want)
	}
}
