package handler

import (
	"slices"
	"testing"
)

func TestMergeTags(t *testing.T) {
	if got := mergeTags([]string{"keep", "Web"}, []string{"web", " api ", ""}, true); !slices.Equal(got, []string{"keep", "Web", "api"}) {
		t.Fatalf("add = %v", got)
	}
	if got := mergeTags([]string{"keep", "Web"}, []string{"WEB", "absent"}, false); !slices.Equal(got, []string{"keep"}) {
		t.Fatalf("remove = %v", got)
	}
}

func TestUniqueIDs(t *testing.T) {
	got := uniqueIDs([]string{"A1", "a1", "b2"})
	if !slices.Equal(got, []string{"a1", "b2"}) {
		t.Fatalf("unique = %v", got)
	}
}
