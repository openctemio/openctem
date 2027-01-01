package handler

import "testing"

func TestScopeModeLabel(t *testing.T) {
	if got := scopeModeLabel(nil); got != "all-tenant-assets" {
		t.Fatalf("nil → %q", got)
	}
	if got := scopeModeLabel([]string{}); got != "all-tenant-assets" {
		t.Fatalf("empty → %q", got)
	}
	if got := scopeModeLabel([]string{"x"}); got != "targeted" {
		t.Fatalf("non-empty → %q", got)
	}
}

func TestCapStrings(t *testing.T) {
	if got := capStrings([]string{"a", "b", "c"}, 2); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if got := capStrings([]string{"a"}, 2); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}
