package scmapp

import (
	"errors"
	"testing"
)

func TestPickGitLabConnection(t *testing.T) {
	c := func(host, group string) GitLabConnection { return GitLabConnection{Host: host, GroupPath: group} }
	if _, err := PickGitLabConnection(nil, "h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("none: %v", err)
	}
	// Deepest first, one instance: the first wins.
	got, err := PickGitLabConnection([]GitLabConnection{c("h/x", "a/b"), c("h/x", "a")}, "h")
	if err != nil || got.GroupPath != "a/b" {
		t.Fatalf("one instance: %v %v", got, err)
	}
	// The exact address wins over a deeper group of another instance.
	got, err = PickGitLabConnection([]GitLabConnection{c("h/two", "a/b"), c("H/One/", "a")}, "h/one")
	if err != nil || got.Host != "H/One/" {
		t.Fatalf("exact: %v %v", got, err)
	}
	// A host-only connection is that instance for a run naming no path.
	got, err = PickGitLabConnection([]GitLabConnection{c("h/two", "a/b"), c("h", "a")}, "h")
	if err != nil || got.Host != "h" {
		t.Fatalf("root instance: %v %v", got, err)
	}
	// Two instances, neither named: refused.
	for _, host := range []string{"h", "h/three"} {
		if got, err := PickGitLabConnection([]GitLabConnection{c("h/one", "a/b"), c("h/two", "a")}, host); !errors.Is(err, ErrAmbiguousGitLab) {
			t.Fatalf("%s: %v %v", host, got, err)
		}
	}
}
