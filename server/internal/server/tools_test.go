package server

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Each operator command in the API image is a link to the server binary:
// the link's name selects the command, and any other name runs the server.
func TestToolFor(t *testing.T) {
	for _, argv0 := range []string{
		"/app/bootstrap-admin", "./refingerprint", "repomerge", "/app/ci-trust-scope-plan", "/app/asset-canonical",
		"/app/receipt-reattribute", "/app/finding-practice", "/app/finding-source-backfill", "/app/compliance-checks",
		"/app/provider-addresses", "/app/recovery-kit",
	} {
		if toolFor(argv0) == nil {
			t.Errorf("toolFor(%q) = nil, want the command", argv0)
		}
	}
	for _, argv0 := range []string{"/app/server", "./server", "server", "", "/app/bootstrap-admin/x", "bootstrap-admin.exe"} {
		if toolFor(argv0) != nil {
			t.Errorf("toolFor(%q) runs a command, want the server", argv0)
		}
	}
}

// Every place that packages the commands names all of them: a link missing
// from the image list makes the command unavailable in the published image,
// whatever this binary can do (recovery-kit was missing from v0.32.0 on).
func TestToolLinksArePackaged(t *testing.T) {
	want := make([]string, 0, len(tools))
	for name := range tools {
		want = append(want, name)
	}
	slices.Sort(want)
	list := regexp.MustCompile(`for t in ([a-z -]+); do`)
	for _, file := range []string{"../../Dockerfile", "../../../.github/scripts/release/build-dist.sh"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, m := range list.FindAllStringSubmatch(string(src), -1) {
			if names := strings.Fields(m[1]); slices.Contains(names, "bootstrap-admin") {
				got = names
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s links %v, the server binary has %v", file, got, want)
		}
	}
}
