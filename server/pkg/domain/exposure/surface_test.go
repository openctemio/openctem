package exposure_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
)

// Every event type is classified: it has a producer and is part of the attack
// surface, or it has none yet. A new type fails here until someone decides.
func TestSurfaceEventTypes_ClassifiesEveryType(t *testing.T) {
	surface, unproduced := exposure.SurfaceEventTypes(), exposure.UnproducedEventTypes()
	for _, et := range exposure.AllEventTypes() {
		if slices.Contains(surface, et) == slices.Contains(unproduced, et) {
			t.Errorf("%s must be in exactly one of SurfaceEventTypes and UnproducedEventTypes", et)
		}
	}
	if len(surface)+len(unproduced) != len(exposure.AllEventTypes()) {
		t.Errorf("%d surface + %d unproduced types, want %d", len(surface), len(unproduced), len(exposure.AllEventTypes()))
	}
}

// The list and the producers agree both ways: a type some code writes is an
// attack surface type, and no listed type is one nothing writes (a figure must
// never name a category no check can fill, research/22 P0-13).
func TestSurfaceEventTypes_EveryProducedTypeIsListed(t *testing.T) {
	names := constantNames(t)
	surface := exposure.SurfaceEventTypes()
	qualified := regexp.MustCompile(`\b(?:exposure|exposuredom|expdom)\.(EventType[A-Z]\w*)`)
	plain := regexp.MustCompile(`\b(EventType[A-Z]\w*)\b`)
	seen := map[exposure.EventType]bool{}
	check := func(path string, re *regexp.Regexp) {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			et, ok := names[m[1]]
			if !ok {
				continue
			}
			seen[et] = true
			if !slices.Contains(surface, et) {
				t.Errorf("%s names %s (%s), which SurfaceEventTypes does not list", path, m[1], et)
			}
		}
	}
	for _, root := range []string{"../../../internal", "../../../pkg"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			slash := filepath.ToSlash(path)
			if d.IsDir() {
				// The domain declares every type; the CTEM-ID mapping names
				// types for its catalog, not as a producer.
				if strings.HasSuffix(slash, "pkg/domain/exposure") || strings.HasSuffix(slash, "pkg/domain/ctemid") {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				check(path, qualified)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check("template_match.go", plain)
	for _, et := range surface {
		if !seen[et] {
			t.Errorf("%s is listed in SurfaceEventTypes but nothing produces it", et)
		}
	}
}

// constantNames maps the Go constant names of value_objects.go to their values.
func constantNames(t *testing.T) map[string]exposure.EventType {
	t.Helper()
	src, err := os.ReadFile("value_objects.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]exposure.EventType{}
	for _, m := range regexp.MustCompile(`(EventType[A-Z]\w*)\s+EventType = "([a-z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
		out[m[1]] = exposure.EventType(m[2])
	}
	if len(out) != len(exposure.AllEventTypes()) {
		t.Fatalf("%d constants parsed, %d types", len(out), len(exposure.AllEventTypes()))
	}
	return out
}
