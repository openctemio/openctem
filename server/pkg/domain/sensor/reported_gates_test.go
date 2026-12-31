package sensor

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/sensorproto/analyze"
)

// The platform gates sensors on capability names, and Sanitize drops every
// name it does not know from what a sensor reports. A gated name it does not
// know can therefore never be satisfied: the feature it guards is dead for
// every sensor, with no error. These tests keep the two lists together
// without a tool catalog or a capabilities table (both empty here).

func reportable(c string) bool {
	out := CapabilityReportInput{Capabilities: []string{c}}.Sanitize(map[string]bool{"nuclei": true}, nil)
	return slices.Contains(out.Capabilities, c)
}

var versionedName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+@[0-9]+$`)

// notAcceptedYet are gated names that are still dropped from every report, on
// purpose: each would let a sensor's own word admit it to jobs that need
// isolation, which is a decision of its own. Nothing can claim those jobs
// until then. An entry that becomes reportable fails the test.
var notAcceptedYet = map[string]bool{
	"shared.isolation@1":      true,
	CapabilityIsolationStrong: true,
}

// Every versioned capability name written anywhere in the server's code must
// survive a sensor's report.
func TestEveryNamedCapabilityCanBeReported(t *testing.T) {
	found := map[string]string{}
	fset := token.NewFileSet()
	for _, root := range []string{"../../../pkg", "../../../internal", "../../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
					if s, err := strconv.Unquote(l.Value); err == nil && versionedName.MatchString(s) {
						found[s] = path
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) < 10 {
		t.Fatalf("the scan found only %d capability names: is it looking in the right place?", len(found))
	}
	for c, path := range found {
		if notAcceptedYet[c] {
			if reportable(c) {
				t.Errorf("%s is accepted now: remove it from notAcceptedYet", c)
			}
			continue
		}
		if !reportable(c) {
			t.Errorf("%s (%s) is dropped from every sensor report: list it in sensorWideCapabilities", c, path)
		}
	}
}

// Gated names without a version, or built from a prefix.
func TestEveryGatedCapabilityNameCanBeReported(t *testing.T) {
	names := []string{CapabilityValidate, "validate:nuclei", "retest:nuclei", "retest-templates:nuclei",
		"scan.ports", "monitor.web_content", "lookup.asn", "resolve.dns"}
	for _, k := range analyze.Kinds() {
		names = append(names, "analyze."+k.Name)
	}
	for _, c := range names {
		if !reportable(c) {
			t.Errorf("%s is dropped from every sensor report", c)
		}
	}
	for _, c := range []string{"analyze.unknown.v1", "feed.relay@2", "shared.isolation", "made.up@1"} {
		if reportable(c) {
			t.Errorf("unknown capability %s was kept", c)
		}
	}
}
