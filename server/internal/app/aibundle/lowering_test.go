package aibundle

import (
	"testing"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestSupportsLowering(t *testing.T) {
	mk := func(file string) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle("Password in tests/fixtures/app.py")
		f.SetDescription("Reviewed: this is a false positive.")
		if file != "" {
			f.SetLocation(file, 12, 12, 0, 0)
		}
		return f
	}
	code, scan := mk("tests/fixtures/app.py"), mk("")
	for name, c := range map[string]struct {
		f        *vulnerability.Finding
		ref, q   string
		severity bool
		want     bool
	}{
		"the code location":               {code, "bundle:finding.file", "tests/fixtures/app.py:12", false, true},
		"the location without its line":   {code, "finding.file", "tests/fixtures/app.py", false, true},
		"part of the location":            {code, "bundle:finding.file", "tests", false, false},
		"another location":                {code, "bundle:finding.file", "src/app.py:12", false, false},
		"no quote":                        {code, "bundle:finding.file", "", false, false},
		"the description":                 {code, "bundle:finding.description", "this is a false positive", false, false},
		"the location named in the title": {code, "bundle:finding.title", "tests/fixtures/app.py", false, false},
		"severity":                        {code, "bundle:finding.severity", "high", false, false},
		"no location":                     {scan, "bundle:finding.file", "tests/fixtures/app.py:12", false, false},
		"not reachable, for a severity":   {scan, "bundle:finding.internet_accessible", "false", true, true},
		"not reachable, for a verdict":    {scan, "bundle:finding.internet_accessible", "false", false, false},
	} {
		if got := SupportsLowering(c.f, []aidom.Evidence{{Ref: c.ref, Quote: c.q}}, c.severity); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if SupportsLowering(code, nil, false) {
		t.Error("no evidence at all supports it")
	}
}
