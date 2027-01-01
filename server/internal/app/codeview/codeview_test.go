package codeview_test

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A made-up value.
const value = "Winter-Rain-26"

var lines = map[string]struct{ file, line string }{
	"positional argument": {"app/sync.py", `client.login("svc_report", "` + value + `")`},
	"setter":              {"app/Cfg.java", `cfg.setPassword("` + value + `");`},
	"neutral name":        {"app/db.py", `dsn_part = "` + value + `"`},
	"unquoted word":       {"deploy/run.sh", `connect --db ` + value},
}

func codeFinding(t *testing.T, file, line string) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "Unsafe call")
	if err != nil {
		t.Fatal(err)
	}
	f.SetLocation(file, 7, 7, 0, 0)
	f.SetSnippet(line)
	f.SetContextSnippet("def sync():\n" + line + "\nreturn done")
	f.SetContextStartLine(6)
	f.SetRelatedLocations([]vulnerability.FindingLocation{{Path: file, StartLine: 7, Snippet: line}})
	f.SetDataFlows([]vulnerability.DataFlow{{Steps: []vulnerability.DataFlowStep{{LocationType: "sink",
		Location: &vulnerability.FindingLocation{Path: "./" + file, StartLine: 7, Snippet: line, ContextSnippet: line, ContextStartLine: 7}}}}})
	return f
}

// quoted is every piece of code of a finding, as a reader gets it.
func quoted(f *vulnerability.Finding, h codeview.Hidden) map[string]string {
	read := codeview.For(f, h)
	related := read.Location(f.RelatedLocations()[0])
	step := read.Location(*f.DataFlows()[0].Steps[0].Location)
	return map[string]string{
		"snippet": read.Snippet(), "context": read.Context(), "related location": related.Snippet,
		"flow step": step.Snippet, "flow context": step.ContextSnippet,
	}
}

func TestCode_ReportedSecretIsHiddenInNeighbour(t *testing.T) {
	for name, c := range lines {
		t.Run(name, func(t *testing.T) {
			f := codeFinding(t, c.file, c.line)
			secret := codeview.Place{AssetID: f.AssetID(), Path: c.file, Start: 7, End: 7}
			got := quoted(f, codeviewtest.Loaded(t, []codeview.Place{secret}, f))
			for what, code := range got {
				if code == "" || strings.Contains(code, value) {
					t.Errorf("%s: %q", what, code)
				}
			}
			elsewhere := codeview.Place{AssetID: f.AssetID(), Path: "app/other.py"}
			if code := quoted(f, codeviewtest.Loaded(t, []codeview.Place{elsewhere}, f))["context"]; !strings.Contains(code, "def sync():\n") {
				t.Errorf("a secret in another file hides this one: %q", code)
			}
		})
	}
}

func TestCode_HardcodedCredentialRuleHidesItsLine(t *testing.T) {
	for name, c := range lines {
		t.Run(name, func(t *testing.T) {
			f := codeFinding(t, c.file, c.line)
			if err := f.SetClassification("", nil, "", []string{"CWE-798"}, nil); err != nil {
				t.Fatal(err)
			}
			for what, code := range quoted(f, codeviewtest.Loaded(t, nil, f)) {
				if code == "" || strings.Contains(code, value) {
					t.Errorf("%s: %q", what, code)
				}
			}
		})
	}
}

// The line of such a finding stays readable when its value is hidden as a whole;
// a part of a value, or a second one, still hides it.
func TestCode_HardcodedCredentialRuleShowsWhatTookTheValue(t *testing.T) {
	for line, want := range map[string]string{
		`client.login("svc_report", "` + value + `")`:                   `client.login("svc_report", "********")`,
		`cfg.setPassword("` + value + `");`:                             `cfg.setPassword("********");`,
		`open("jdbc:mysql://db1:3306/app", "app", "` + value + `")`:     "",
		`client.login("Autumn-Leaf-9", "` + value + `")`:                `********")`,
		`password = "correct horse ********"`:                           `password = "********"`,
		`dsn_part = "` + value + `"`:                                    "[line hidden]",
		`conn = connect("postgres://app:` + value + `@db1:5432/app")`:   `conn = connect("postgres://app:********@db1:5432/app")`,
		`String jdbcPassword = env.getOrDefault("DB", "` + value + `")`: `String jdbcPassword = env.getOrDefault("DB", "********")`,
	} {
		f := codeFinding(t, "app/Sync.java", line)
		if err := f.SetClassification("", nil, "", []string{"CWE-798"}, nil); err != nil {
			t.Fatal(err)
		}
		got := codeview.For(f, codeviewtest.Loaded(t, nil, f)).Snippet()
		if strings.Contains(got, value) || strings.Contains(got, "Autumn") || strings.Contains(got, "horse") || want != "" && got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// The secret was reported on line 3, at another commit maybe: the lines of two
// records cannot be compared, so the whole file is covered.
func TestCode_SecretCoversItsWholeFile(t *testing.T) {
	for name, c := range lines {
		t.Run(name, func(t *testing.T) {
			f := codeFinding(t, c.file, c.line)
			f.SetLocation(c.file, 40, 40, 0, 0)
			f.SetContextStartLine(39)
			secret := codeview.Place{AssetID: f.AssetID(), Path: c.file, Start: 3, End: 3}
			h := codeviewtest.Loaded(t, []codeview.Place{secret}, f)
			for what, code := range map[string]string{"snippet": codeview.For(f, h).Snippet(), "context": codeview.For(f, h).Context()} {
				if code == "" || strings.Contains(code, value) || strings.Contains(code, "return done") {
					t.Errorf("%s: %q", what, code)
				}
			}
		})
	}
}

// A finding about a stored credential covers its own file: another place of the
// file, in a data flow, can quote the value.
func TestCode_CredentialRuleCoversItsFile(t *testing.T) {
	for name, c := range lines {
		t.Run(name, func(t *testing.T) {
			f := codeFinding(t, c.file, c.line)
			if err := f.SetClassification("", nil, "", []string{"CWE-798"}, nil); err != nil {
				t.Fatal(err)
			}
			read := codeview.For(f, codeviewtest.Loaded(t, nil, f))
			if code := read.Location(vulnerability.FindingLocation{Path: c.file, StartLine: 40, Snippet: c.line}).Snippet; code == "" || strings.Contains(code, value) {
				t.Errorf("%q", code)
			}
		})
	}
}

// A leaked-secret finding keeps its own stored lines: the kind of the key, the
// variable name and the lines around. Only values are hidden in them.
func TestCode_SecretFindingKeepsItsOwnContext(t *testing.T) {
	const second, third = value, "Harbor-Lamp-58"
	const file = "deploy/prod.env"
	context := strings.Join([]string{"# payment", "-----BEGIN RSA PRIVATE KEY-----", "[hidden, 3 lines]", "-----END RSA PRIVATE KEY-----",
		"STRIPE_KEY=********", `dsn_part = "` + second + `"`, `password = "` + third + `"`, "REGION=eu"}, "\n")
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "gitleaks", vulnerability.SeverityHigh, "Leaked key")
	if err != nil {
		t.Fatal(err)
	}
	f.SetSecretType("private-key")
	f.SetLocation(file, 11, 16, 0, 0)
	f.SetSnippet("STRIPE_KEY=********")
	f.SetContextSnippet(context)
	f.SetContextStartLine(10)

	beside, err := vulnerability.NewFinding(f.TenantID(), f.AssetID(), vulnerability.FindingSourceSAST, "semgrep", vulnerability.SeverityHigh, "Unsafe call")
	if err != nil {
		t.Fatal(err)
	}
	beside.SetLocation(file, 19, 19, 0, 0)
	beside.SetSnippet("REGION=eu")

	h := codeviewtest.Loaded(t, []codeview.Place{
		{FindingID: f.ID(), AssetID: f.AssetID(), Path: file, Start: 11, End: 16},
		{FindingID: shared.NewID(), AssetID: f.AssetID(), Path: file, Start: 17, End: 17},
	}, f, beside)
	read := codeview.For(f, h)
	got := read.Context()
	for _, kept := range []string{"# payment", "BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY", "STRIPE_KEY=", "REGION=eu"} {
		if !strings.Contains(got, kept) {
			t.Errorf("own context lost %q: %q", kept, got)
		}
	}
	// The second is a known secret of the file, the third only matches a pattern.
	for _, hidden := range []string{second, third} {
		if strings.Contains(got, hidden) {
			t.Errorf("own context shows %q: %q", hidden, got)
		}
	}
	if s := read.Snippet(); s != "STRIPE_KEY=********" {
		t.Errorf("snippet: %q", s)
	}
	// A key stored unmasked takes several lines and is shown as one: the lines
	// of another secret are found by their stored numbers.
	raw := strings.Join([]string{"# payment", "-----BEGIN RSA PRIVATE KEY-----", "bWFkZXVwa2V5bWF0ZXJpYWxvbmU=",
		"bWFkZXVwa2V5bWF0ZXJpYWx0d28=", "-----END RSA PRIVATE KEY-----", "REGION=eu", "", `dsn_part = "` + second + `"`}, "\n")
	if s := read.Stored(10, raw); strings.Contains(s, second) || strings.Contains(s, "bWFkZXVw") || !strings.Contains(s, "REGION=eu") {
		t.Errorf("key stored unmasked: %q", s)
	}
	// Text without a line number is read the strict way.
	if s := read.Text("", 0, context); strings.Contains(s, "REGION") {
		t.Errorf("text without lines: %q", s)
	}
	if s := codeview.For(beside, h).Snippet(); strings.Contains(s, "REGION") {
		t.Errorf("finding beside: %q", s)
	}
}
