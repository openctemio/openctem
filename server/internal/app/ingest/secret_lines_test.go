package ingest

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Made-up values only.
const (
	linesToken = "ghp_" + "9fK2xLq7RzT4mWv8Np3Yb6HcQ1sD5gJ0aBcD"
	linesPass  = "Tr0ub4dor-and-3"
	linesBody  = "Q0ZHSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx"
)

func secretReport(match, lines, state string) *ctis.Report {
	f := ctis.Finding{Type: ctis.FindingTypeSecret, Title: "Leaked secret", RuleID: "r",
		Location: &ctis.FindingLocation{Path: "config/app.env", StartLine: 12, EndLine: 12, Snippet: match, ContextSnippet: lines, ContextStartLine: 11},
		Secret:   &ctis.SecretDetails{MaskedValue: "ghp_********"}}
	if state != "" {
		if err := f.SetSecretFacts(ctis.SecretFacts{Lines: state}); err != nil {
			panic(err)
		}
	}
	return &ctis.Report{Tool: &ctis.Tool{Name: "betterleaks"}, Findings: []ctis.Finding{f}}
}

// SECURITY (R12): whatever a producer sends, no secret in the match or in the
// lines around it is kept. A mask exempts nothing but itself.
func TestSecretLines_Hostile(t *testing.T) {
	for _, c := range []struct{ name, lines, hidden string }{
		{"second secret in the lines", "MODE=fast\nTOKEN=ghp_********\nDB_PASSWORD=" + linesPass, linesPass},
		{"raw token beside asterisks", "a=******** " + linesToken, linesToken[4:]},
		{"raw key inside a hidden block", "-----BEGIN RSA PRIVATE KEY-----\n[hidden, 24 lines]\n" + linesBody + "\n-----END RSA PRIVATE KEY-----", linesBody},
		{"body without its BEGIN", linesBody + "\n-----END RSA PRIVATE KEY-----\nMODE=fast", linesBody},
		{"body without its END", "MODE=fast\n-----BEGIN RSA PRIVATE KEY-----\n" + linesBody, linesBody},
		{"payload in the BEGIN label", "-----BEGIN " + linesToken + " PRIVATE KEY-----", linesToken[4:]},
		{"key in a JSON string", `{"key": "-----BEGIN PRIVATE KEY-----\n` + linesBody + `\n-----END PRIVATE KEY-----\n"}`, linesBody},
	} {
		for _, where := range []string{"lines", "match"} {
			t.Run(c.name+", "+where, func(t *testing.T) {
				rep := secretReport("TOKEN=ghp_********", c.lines, ctis.SecretLinesAround)
				if where == "match" {
					rep = secretReport(c.lines, "", "")
				}
				redactReportSecrets(rep)
				b, _ := json.Marshal(rep)
				if strings.Contains(string(b), c.hidden) {
					t.Fatalf("kept: %s", b)
				}
			})
		}
	}
}

// otherCode is a secret finding that quotes code beside its own lines.
func otherCode(code string) *ctis.Report {
	rep := secretReport("TOKEN=ghp_********", "", "")
	loc := func() *ctis.FindingLocation {
		return &ctis.FindingLocation{Path: "config/app.env", StartLine: 3, Snippet: code, ContextSnippet: code, ContextStartLine: 3}
	}
	step := func() []ctis.DataFlowLocation {
		return []ctis.DataFlowLocation{{Path: "config/app.env", Line: 3, Content: code, ContextSnippet: code, ContextStartLine: 3, Label: code, Notes: code}}
	}
	f := &rep.Findings[0]
	f.RelatedLocations = []*ctis.FindingLocation{loc()}
	f.Stacks = []*ctis.StackTrace{{Frames: []*ctis.StackFrame{{Location: loc()}}}}
	f.Attachments = []*ctis.Attachment{{Regions: []*ctis.FindingLocation{loc()}}}
	f.DataFlow = &ctis.DataFlow{Sources: step(), Intermediates: step(), Sanitizers: step(), Sinks: step(), Summary: code}
	return rep
}

// SECURITY (R12): the other code of a secret finding is hidden like its lines:
// data flow steps, related locations, stack frames and attachments.
func TestSecretLines_OtherCodeOfTheFinding(t *testing.T) {
	half := len(linesPass) / 2
	for _, c := range []struct{ name, code, hidden string }{
		{"key body without its BEGIN", linesBody + "\n-----END RSA PRIVATE KEY-----\nMODE=fast", linesBody},
		{"key body without its END", "MODE=fast\n-----BEGIN RSA PRIVATE KEY-----\n" + linesBody, linesBody},
		{"base64 of the reported value", "v = " + base64.StdEncoding.EncodeToString([]byte(linesPass)), base64.StdEncoding.EncodeToString([]byte(linesPass))},
		{"reported value over two lines", `p = "` + linesPass[:half] + "\" +\n    \"" + linesPass[half:] + `"`, linesPass[half:]},
		{"second secret", "DB_PASSWORD=" + linesPass, linesPass},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := otherCode(c.code)
			rep.Findings[0].Secret.MaskedValue = linesPass // a producer that did not mask
			redactReportSecrets(rep)
			f := rep.Findings[0]
			for part, v := range map[string]any{"related": f.RelatedLocations, "stacks": f.Stacks, "attachments": f.Attachments, "data flow": f.DataFlow} {
				var b strings.Builder
				enc := json.NewEncoder(&b)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(v); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(b.String(), c.hidden) {
					t.Errorf("%s kept: %s", part, b.String())
				}
			}
		})
	}
}

// The other code of a secret finding stays readable, and its work is bounded.
func TestSecretLines_OtherCodeStays(t *testing.T) {
	const code = "client := connect(cfg.Host, cfg.Port)"
	rep := otherCode(code)
	redactReportSecrets(rep)
	f := rep.Findings[0]
	if f.DataFlow.Sources[0].Content != code || f.RelatedLocations[0].ContextSnippet != code || f.Stacks[0].Frames[0].Location.Snippet != code {
		t.Errorf("code without a secret changed: %+v", f.DataFlow.Sources[0])
	}
	long := otherCode(strings.Repeat("a = 1\n", maxSecretLines))
	redactReportSecrets(long)
	if got := long.Findings[0].DataFlow.Sinks[0]; got.Content != secretSnippetPlaceholder || got.ContextSnippet != secretSnippetPlaceholder {
		t.Errorf("text too long to read was kept: %d and %d bytes", len(got.Content), len(got.ContextSnippet))
	}
}

// R12: what a producer hid well is stored as it came, names and lines too.
func TestSecretLines_WellHiddenIsUnchanged(t *testing.T) {
	match := `password = "********"`
	lines := "# database settings of the shop\nDATABASE_CONNECTION_TIMEOUT_SECONDS=30\n" +
		"AWS_SECRET_ACCESS_KEY=********\nCACHE_DIRECTORY=/var/lib/shop/cache\n" +
		"-----BEGIN RSA PRIVATE KEY-----\n[hidden, 24 lines]\n-----END RSA PRIVATE KEY-----"
	p := &FindingProcessor{}
	rep := secretReport(match, lines, ctis.SecretLinesAround)
	redactReportSecrets(rep)
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks", vulnerability.SeverityHigh, "m")
	if err != nil {
		t.Fatal(err)
	}
	p.setFindingLocationFields(f, &rep.Findings[0], rep)
	p.setFindingTypeAndSpecializedFields(f, &rep.Findings[0])
	if f.Snippet() != match {
		t.Errorf("match %q", f.Snippet())
	}
	if f.ContextSnippet() != lines || f.ContextStartLine() != 11 {
		t.Errorf("lines from %d: %q", f.ContextStartLine(), f.ContextSnippet())
	}
	if got := f.SecretFacts().Lines; got != ctis.SecretLinesAround {
		t.Errorf("state %q", got)
	}
}

// R8, R14: the state and the lines agree. A state that says there are none
// keeps none, and one that promises lines that did not come says so.
func TestSecretLines_StateAgreesWithTheLines(t *testing.T) {
	for _, c := range []struct{ state, lines, wantState, wantLines string }{
		{ctis.SecretLinesOff, "MODE=fast", ctis.SecretLinesOff, ""},
		{ctis.SecretLinesNotInFiles, "MODE=fast", ctis.SecretLinesNotInFiles, ""},
		{ctis.SecretLinesUnreadable, "MODE=fast", ctis.SecretLinesUnreadable, ""},
		{ctis.SecretLinesAround, "", ctis.SecretLinesUnreadable, ""},
		{ctis.SecretLinesAround, "MODE=fast", ctis.SecretLinesAround, "MODE=fast"},
		{ctis.SecretLinesAround, strings.Repeat("MODE=fast\n", 2000), ctis.SecretLinesUnreadable, ""},
	} {
		rep := secretReport("TOKEN=ghp_********", c.lines, c.state)
		redactReportSecrets(rep)
		f := rep.Findings[0]
		facts, err := f.SecretFacts()
		if err != nil || facts == nil {
			t.Fatalf("%s: facts %v, %v", c.state, facts, err)
		}
		if facts.Lines != c.wantState || f.Location.ContextSnippet != c.wantLines {
			t.Errorf("%s with %d bytes: state %q, lines %q", c.state, len(c.lines), facts.Lines, f.Location.ContextSnippet)
		}
	}
}

// The work on one report is bounded: past the budget no lines are kept, and
// the findings stay.
func TestSecretLines_BudgetOfAReport(t *testing.T) {
	line := strings.Repeat("a = 1\n", 1000)
	one := secretReport("TOKEN=ghp_********", line, ctis.SecretLinesAround).Findings[0]
	rep := &ctis.Report{Tool: &ctis.Tool{Name: "betterleaks"}}
	n := maxSecretLinesPerReport/len(line) + 3
	for range n {
		f := one
		loc := *one.Location
		f.Location = &loc
		f.Extensions = nil
		_ = f.SetSecretFacts(ctis.SecretFacts{Lines: ctis.SecretLinesAround})
		rep.Findings = append(rep.Findings, f)
	}
	redactReportSecrets(rep)
	last := rep.Findings[n-1]
	facts, _ := last.SecretFacts()
	if len(rep.Findings) != n || rep.Findings[0].Location.ContextSnippet == "" {
		t.Fatal("a finding or its lines are missing")
	}
	if last.Location.ContextSnippet != "" || facts == nil || facts.Lines != ctis.SecretLinesUnreadable {
		t.Fatalf("past the budget: %d bytes, %+v", len(last.Location.ContextSnippet), facts)
	}
	if last.Location.Snippet != "TOKEN=ghp_********" {
		t.Fatalf("the lines used up the room of the matches: %q", last.Location.Snippet)
	}
}

// R9: facts are stored when known; a short secret's exact length is not.
func TestSecretFacts_Stored(t *testing.T) {
	yes, no := true, false
	p := &FindingProcessor{}
	for _, c := range []struct {
		name   string
		length int
		in     ctis.SecretFacts
		want   vulnerability.SecretFacts
	}{
		{"key", 1675, ctis.SecretFacts{KeyLines: 26, Passphrase: &yes, Placeholder: &no, Lines: ctis.SecretLinesOff},
			vulnerability.SecretFacts{Length: 1675, KeyLines: 26, Passphrase: &yes, Placeholder: &no, Lines: ctis.SecretLinesOff}},
		{"short", 0, ctis.SecretFacts{ShortLength: true}, vulnerability.SecretFacts{ShortLength: true}},
		{"short, exact length sent", 9, ctis.SecretFacts{}, vulnerability.SecretFacts{ShortLength: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cf := &ctis.Finding{Type: ctis.FindingTypeSecret, Secret: &ctis.SecretDetails{Length: c.length}}
			if err := cf.SetSecretFacts(c.in); err != nil {
				t.Fatal(err)
			}
			f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "betterleaks", vulnerability.SeverityHigh, "m")
			if err != nil {
				t.Fatal(err)
			}
			p.setFindingTypeAndSpecializedFields(f, cf)
			got, _ := json.Marshal(f.SecretFacts())
			want, _ := json.Marshal(c.want)
			if string(got) != string(want) {
				t.Fatalf("got %s, want %s", got, want)
			}
			if v, ok := f.Metadata()["secret_length"]; ok && c.length < 16 {
				t.Fatalf("exact length of a short secret kept: %v", v)
			}
		})
	}
}
