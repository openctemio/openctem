package notifymsg

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const credentialBody = "Zq7Rk2Vw9Xb4Nc6Mt8Yp3Ls5"

func credential() string { return "gh" + "p_" + credentialBody }

// A card cuts long text. A credential at the cut is masked first, or its
// first half would leave unrecognized.
func TestCards_CredentialAtTheCut(t *testing.T) {
	check := func(where string, pad int, c Card) {
		t.Helper()
		if got := safetext.RedactSecrets(c.Text()); strings.Contains(got, credentialBody[:8]) {
			t.Fatalf("%s, %d characters before it: a credential left: %q", where, pad, got)
		}
	}
	for pad := 40; pad <= maxDescriptionRunes; pad++ {
		s := strings.Repeat("a", pad-1) + " " + credential()
		check("description", pad, Build(Input{EventType: "new_finding", AggregateType: "finding", Severity: "high", Level: LevelFull,
			Facts: &Facts{Title: "x", Description: s}}))
		check("producer body", pad, Build(Input{EventType: "x", Severity: "high", Level: LevelFull, ProducerBody: s}))
		for where, e := range map[string]GroupEntry{
			"group title":  {Severity: "high", Title: s},
			"group reason": {Severity: "high", Title: "x", Reason: s},
			"group asset":  {Severity: "high", Facts: &Facts{Title: "x", AssetName: s}},
		} {
			check(where, pad, BuildGroup(GroupInput{EventType: "new_finding", Level: LevelStandard, Count: 1,
				Severities: map[string]int{"high": 1}, Entries: []GroupEntry{e}}))
		}
	}
}

// Text that arrives in a value is never read as a template variable.
func TestTemplate_ValuesAreNotTemplates(t *testing.T) {
	for _, s := range []string{"{{ finding.url }}", "{{.trigger.x}}", "{severity}", "{description}", "${HOME}", "<%= 7*7 %>", "#{7*7}", "{0}"} {
		c := Build(Input{EventType: "new_finding", AggregateType: "finding", Severity: "high", Level: LevelFull,
			Facts: &Facts{Title: s, AssetName: s, Description: "D " + s}})
		c, err := ApplyTemplate(c, "{what}|{asset}|{description}")
		if err != nil {
			t.Fatal(err)
		}
		if want := s + "|" + s + "|D " + s; strings.Join(c.Custom, "\n") != want {
			t.Errorf("got %q, want %q", c.Custom, want)
		}
	}
}
