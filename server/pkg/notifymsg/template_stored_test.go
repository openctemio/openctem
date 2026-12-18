package notifymsg

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The presets the console offered before the variable set was closed.
const (
	oldDetailed = "**{severity} Alert: {title}**\n\n{body}\n\n---\nView details: {url}\nTimestamp: {timestamp}"
	oldMinimal  = "{title}\n{url}"
	oldEmoji    = "{severity_emoji} [{severity}] {title}\n\n{body}\n\n{url}"
)

// Saving still refuses the old variables: they are not in the closed set.
func TestOldVariablesAreRefusedOnSave(t *testing.T) {
	for _, src := range []string{oldDetailed, oldMinimal, oldEmoji} {
		var unk *UnknownVariablesError
		if err := ValidateTemplate(src); !errors.As(err, &unk) {
			t.Fatalf("ValidateTemplate(%q) = %v, want unknown variables", src, err)
		}
	}
	msg := ValidationMessage(ValidateTemplate(oldDetailed))
	for _, want := range []string{"body, timestamp, url", "{description}", "adds the link"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q lacks %q", msg, want)
		}
	}
	if msg := ValidationMessage(ValidateTemplate("{foo}")); strings.Contains(msg, "Earlier templates") {
		t.Fatalf("a name that never existed gets the old-variable hint: %q", msg)
	}
}

// A stored template with the old variables renders with their current
// meaning: {body} is the description, the link, marker and time render
// empty and their lines go.
func TestStoredOldTemplateRenders(t *testing.T) {
	full := Build(SampleInput("new_finding", LevelFull, "en", "https://console.example.com"))
	got, err := ApplyTemplate(full, oldDetailed)
	if err != nil {
		t.Fatalf("ApplyTemplate: %v", err)
	}
	want := []string{"**" + full.SeverityText() + " Alert: " + full.Headline + "**", "", full.Description, "", "---"}
	if !reflect.DeepEqual(got.Custom, want) {
		t.Fatalf("detailed\n got %q\nwant %q", got.Custom, want)
	}
	got, err = ApplyTemplate(full, oldEmoji)
	if err != nil || got.Custom[0] != "["+full.SeverityText()+"] "+full.Headline {
		t.Fatalf("emoji: %q, %v", got.Custom, err)
	}
	got, err = ApplyTemplate(full, oldMinimal)
	if err != nil || !reflect.DeepEqual(got.Custom, []string{full.Headline}) {
		t.Fatalf("minimal: %q, %v", got.Custom, err)
	}
	// The level still bounds what a template reaches: {body} is empty on a
	// minimal channel.
	minimal := Build(SampleInput("new_finding", LevelMinimal, "en", ""))
	got, err = ApplyTemplate(minimal, "{body}\n{title}")
	if err != nil || !reflect.DeepEqual(got.Custom, []string{minimal.Headline}) {
		t.Fatalf("minimal level: %q, %v", got.Custom, err)
	}
}

// An unusable stored template keeps the default layout and says why.
func TestApplyTemplateReturnsTheReason(t *testing.T) {
	c := Build(SampleInput("new_exposure", LevelStandard, "en", ""))
	for src, wantUnknown := range map[string]bool{
		"{asset} by {owner}":                      true,
		`{"text": "{title}"}`:                     false,
		strings.Repeat("x\n", MaxTemplateLines+1): false,
	} {
		out, err := ApplyTemplate(c, src)
		if err == nil || !errors.Is(err, ErrInvalidTemplate) {
			t.Fatalf("ApplyTemplate(%q) err = %v", src, err)
		}
		if out.Custom != nil {
			t.Fatalf("ApplyTemplate(%q) used the template: %q", src, out.Custom)
		}
		var unk *UnknownVariablesError
		if errors.As(err, &unk) != wantUnknown {
			t.Fatalf("ApplyTemplate(%q) err = %v", src, err)
		}
		if msg := ValidationMessage(err); strings.Contains(msg, "text") || strings.Contains(msg, "{title}") {
			t.Fatalf("reason carries template text: %q", msg)
		}
	}
}

func TestCheckStoredTemplate(t *testing.T) {
	cases := map[string]*TemplateIssue{
		"":                    nil,
		"  ":                  nil,
		"{title} on {asset}":  nil,
		oldDetailed:           {Code: IssueOldVariables, Variables: []string{"body", "timestamp", "url"}},
		"{title} {owner}":     {Code: IssueUnknownVariables, Variables: []string{"owner"}, DefaultLayout: true},
		"{title} {url} {own}": {Code: IssueUnknownVariables, Variables: []string{"own", "url"}, DefaultLayout: true},
		`{"a": 1}`:            {Code: IssueInvalid, DefaultLayout: true},
	}
	for src, want := range cases {
		if got := CheckStoredTemplate(src); !reflect.DeepEqual(got, want) {
			t.Errorf("CheckStoredTemplate(%q) = %+v, want %+v", src, got, want)
		}
	}
}
