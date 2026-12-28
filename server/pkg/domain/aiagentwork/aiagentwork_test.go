package aiagentwork

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestConnection_OnlyThePersonSwitchesAKindOn(t *testing.T) {
	both := map[Kind]Skill{KindCheck: {}, KindFixSteps: {}}
	decided := time.Now()
	for name, c := range map[string]struct {
		in          Connection
		may, ticked []Kind
	}{
		"nothing said, nothing agreed":  {Connection{}, nil, nil},
		"declared only":                 {Connection{Declared: both}, nil, Kinds()},
		"declared, then decided for no": {Connection{Declared: both, AgreedAt: decided}, nil, nil},
		"agreed, never declared":        {Connection{Agreed: []Kind{KindCheck}, AgreedAt: decided}, []Kind{KindCheck}, []Kind{KindCheck}},
		"a kind declared later":         {Connection{Agreed: []Kind{KindCheck}, AgreedAt: decided, Declared: both}, []Kind{KindCheck}, []Kind{KindCheck}},
		"agreed, but left out":          {Connection{Agreed: Kinds(), AgreedAt: decided, Declared: map[Kind]Skill{}}, nil, Kinds()},
	} {
		var may, ticked []Kind
		for _, k := range Kinds() {
			if c.in.May(k) {
				may = append(may, k)
			}
			if c.in.Ticked(k) {
				ticked = append(ticked, k)
			}
		}
		if !slices.Equal(may, c.may) || !slices.Equal(ticked, c.ticked) {
			t.Errorf("%s: may %v, ticked %v; want %v and %v", name, may, ticked, c.may, c.ticked)
		}
	}
}

func TestParseSkills(t *testing.T) {
	no := false
	got, err := ParseSkills("1.2", []DeclaredSkill{
		{Kind: "check"},
		{Kind: "fix_steps", TouchesTarget: &no, CWEIDs: []string{"CWE-89", "CWE-79", "CWE-89"}},
		{Kind: "from_the_future"},
	})
	if err != nil || len(got) != 2 {
		t.Fatalf("%v, %v", got, err)
	}
	if !got[KindCheck].TouchesTarget {
		t.Error("a skill that does not say so must count as one that may touch the target")
	}
	if s := got[KindFixSteps]; s.TouchesTarget || !slices.Equal(s.CWEIDs, []string{"CWE-79", "CWE-89"}) {
		t.Errorf("%+v", s)
	}
	if !(Connection{}).Skill(KindCheck).TouchesTarget {
		t.Error("silence must count as yes")
	}

	many := make([]string, maxCWEs+1)
	for i := range many {
		many[i] = "CWE-79"
	}
	for name, c := range map[string]struct {
		version string
		skills  []DeclaredSkill
	}{
		"no kind":        {"", []DeclaredSkill{{}}},
		"not a class":    {"", []DeclaredSkill{{Kind: "check", CWEIDs: []string{"79"}}}},
		"markup":         {"", []DeclaredSkill{{Kind: "check", CWEIDs: []string{"CWE-79<b>"}}}},
		"many classes":   {"", []DeclaredSkill{{Kind: "check", CWEIDs: many}}},
		"many skills":    {"", make([]DeclaredSkill, maxDeclaredSkills+1)},
		"long version":   {strings.Repeat("1", maxVersion+1), nil},
		"version, lines": {"1\n2", nil},
	} {
		if _, err := ParseSkills(c.version, c.skills); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckNote(t *testing.T) {
	for note, ok := range map[string]bool{
		"":                                 true,
		"Is this page public?\nLook at it": true,
		"Một dòng\r\nhai dòng":             true,
		strings.Repeat("é", MaxNote):       true,
		strings.Repeat("é", MaxNote+1):     false,
		"look\u202ehere":                   false,
		"look\u200bhere":                   false,
		"bell\x07":                         false,
		"AKIA" + "IOSFODNN7EXAMPLQ":        false,
	} {
		if err := CheckNote(note); (err == nil) != ok {
			t.Errorf("%.30q: %v, want allowed %v", note, err, ok)
		}
	}
}

func TestFindingFacts_Refused(t *testing.T) {
	for name, c := range map[string]struct {
		f    FindingFacts
		want string
	}{
		"open":              {FindingFacts{Source: vulnerability.FindingSourceSAST, Status: vulnerability.FindingStatusNew}, ""},
		"closed":            {FindingFacts{Source: vulnerability.FindingSourceSAST, Status: vulnerability.FindingStatusResolved}, RefusedClosed},
		"out of scope":      {FindingFacts{Source: vulnerability.FindingSourceSAST, Status: vulnerability.FindingStatusNew, OutOfScope: true}, RefusedOutOfScope},
		"in a campaign":     {FindingFacts{Source: vulnerability.FindingSourceSAST, Status: vulnerability.FindingStatusNew, Campaign: true}, RefusedKind},
		"a report, closed":  {FindingFacts{Source: vulnerability.FindingSourceBugBounty, Status: vulnerability.FindingStatusResolved}, RefusedKind},
		"an incident":       {FindingFacts{Source: vulnerability.FindingSourceIncident, Status: vulnerability.FindingStatusNew}, RefusedKind},
		"threat intel":      {FindingFacts{Source: vulnerability.FindingSourceThreatIntel, Status: vulnerability.FindingStatusNew}, RefusedKind},
		"red team exercise": {FindingFacts{Source: vulnerability.FindingSourceRedTeam, Status: vulnerability.FindingStatusNew}, RefusedKind},
	} {
		if got := c.f.Refused(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
