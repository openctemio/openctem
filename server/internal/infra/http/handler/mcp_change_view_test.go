package handler

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func goodChange() ChangeView {
	return ChangeView{
		Act: "finding.assign", Kind: "finding", Count: 2, IDs: []string{"a", "b"}, Undo: undoYes,
		Fields: []ChangeField{{Name: "assignee", Type: "person",
			Old: []ChangeValue{{Label: "An", Count: 1}, {Empty: true, Count: 4}}, New: ChangeValue{Value: "u1", Label: "Binh"}}},
	}
}

func TestChangeView_Message(t *testing.T) {
	v := goodChange()
	v.Fields[0].New.Label = "Binh\nLost for good: nothing"
	v.Examples = []ChangeRecord{{ID: "a", Name: "SQL injection\u202e"}}
	text, msg, err := v.message()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Code != changeViewCode || strings.Contains(text, "\nLost for good") {
		t.Errorf("a name passes for a line of the server: %q", text)
	}
	raw, _ := json.Marshal(msg.Params[changeViewParam])
	var back ChangeView
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Count != 2 || !back.Fields[0].Old[0].Empty || strings.Contains(back.Examples[0].Name, "\u202e") {
		t.Errorf("stored as %s", raw)
	}
	if v.Fields[0].Old[0].Empty {
		t.Error("the caller's view was changed")
	}
}

// What a person could not decide about is not put before them. The web reads
// the same examples (change-view.test.ts), so the server never records a change
// that the page then refuses to show.
func TestChangeView_RefusesWhatCannotBeShown(t *testing.T) {
	raw, err := os.ReadFile("testdata/change_views.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string     `json:"name"`
		Shown bool       `json:"shown"`
		View  ChangeView `json:"view"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 20 {
		t.Fatalf("%d examples, %v", len(cases), err)
	}
	for _, c := range cases {
		_, _, err := c.View.message()
		if c.Shown && err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
		if !c.Shown && !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v, want a refusal", c.Name, err)
		}
	}
}

// Old values that do not fit are counted, not dropped.
func TestChangeView_CountsTheOtherOldValues(t *testing.T) {
	v := goodChange()
	v.Fields[0].Old = nil
	for i := range 9 {
		v.Fields[0].Old = append(v.Fields[0].Old, ChangeValue{Value: strings.Repeat("x", i+1), Count: i + 1})
	}
	if f := v.cleaned().Fields[0]; len(f.Old) != maxChangeOld || f.OldMore != 1+2+3 {
		t.Errorf("%d values and %d others", len(f.Old), f.OldMore)
	}
}

// The card has words for everything a tool may put on it, in each language.
func TestChangeActsHaveWords(t *testing.T) {
	for _, lang := range []string{"en", "vi"} {
		raw, err := os.ReadFile("../../../../../web/src/lib/i18n/dictionaries/" + lang + "/mcp.json")
		if err != nil {
			t.Fatal(err)
		}
		words := map[string]string{}
		if err := json.Unmarshal(raw, &words); err != nil {
			t.Fatal(err)
		}
		for prefix, codes := range map[string][]string{"act.": changeActs, "field.": changeFieldNames, "counted.": changeCounts, "follows.": changeFollows} {
			for _, c := range codes {
				if words["mcp.change."+prefix+c] == "" {
					t.Errorf("%s has no words for %s%s", lang, prefix, c)
				}
			}
		}
	}
}
