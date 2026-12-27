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

// What a person could not decide about is not put before them.
func TestChangeView_RefusesWhatCannotBeShown(t *testing.T) {
	for name, spoil := range map[string]func(*ChangeView){
		"an unknown act":            func(v *ChangeView) { v.Act = "finding.approve" },
		"an unknown kind":           func(v *ChangeView) { v.Kind = "user" },
		"nothing":                   func(v *ChangeView) { v.Count, v.IDs = 0, nil },
		"too many":                  func(v *ChangeView) { v.Count, v.IDs, v.Filter = maxChangeRecords+1, nil, "status=new" },
		"ids that do not add up":    func(v *ChangeView) { v.IDs = v.IDs[:1] },
		"records nobody can open":   func(v *ChangeView) { v.IDs = nil },
		"no word about undo":        func(v *ChangeView) { v.Undo = "" },
		"days without a number":     func(v *ChangeView) { v.Undo = undoDays },
		"an unknown field":          func(v *ChangeView) { v.Fields[0].Name = "password" },
		"an unknown type":           func(v *ChangeView) { v.Fields[0].Type = "html" },
		"an unknown consequence":    func(v *ChangeView) { v.Follows = []string{"more"} },
		"an unknown loss":           func(v *ChangeView) { v.Lost = []ChangeCount{{"things", 1}} },
		"more requests than counts": func(v *ChangeView) { v.Asks = 3 },
		"values that are not shown": func(v *ChangeView) { v.Examples = []ChangeRecord{{ID: "a", Name: "x", Fields: v.Fields}} },
	} {
		v := goodChange()
		spoil(&v)
		if _, _, err := v.message(); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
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
