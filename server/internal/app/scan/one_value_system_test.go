package scan

import (
	"reflect"
	"testing"
)

// A system path keeps its records by its own spelling of a target.
func TestAsSent_GivesTheCallersSpellingBack(t *testing.T) {
	const encoded = "https://app.example.com/a%2Cb"
	sent, names := asSent([]string{"https://App.example.com/a,b", encoded, "app.example.com"})
	if len(sent) != 2 || sent[1] != "app.example.com" {
		t.Fatalf("sent %q", sent)
	}
	if got := names.own(sent[:1]); !reflect.DeepEqual(got, []string{"https://App.example.com/a,b", encoded}) {
		t.Errorf("own names %q", got)
	}
	got := names.ownRefused([]RefusedTarget{{Target: sent[0], Code: "excluded"}})
	if len(got) != 2 || got[0].Target != "https://App.example.com/a,b" || got[1].Code != "excluded" {
		t.Errorf("refused %+v", got)
	}
	if names.own(nil) != nil || names.ownRefused(nil) != nil {
		t.Error("nothing became an empty list")
	}
}
