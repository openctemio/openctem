package handler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/pagemon"
)

// Everything a page change quotes from the page is masked in the answer, and
// the stored change stays as it is.
func TestShownChange_NoSecret(t *testing.T) {
	const at = "https://cdn.example.test/a.js?access_token=Kettle7Quarry&v=2"
	refs := func() []pagemon.ScriptRef { return []pagemon.ScriptRef{{Src: at, ID: at, Host: "cdn.example.test"}} }
	c := &pagemon.Change{Diff: &pagemon.Diff{ScriptsAdded: refs(), ScriptsRemoved: refs(),
		URLsAdded: []string{at}, URLsRemoved: []string{at}, LinesAdded: []string{"token=Kettle7Quarry"}, LinesRemoved: []string{"token=Kettle7Quarry"}}}
	raw, err := json.Marshal(shownChange(c))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Kettle7") || strings.Count(string(raw), `\u0026v=2`) != 6 {
		t.Errorf("answer: %s", raw)
	}
	if c.Diff.ScriptsAdded[0].Src != at || c.Diff.LinesAdded[0] != "token=Kettle7Quarry" {
		t.Error("the stored change changed")
	}
}
