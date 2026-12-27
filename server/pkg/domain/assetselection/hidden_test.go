package assetselection

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHideValues(t *testing.T) {
	keep := func(v string) bool { return v == "a.example.com" }
	const hidden = `"value_hidden":true`
	for name, c := range map[string]struct{ in, want string }{
		"name in scope":      {`{"field":"name","op":"in","value":["a.example.com"]}`, `{"field":"name","op":"in","value":["a.example.com"]}`},
		"one of two outside": {`{"field":"name","op":"in","value":["a.example.com","b.example.com"]}`, `{"field":"name","op":"in",` + hidden + `}`},
		"part of a name":     {`{"field":"name","op":"contains","value":"b.ex"}`, `{"field":"name","op":"contains",` + hidden + `}`},
		"domain":             {`{"field":"domain","op":"not_in","value":["*.b.example.com"]}`, `{"field":"domain","op":"not_in",` + hidden + `}`},
		"address":            {`{"field":"ip","op":"in","value":["192.0.2.7"]}`, `{"field":"ip","op":"in",` + hidden + `}`},
		"unreadable value":   {`{"field":"ip","op":"in","value":{"x":"b.example.com"}}`, `{"field":"ip","op":"in",` + hidden + `}`},
		"presence":           {`{"field":"ip","op":"is_null","value":true}`, `{"field":"ip","op":"is_null","value":true}`},
		"other fields stay":  {`{"field":"tag","op":"in","value":["b.example.com"]}`, `{"field":"tag","op":"in","value":["b.example.com"]}`},
		"groups": {
			`{"all":[{"any":[{"field":"tag","op":"in","value":["x"]},{"not":{"field":"name","op":"in","value":["b.example.com"]}}]},{"field":"type","op":"in","value":["domain"]}]}`,
			`{"all":[{"any":[{"field":"tag","op":"in","value":["x"]},{"not":{"field":"name","op":"in",` + hidden + `}}]},{"field":"type","op":"in","value":["domain"]}]}`,
		},
	} {
		in := `{"filter":` + c.in + `,"v":1}`
		if got, want := string(HideValuesJSON(json.RawMessage(in), keep)), `{"filter":`+c.want+`,"v":1}`; got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
	if got := HideValuesJSON(json.RawMessage(`"b.example.com"`), keep); got != nil {
		t.Errorf("something that is no rule is shown: %s", got)
	}

	stored := map[string]any{"filter": map[string]any{"field": "name", "op": "in", "value": []any{"b.example.com"}}}
	HideValues(stored, keep)
	if raw, _ := json.Marshal(stored); !strings.Contains(string(raw), "b.example.com") {
		t.Errorf("the stored rule was changed: %s", raw)
	}
}
