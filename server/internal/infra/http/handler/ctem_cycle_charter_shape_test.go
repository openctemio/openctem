package handler

import (
	"encoding/json"
	"testing"
)

// A charter the console cannot render is refused on write.
func TestCharterObjectRefusesAWrongShape(t *testing.T) {
	bad := []string{
		`{"objectives":"find everything"}`,
		`{"objectives":[1,2]}`,
		`{"business_priorities":[null]}`,
		`{"in_scope_services":{"id":"x"}}`,
		`{"risk_appetite":3}`,
		`{"exclusions":["db"]}`,
		`{"exclusions":[null]}`,
		`{"exclusions":[{"item":5}]}`,
		`{"success_criteria":{"name":"x"}}`,
		`{"success_criteria":[{"target":7}]}`,
		`{"roles":"alice"}`,
		`{"roles":{"sponsor":["alice"]}}`,
	}
	for _, body := range bad {
		var c map[string]any
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatal(err)
		}
		if _, err := charterObject(c); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestCharterObjectAcceptsTheCharterShapes(t *testing.T) {
	good := []string{
		`{}`,
		`{"objectives":[],"roles":{},"exclusions":[]}`,
		`{"objectives":null,"risk_appetite":null}`,
		playbookCharterBodyCharter,
		`{"a_key_we_do_not_know":{"x":1}}`,
	}
	for _, body := range good {
		var c map[string]any
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatal(err)
		}
		if _, err := charterObject(c); err != nil {
			t.Errorf("refused %s: %v", body, err)
		}
	}
}

const playbookCharterBodyCharter = `{
	"objectives":["a"],"business_priorities":["b"],"in_scope_services":["c"],"threat_scenarios":["d"],
	"risk_appetite":"medium","escalation_path":"e","timeline":"t","scope_refinement_notes":"n",
	"exclusions":[{"item":"x","reason":"y"}],
	"success_criteria":[{"name":"n","metric":"m","target":"1"}],
	"roles":{"sponsor":"s","operator":"o","engineering_partner":"p"}}`
