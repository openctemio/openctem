package rolekeys

import (
	"testing"
)

// other are uses of the same words for something else, with the reason.
var other = map[string]string{
	"internal/app/aianalysis/service.go": "the job of an AI agent",
	"pkg/domain/aianalysis/ai_agent.go":  "the job of an AI agent",
}

func TestEveryRoleKeyIsReadThroughTheRoleKeyPackage(t *testing.T) {
	found, err := Scan("../../..", "internal", "pkg", "cmd")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		if other[f.File] == "" {
			t.Errorf("%s:%d %s", f.File, f.Line, f.Why)
		}
	}
}

func TestFindsAPlantedKey(t *testing.T) {
	const head = "package x\nimport t \"github.com/openctemio/openctem/server/pkg/domain/tenant\"\n"
	for src, want := range map[string]int{
		`func f(r string) bool { return r == "fixer" }`:                             1,
		`func f(r string) bool { return r == "remediation_lead" }`:                  1,
		"const q = `SELECT 1 FROM m WHERE role IN ('owner', 'fixer')`":              1,
		"type a struct { R string `validate:\"oneof=member fixer\"` }":              1,
		"type a struct { R string `validate:\"oneof=member fixer remediator\"` }":   0,
		"type a struct { R string `json:\"r\" enums:\"member,remediation_lead\"` }": 1,
		`func f(r string) t.Role { return t.Role(r) }`:                              1,
		`func f(r string) t.Role { p, _ := t.ParseRole(r); return p }`:              0,
		`const s = "must be viewer, remediator or member"`:                          0,
		`const s = "closed_by_fixer"`:                                               0,
	} {
		found, err := File("x.go", "x.go", head+src)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != want {
			t.Errorf("%s: %v, want %d", src, found, want)
		}
	}
}
