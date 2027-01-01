package cirun

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A secret's finding is never read for its fix: the advice of a secret is
// fixed text. No more findings are read than a verdict lists.
func TestAdviceIDs(t *testing.T) {
	id, secretByType, secretByCode := shared.NewID(), shared.NewID(), shared.NewID()
	v := GateVerdict{Reasons: []GateReason{
		{Code: ReasonSeverity, FindingID: id.String()},
		{Code: ReasonKEV, FindingID: secretByType.String(), SecretType: "jwt"},
		{Code: ReasonSecretPreExisting, FindingID: secretByCode.String()},
		{Code: ReasonNoBaseline},
	}}
	if got := v.AdviceIDs(); len(got) != 1 || got[0] != id {
		t.Errorf("ids = %v, want only %s", got, id)
	}
	v = GateVerdict{}
	for range MaxReasons + 10 {
		v.Reasons = append(v.Reasons, GateReason{Code: ReasonSeverity, FindingID: shared.NewID().String()})
	}
	if got := len(v.AdviceIDs()); got != MaxReasons {
		t.Errorf("%d ids, want %d", got, MaxReasons)
	}
}

// The fix is stored cut and cleaned; a library line takes only the package it
// comes in through, and a secret line takes nothing.
func TestAddFixAdvice(t *testing.T) {
	code, lib, secret := shared.NewID(), shared.NewID(), shared.NewID()
	v := GateVerdict{Reasons: []GateReason{
		{Code: ReasonSeverity, FindingID: code.String()},
		{Code: ReasonSeverity, FindingID: lib.String(), Package: "lodash"},
		{Code: ReasonSecret, FindingID: secret.String()},
	}}
	long := "pass it\u202e " + strings.Repeat("x", MaxFixRunes*2)
	advice := map[shared.ID]FixAdvice{}
	for _, id := range []shared.ID{code, lib, secret} {
		advice[id] = FixAdvice{Recommendation: long, Through: "web-kit"}
	}
	v.AddFixAdvice(advice)
	if fix := v.Reasons[0].Fix; len([]rune(fix)) > MaxFixRunes || strings.ContainsRune(fix, '\u202e') || v.Reasons[0].Through != "" {
		t.Errorf("code line = %+v", v.Reasons[0])
	}
	if v.Reasons[1].Through != "web-kit" || v.Reasons[1].Fix != "" {
		t.Errorf("library line = %s", fmt.Sprintf("%+v", v.Reasons[1]))
	}
	if v.Reasons[2].Fix != "" || v.Reasons[2].Through != "" {
		t.Errorf("secret line = %+v", v.Reasons[2])
	}
}
