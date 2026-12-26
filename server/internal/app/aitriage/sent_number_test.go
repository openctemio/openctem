package aitriage

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/aimask"
)

// SECURITY: a value of digits that a model writes as a number, or as a name of
// the answer, is not kept. Scores stay.
func TestUnmaskTriageOutput_NoSentValueInANumberOrAName(t *testing.T) {
	m, err := aimask.New(make([]byte, aimask.KeySize), aimask.RealPolicy(true))
	if err != nil {
		t.Fatal(err)
	}
	m.MaskText("password=4821973560")
	out, _ := unmaskTriageOutput(m.Unmasker(), `{"seen": 4821973560, "x4821973560": ["4821973"], "risk_score": 80.5}`)
	if strings.Contains(out, "4821973") || !strings.Contains(out, `"risk_score":80.5`) {
		t.Errorf("got %s", out)
	}
}
