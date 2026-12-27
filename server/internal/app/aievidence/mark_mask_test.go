package aievidence

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
)

// What the cleaner wrote goes through the masker as it is.
func TestMarks_StayWhenMasked(t *testing.T) {
	m, err := aimask.New(make([]byte, aimask.KeySize), aimask.FullPolicy())
	if err != nil {
		t.Fatal(err)
	}
	const sign = "c2lnbmF0dXJlLW5vdC1yZWFs"
	for _, text := range []string{
		"Set-Cookie: sid=" + login + "; Path=/; Secure",
		"Set-Cookie: sid=" + jwt(`{"alg":"RS256"}`, `{"sub":"x","exp":1700000000}`, sign) + "; HttpOnly",
		"token=" + jwt(`{"alg":"none"}`, `{"sub":"x"}`, "") + " taken",
		"password=" + login,
		"GET /cb?token=" + login + "&debug=1 HTTP/1.1",
	} {
		clean := apply(text, dated(textEdits(text), time.Unix(1800000000, 0)), -1, -1).text
		if got := MaskPart(m, aipolicy.FieldFindingResponse, clean); got != clean {
			t.Errorf("changed:\n%s\n%s", clean, got)
		}
	}
}
