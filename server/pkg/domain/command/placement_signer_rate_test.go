package command

import "testing"

// A job held back by the signer's rate ceiling has a placement code with its
// English phrase, so a person can see why it waits.
func TestWithheldTexts_SignerRateLimited(t *testing.T) {
	if WithheldTexts()["signer_rate_limited"] == "" {
		t.Fatal("signer_rate_limited has no withheld text")
	}
}
