package apikey

import (
	"testing"
	"time"
)

func TestExpiryBody(t *testing.T) {
	d := time.Date(2027, 1, 6, 9, 0, 0, 0, time.UTC)
	if got := expiryBody("ci", "abcd", d, 1); got != "The API key \"ci\" (abcd…) expires on 6 Jan 2027, in about 1 day. Create a new key and switch to it before then." {
		t.Errorf("one: %q", got)
	}
	if got := expiryBody("ci", "abcd", d, 14); got != "The API key \"ci\" (abcd…) expires on 6 Jan 2027, in about 14 days. Create a new key and switch to it before then." {
		t.Errorf("many: %q", got)
	}
}
