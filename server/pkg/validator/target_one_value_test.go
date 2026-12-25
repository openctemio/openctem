package validator

import (
	"reflect"
	"testing"
)

// A target a person types, imports or sends through the API is kept as the
// one value a job carries, so everything that reads it later (scope checks,
// approvals, the job) reads the same text.
func TestValidateTargets_KeepsOneValue(t *testing.T) {
	got := NewTargetValidator().ValidateTargets([]string{
		"https://example.com/a,b?ids=1,2", "https://example.com/a b", "https://[2001:4860::1]:8443/a,b",
		"https://example.com/a%2Cb?ids=1%2C2", // the first one again
		"example.com:443", "[2001:4860::1]:443",
	})
	want := []string{"https://example.com/a%2Cb?ids=1%2C2", "https://example.com/a%20b", "https://[2001:4860::1]:8443/a%2Cb",
		"example.com:443", "[2001:4860::1]:443"}
	if got.HasErrors || !reflect.DeepEqual(got.GetValidTargetStrings(), want) {
		t.Fatalf("valid %q invalid %+v, want %q", got.GetValidTargetStrings(), got.Invalid, want)
	}
	for _, in := range []string{
		"8.8.8.8,8.8.4.4", "8.8.8.8 8.8.4.4", "8.8.8.8:80,8.8.4.4", "example.com:443,8.8.4.0/24", "8.8.8.0/24,8.8.4.0/24",
		"8.8.8.8%2C8.8.4.4", "8.8.8.8\uff0c8.8.4.4", "8.8.8.8\u00a08.8.4.4", "[2001:4860::1]:443,8.8.4.4",
		"https://example.com,8.8.4.4/", "https://example.com:443,8.8.4.4/", "https://example.com%2C8.8.4.4/",
		"https://a,b@example.com/", "https://a%2Cb@example.com/", "https://example.com,x@8.8.4.4/",
	} {
		if v := NewTargetValidator().ValidateSingleTarget(in); v.IsValid {
			t.Errorf("%q accepted as %q", in, v.Original)
		}
	}
}
