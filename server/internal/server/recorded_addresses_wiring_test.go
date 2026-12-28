package server

import (
	"os"
	"strings"
	"testing"
)

// Without its readers the scope service leaves out the excluded name only, with
// no error anywhere.
func TestScopeServiceReadsRecordedAddresses(t *testing.T) {
	b, err := os.ReadFile("services.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"s.Scope.SetRecordedAddresses(repos.Attribution)", "s.Scope.SetOtherNames(repos.Attribution)"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("services.go has no %s", want)
		}
	}
}
