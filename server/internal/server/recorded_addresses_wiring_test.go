package server

import (
	"os"
	"strings"
	"testing"
)

// Without its address reader the scope service leaves out the excluded name
// only, with no error anywhere.
func TestScopeServiceReadsRecordedAddresses(t *testing.T) {
	b, err := os.ReadFile("services.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "s.Scope.SetRecordedAddresses(repos.Attribution)") {
		t.Fatal("the scope service has no reader of recorded addresses")
	}
}
