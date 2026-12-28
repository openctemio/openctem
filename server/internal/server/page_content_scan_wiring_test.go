package server

import (
	"os"
	"strings"
	"testing"
)

// Without its scanner page monitoring records every fetch and no detection rule
// ever reads it, with no error anywhere.
func TestPageMonitorRunsDetectionRules(t *testing.T) {
	b, err := os.ReadFile("services.go")
	if err != nil {
		t.Fatal(err)
	}
	const want = "s.PageMonitor.SetContentScanner(s.DetectionRules)"
	if !strings.Contains(string(b), want) {
		t.Errorf("services.go has no %s", want)
	}
}
