// Package testneed is for tests that need something the machine may not have:
// a tool, a fixture, a state the test has to start from.
package testneed

import (
	"os"
	"testing"
)

// Skipf skips the test on a developer's machine and fails it in CI (the CI
// environment variable is set): there a missing precondition means that the
// test silently stopped checking anything (docs/specs/skipped-tests.md). For
// a database use testdb.Skipf: some CI jobs run without one.
func Skipf(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("this test cannot run here and must not be skipped in CI: "+format, args...)
		return
	}
	t.Skipf(format, args...)
}
