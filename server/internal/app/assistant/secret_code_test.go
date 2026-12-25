package assistant

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
)

// SECURITY (secret-finding-lines R15): the match and the lines of a secret
// finding reach no model, whatever the organization allows; other findings
// follow the ceiling, lines like the match.
func TestPrepareResult_NoCodeOfASecretFinding(t *testing.T) {
	const code = `"snippet":"MATCH-MARKER","context_snippet":"LINES-MARKER","context_start_line":3,"file_path":"a.env"`
	run := func(kind string, ceiling aipolicy.Class) string {
		m, err := aimask.New(make([]byte, aimask.KeySize), aimask.FullPolicy())
		if err != nil {
			t.Fatal(err)
		}
		p, err := prepareResult(Tool{Name: "get_finding"}, `{"data":[{`+kind+`,`+code+`}]}`, ceiling, m, newSeen())
		if err != nil {
			t.Fatal(err)
		}
		return p.text
	}
	for _, kind := range []string{`"source":"secret"`, `"finding_type":"secret"`, `"finding_type":"Secret"`} {
		if got := run(kind, aipolicy.ClassRestricted); strings.Contains(got, "MARKER") || !strings.Contains(got, "a.env") {
			t.Errorf("%s: %s", kind, got)
		}
	}
	if got := run(`"source":"sast"`, aipolicy.ClassRestricted); !strings.Contains(got, "MATCH-MARKER") || !strings.Contains(got, "LINES-MARKER") {
		t.Errorf("sast, restricted allowed: %s", got)
	}
	if got := run(`"source":"sast"`, aipolicy.ClassInternal); strings.Contains(got, "MARKER") {
		t.Errorf("sast, restricted not allowed: %s", got)
	}
}
